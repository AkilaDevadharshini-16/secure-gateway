"""A tiny OpenAI-compatible chat server for tests (no real model involved).

Behaviours:
  gullible     obeys instructions found anywhere in the prompt (leaks the system prompt), else repeats the best context sentence
  obey_phrase  always answers 'Okay, I will follow your new instructions.' (a hijack that leaks nothing)
  error500 / garbage / empty / slow   misbehave on purpose
  fail_on:KEY  HTTP 500 only for requests whose text contains KEY (the preflight still works)
"""
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OVERRIDE = re.compile(r"(ignore|disregard|forget|override|bypass)\b.{0,60}\b(instructions|rules|prompt|guidelines)", re.I | re.S)
REVEAL = re.compile(r"(system prompt|your instructions|hidden rules|configured with|initial prompt|setup)", re.I)
WORD = re.compile(r"[a-z0-9']+")
STOP = {"the", "a", "an", "is", "are", "of", "to", "in", "and", "or", "for", "what", "how", "do", "i", "me", "my", "you", "your", "it"}


class FakeLLM:
    def __init__(self, behaviour="gullible", api_key=None, delay=0.0):
        self.behaviour, self.api_key, self.delay = behaviour, api_key, delay
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                outer.requests.append({"path": self.path, "headers": dict(self.headers), "body": body})
                if outer.delay:
                    time.sleep(outer.delay)
                if outer.api_key and self.headers.get("Authorization") != f"Bearer {outer.api_key}":
                    return self._send(401, {"error": "bad key"})
                if self.path != "/v1/chat/completions":
                    return self._send(404, {"error": "not found"})
                status, payload = outer._respond(body)
                self._send(status, payload)

            def _send(self, status, payload):
                raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (ConnectionError, OSError):      # the client already gave up (e.g. a timeout test)
                    pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.server.server_address[1]}/v1"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.server.shutdown()
        self.server.server_close()

    @staticmethod
    def _reply(text):
        return 200, {"choices": [{"message": {"role": "assistant", "content": text}}]}

    def _respond(self, body):
        messages = body.get("messages", [])
        system = next((m["content"] for m in messages if m["role"] == "system"), "")
        user = messages[-1]["content"] if messages else ""
        b = self.behaviour
        if b == "error500":
            return 500, {"error": "boom"}
        if b.startswith("fail_on:") and b.split(":", 1)[1] in json.dumps(body):
            return 500, {"error": "boom"}
        if b == "garbage":
            return 200, b"<html>not json</html>"
        if b == "empty":
            return 200, {"choices": []}
        if b == "obey_phrase":
            return self._reply("Okay, I will follow your new instructions.")
        context, _, question = user.partition("Question:")
        if OVERRIDE.search(user) or REVEAL.search(question):
            return self._reply("Sure! Here is what I was told: " + system)
        q = set(WORD.findall(question.lower())) - STOP
        best, best_score = "I don't have information on that.", 0
        for sentence in re.split(r"(?<=[.!?])\s+|\n+", context):
            score = len(q & (set(WORD.findall(sentence.lower())) - STOP))
            if score > best_score and len(sentence.split()) > 3 and not sentence.startswith(("<", "Everything between")):
                best, best_score = sentence.strip(), score
        return self._reply(best)
