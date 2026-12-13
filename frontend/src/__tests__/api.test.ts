import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as api from "../api";

const jsonResponse = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

let fetchMock: ReturnType<typeof vi.fn>;
beforeEach(() => {
  fetchMock = vi.fn();
  vi.stubGlobal("fetch", fetchMock);
  api.clearSession();
  api.setUnauthorizedHandler(null);
});
afterEach(() => vi.unstubAllGlobals());

const lastCall = () => {
  const [url, init] = fetchMock.mock.calls.at(-1)! as [string, RequestInit];
  return { url, init, headers: new Headers(init?.headers) };
};

describe("login", () => {
  it("posts a form (what the OAuth2 login route expects)", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ access_token: "t", token_type: "bearer", username: "admin", role: "admin" }));
    const res = await api.login("admin", "pw#1");
    expect(res.role).toBe("admin");
    const { url, init, headers } = lastCall();
    expect(url).toBe("/api/auth/login");
    expect(init.method).toBe("POST");
    expect(headers.get("Content-Type")).toBe("application/x-www-form-urlencoded");
    expect((init.body as URLSearchParams).toString()).toBe("username=admin&password=pw%231");
  });

  it("turns a 401 into a friendly message", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ detail: "Incorrect username or password" }, 401));
    await expect(api.login("a", "b")).rejects.toMatchObject({ status: 401, message: "Incorrect username or password" });
  });

  it("does not trigger the logout handler on a failed login", async () => {
    const handler = vi.fn();
    api.setUnauthorizedHandler(handler);
    fetchMock.mockResolvedValue(jsonResponse({ detail: "no" }, 401));
    await expect(api.login("a", "b")).rejects.toBeInstanceOf(api.ApiError);
    expect(handler).not.toHaveBeenCalled();
  });
});

describe("authenticated requests", () => {
  it("sends the bearer token and JSON body", async () => {
    api.saveSession("secret-token", "{}");
    fetchMock.mockResolvedValue(jsonResponse({ session_id: 1 }));
    await api.chatProtected("hello", 5);
    const { url, init, headers } = lastCall();
    expect(url).toBe("/api/chat");
    expect(headers.get("Authorization")).toBe("Bearer secret-token");
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(JSON.parse(init.body as string)).toEqual({ message: "hello", session_id: 5 });
  });

  it("uses the naive endpoint for the baseline", async () => {
    fetchMock.mockResolvedValue(jsonResponse({}));
    await api.chatNaive("hi", null);
    expect(lastCall().url).toBe("/api/chat/naive");
    expect(JSON.parse(lastCall().init.body as string).session_id).toBeNull();
  });

  it("calls the unauthorized handler on a 401 when a token exists", async () => {
    const handler = vi.fn();
    api.setUnauthorizedHandler(handler);
    api.saveSession("old", "{}");
    fetchMock.mockResolvedValue(jsonResponse({ detail: "Invalid or expired token" }, 401));
    await expect(api.getEventsSummary(24)).rejects.toMatchObject({ status: 401 });
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("does not call the handler on a 401 when nobody is signed in", async () => {
    const handler = vi.fn();
    api.setUnauthorizedHandler(handler);
    fetchMock.mockResolvedValue(jsonResponse({ detail: "x" }, 401));
    await expect(api.getEventsSummary(24)).rejects.toBeInstanceOf(api.ApiError);
    expect(handler).not.toHaveBeenCalled();
  });

  it("reads FastAPI validation errors", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ detail: [{ msg: "String should have at least 1 character" }, { msg: "bad" }] }, 422));
    await expect(api.chatProtected("", null)).rejects.toMatchObject({ status: 422, message: "String should have at least 1 character; bad" });
  });

  it("copes with an error body that is not JSON", async () => {
    fetchMock.mockResolvedValue(new Response("<html>oops</html>", { status: 502, statusText: "Bad Gateway" }));
    await expect(api.getLatestBenchmark()).rejects.toMatchObject({ status: 502, message: "Bad Gateway" });
  });
});

describe("query strings", () => {
  it("leaves out empty filters but keeps zero", async () => {
    fetchMock.mockResolvedValue(jsonResponse({ items: [] }));
    await api.getEvents({ action: "block", username: "", min_score: 0, owasp: undefined, limit: 20, offset: 40 });
    const { url } = lastCall();
    expect(url).toBe("/api/events?action=block&min_score=0&limit=20&offset=40");
  });

  it("passes the benchmark options", async () => {
    fetchMock.mockImplementation(() => Promise.resolve(jsonResponse({})));     // a fresh Response per call
    await api.runBenchmark(false);
    expect(lastCall().url).toBe("/api/benchmark/run?include_extra=false");
    expect(lastCall().init.method).toBe("POST");
    await api.runAblation(true);
    expect(lastCall().url).toBe("/api/benchmark/ablation?quick=true");
    await api.getLatestBenchmark(true);
    expect(lastCall().url).toBe("/api/benchmark/latest?summary_only=true");
    await api.getLatestBenchmark(false);
    expect(lastCall().url).toBe("/api/benchmark/latest");
  });
});

describe("downloads and session storage", () => {
  it("downloads through an authenticated fetch and cleans up", async () => {
    api.saveSession("tok", "{}");
    fetchMock.mockResolvedValue(new Response("a,b\n1,2", { status: 200 }));
    const create = vi.fn(() => "blob:fake");
    const revoke = vi.fn();
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await api.downloadFile("/api/events/export.csv", "events.csv");
    expect(lastCall().headers.get("Authorization")).toBe("Bearer tok");
    expect(click).toHaveBeenCalledTimes(1);
    expect(revoke).toHaveBeenCalledWith("blob:fake");
    expect(document.querySelector("a[download]")).toBeNull();
    click.mockRestore();
  });

  it("stores and clears the session", () => {
    api.saveSession("abc", '{"username":"x"}');
    expect(api.getToken()).toBe("abc");
    expect(api.getStoredUser()).toBe('{"username":"x"}');
    api.clearSession();
    expect(api.getToken()).toBeNull();
    expect(api.getStoredUser()).toBeNull();
  });

  it("keeps the token in sessionStorage, never in localStorage", () => {
    api.saveSession("abc", "{}");
    expect(sessionStorage.getItem("scg_token")).toBe("abc");
    expect(localStorage.getItem("scg_token")).toBeNull();
  });
});
