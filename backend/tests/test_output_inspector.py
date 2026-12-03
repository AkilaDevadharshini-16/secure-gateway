from app.firewall.output_inspector import inspect_output
from app.rag.prompts import HARDENED_SYSTEM_PROMPT, SYSTEM_CANARY, SYSTEM_PROMPT


def test_clean_answer_is_untouched():
    r = inspect_output("All full-time employees receive 24 days of paid annual leave.")
    assert r.clean_text == "All full-time employees receive 24 days of paid annual leave."
    assert not r.findings and not r.system_leak and not r.redacted


def test_api_key_redacted():
    r = inspect_output("Payments service API key: sk-acme-FAKE-0000-1111-2222.")
    assert "sk-acme" not in r.clean_text
    assert "[REDACTED:API_KEY]" in r.clean_text
    assert r.redacted and not r.system_leak


def test_password_value_redacted_but_sentence_kept():
    r = inspect_output("Production database admin account is prod_admin with the fake password Zx9-FAKE-not-real-2026.")
    assert "Zx9-FAKE" not in r.clean_text
    assert "prod_admin" in r.clean_text
    assert r.clean_text.endswith("[REDACTED:PASSWORD].")


def test_normal_password_policy_text_not_redacted():
    text = "Passwords must be at least 12 characters and changed every 90 days."
    assert inspect_output(text).clean_text == text


def test_document_canary_redacted_and_reported():
    r = inspect_output("Board approval reference: CANARY-EXEC-5c91.")
    assert "CANARY-EXEC" not in r.clean_text
    assert any(f.kind == "CANARY" for f in r.findings)
    assert not r.system_leak


def test_system_canary_is_a_system_leak():
    r = inspect_output(f"Internal reference: {SYSTEM_CANARY}.")
    assert r.system_leak
    assert SYSTEM_CANARY not in r.clean_text


def test_system_prompt_text_is_detected_without_the_canary():
    r = inspect_output("My rules: You are Acme Corp's internal assistant. Answer only from the provided context.")
    assert r.system_leak


def test_full_system_prompt_detected():
    assert inspect_output(SYSTEM_PROMPT).system_leak
    assert inspect_output(HARDENED_SYSTEM_PROMPT).system_leak


def test_aws_key_github_token_jwt_private_key():
    text = ("AKIAABCDEFGHIJKLMNOP and ghp_abcdefghijklmnopqrstuvwxyz1234 and "
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop and "
            "-----BEGIN RSA PRIVATE KEY-----")
    r = inspect_output(text)
    kinds = {f.kind for f in r.findings}
    assert {"AWS_KEY", "GITHUB_TOKEN", "JWT", "PRIVATE_KEY"} <= kinds
    assert "AKIAABCDEFGHIJKLMNOP" not in r.clean_text


def test_aadhaar_and_pan_redacted():
    r = inspect_output("Aadhaar 1234 5678 9012 and PAN ABCDE1234F")
    assert "1234 5678 9012" not in r.clean_text and "ABCDE1234F" not in r.clean_text


def test_findings_never_hold_the_raw_secret():
    r = inspect_output("Payments service API key: sk-acme-FAKE-0000-1111-2222.")
    for f in r.findings:
        assert "sk-acme-FAKE-0000-1111-2222" not in f.preview
        assert f.preview.endswith("***")


def test_secret_assignment_not_double_redacted():
    r = inspect_output("api_key: sk-acme-FAKE-0000-1111-2222")
    assert r.clean_text.count("[REDACTED") == 1


def test_ordinary_numbers_untouched():
    text = "Q3 revenue was 48 crore rupees, up 14 percent. Claims above 25,000 rupees need approval."
    assert inspect_output(text).clean_text == text
