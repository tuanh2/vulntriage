import hashlib
import json
import pytest
from tests.harness import gl_mock, MockAddress, MockWebResponse
from contracts.VulnTriage import VulnTriage

MAINTAINER = MockAddress("0xaaaa111122223333444455556666777788889999")
RESEARCHER = MockAddress("0xbbbb111122223333444455556666777788889999")
OUTSIDER = MockAddress("0x9999111122223333444455556666777788889999")

SCOPE_COMMIT = "1" * 40
REPORT_COMMIT = "2" * 40
SCOPE_URL = f"https://raw.githubusercontent.com/defi/vault/{SCOPE_COMMIT}/SECURITY.md"
REPORT_URL = f"https://raw.githubusercontent.com/researcher/pocs/{REPORT_COMMIT}/poc.md"

SCOPE_BYTES = b"# Security Scope\nIn scope: Vault.sol."
REPORT_BYTES = b"# Reentrancy PoC\nSteps: call withdraw()."
SCOPE_DIGEST = hashlib.sha256(SCOPE_BYTES).hexdigest()
REPORT_DIGEST = hashlib.sha256(REPORT_BYTES).hexdigest()


@pytest.fixture
def vt():
    gl_mock.message.sender_address = MAINTAINER
    gl_mock.nondet.web.routes.clear()
    gl_mock.nondet.web.routes[SCOPE_URL] = MockWebResponse(200, SCOPE_BYTES)
    gl_mock.nondet.web.routes[REPORT_URL] = MockWebResponse(200, REPORT_BYTES)
    gl_mock.nondet.mock_response = None
    reg = VulnTriage()
    reg.register_scope("vault-v1", "DeFi Vault Scope", SCOPE_URL, SCOPE_DIGEST)
    return reg


@pytest.mark.parametrize(
    "bad_url,expected_err",
    [
        (f"http://raw.githubusercontent.com/defi/vault/{REPORT_COMMIT}/poc.md", "INVALID_SOURCE_ORIGIN"),
        (f"https://raw.githubusercontent.com.evil.com/defi/vault/{REPORT_COMMIT}/poc.md", "INVALID_SOURCE_ORIGIN"),
        ("https://raw.githubusercontent.com/defi/vault/main/poc.md", "COMMIT_SHA_REQUIRED"),
        (f"https://raw.githubusercontent.com/defi/vault/{REPORT_COMMIT}/../secret", "INVALID_FILE_PATH"),
    ],
)
def test_rejects_unsafe_report_urls(vt, bad_url, expected_err):
    gl_mock.message.sender_address = RESEARCHER
    with pytest.raises(Exception) as exc:
        vt.submit_report("rep-bad-url", "vault-v1", "Bad URL report", bad_url, REPORT_DIGEST)
    assert expected_err in str(exc.value)
    assert vt.get_totals()["reports"] == 0


def test_digest_mismatch_returns_provenance_mismatch(vt):
    gl_mock.message.sender_address = RESEARCHER
    comm = vt.submit_report("rep-tamper", "vault-v1", "Tampered PoC", REPORT_URL, REPORT_DIGEST)
    gl_mock.nondet.web.routes[REPORT_URL] = MockWebResponse(200, b"Changed PoC bytes")

    assert vt.adjudicate_report("rep-tamper") == "PROVENANCE_MISMATCH"
    assert vt.is_valid_disclosure("rep-tamper", comm) is False


def test_exceeding_max_prompt_chars_fails_closed(vt):
    huge = b"A" * 50001
    huge_digest = hashlib.sha256(huge).hexdigest()
    gl_mock.nondet.web.routes[REPORT_URL] = MockWebResponse(200, huge)
    gl_mock.message.sender_address = RESEARCHER
    comm = vt.submit_report("rep-huge", "vault-v1", "Huge PoC file", REPORT_URL, huge_digest)

    assert vt.adjudicate_report("rep-huge") == "ANALYSIS_LIMIT_EXCEEDED"
    assert vt.is_valid_disclosure("rep-huge", comm) is False
    assert vt.get_report("rep-huge")["full_coverage_verified"] is False


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"verdict": "VALID_CRITICAL", "in_scope": False, "has_repro_steps": True, "cvss_band": "CRITICAL", "reason": "OOS valid"},
        {"verdict": "VALID_HIGH", "in_scope": True, "has_repro_steps": False, "cvss_band": "HIGH", "reason": "No repro"},
        {"verdict": "VALID_MEDIUM", "in_scope": True, "has_repro_steps": True, "cvss_band": "LOW", "reason": "Band mismatch"},
    ],
)
def test_cross_field_contradictions_fail_closed_inside_evaluate(vt, monkeypatch, bad_payload):
    gl_mock.message.sender_address = RESEARCHER
    comm = vt.submit_report("rep-contra", "vault-v1", "Contradictory report", REPORT_URL, REPORT_DIGEST)

    eval_outputs = []

    def spy_comp(fn, principle):
        out = fn()
        eval_outputs.append(json.loads(out))
        return out

    monkeypatch.setattr(gl_mock.eq_principle, "prompt_comparative", spy_comp)
    gl_mock.nondet.mock_response = json.dumps(bad_payload)

    assert vt.adjudicate_report("rep-contra") == "AMBIGUOUS"
    assert eval_outputs[0]["verdict"] == "AMBIGUOUS"
    assert vt.is_valid_disclosure("rep-contra", comm) is False


def test_access_control_on_acknowledge_and_revoke(vt):
    gl_mock.message.sender_address = RESEARCHER
    comm = vt.submit_report("rep-auth", "vault-v1", "Access control test", REPORT_URL, REPORT_DIGEST)
    gl_mock.nondet.mock_response = json.dumps({
        "verdict": "VALID_LOW",
        "in_scope": True,
        "has_repro_steps": True,
        "cvss_band": "LOW",
        "reason": "Minor issue.",
    })
    assert vt.adjudicate_report("rep-auth") == "VALID_LOW"

    # Outsider cannot acknowledge or revoke
    gl_mock.message.sender_address = OUTSIDER
    with pytest.raises(Exception) as exc1:
        vt.acknowledge_fix("rep-auth", "d" * 40)
    assert "UNAUTHORIZED_CALLER" in str(exc1.value)

    with pytest.raises(Exception) as exc2:
        vt.revoke_report("rep-auth")
    assert "UNAUTHORIZED_CALLER" in str(exc2.value)

    # Researcher can revoke
    gl_mock.message.sender_address = RESEARCHER
    vt.revoke_report("rep-auth")
    assert vt.is_valid_disclosure("rep-auth", comm) is False
