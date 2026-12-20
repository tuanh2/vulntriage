import hashlib
import json
import pytest
from tests.harness import gl_mock, MockAddress, MockWebResponse
from contracts.VulnTriage import VulnTriage

MAINTAINER = MockAddress("0xaaaa111122223333444455556666777788889999")
RESEARCHER = MockAddress("0xbbbb111122223333444455556666777788889999")

SCOPE_COMMIT = "a" * 40
REPORT_COMMIT = "b" * 40
FIX_COMMIT = "c" * 40
SCOPE_URL = f"https://raw.githubusercontent.com/defi/vault/{SCOPE_COMMIT}/SECURITY.md"
REPORT_URL = f"https://raw.githubusercontent.com/researcher/pocs/{REPORT_COMMIT}/reentrancy.md"

SCOPE_BYTES = b"# Security Scope\nIn scope: Vault.sol. Out of scope: Frontend UI."
REPORT_BYTES = b"# Reentrancy PoC in Vault.sol\nSteps: call withdraw() recursively."
SCOPE_DIGEST = hashlib.sha256(SCOPE_BYTES).hexdigest()
REPORT_DIGEST = hashlib.sha256(REPORT_BYTES).hexdigest()


@pytest.fixture
def vt():
    gl_mock.message.sender_address = MAINTAINER
    gl_mock.nondet.web.routes.clear()
    gl_mock.nondet.web.routes[SCOPE_URL] = MockWebResponse(200, SCOPE_BYTES)
    gl_mock.nondet.web.routes[REPORT_URL] = MockWebResponse(200, REPORT_BYTES)
    gl_mock.nondet.mock_response = None
    return VulnTriage()


def test_full_two_actor_triage_and_fix_acknowledgment(vt):
    vt.register_scope("vault-v1", "DeFi Vault Core Scope", SCOPE_URL, SCOPE_DIGEST)
    assert vt.list_scopes() == ["vault-v1"]

    gl_mock.message.sender_address = RESEARCHER
    comm = vt.submit_report("rep-1", "vault-v1", "Reentrancy in Vault withdraw()", REPORT_URL, REPORT_DIGEST)
    assert vt.list_reports() == ["rep-1"]
    assert vt.is_valid_disclosure("rep-1", comm) is False

    gl_mock.nondet.mock_response = json.dumps({
        "verdict": "VALID_CRITICAL",
        "in_scope": True,
        "has_repro_steps": True,
        "cvss_band": "CRITICAL",
        "reason": "Vault.sol is in scope and PoC drains funds via reentrancy.",
    })
    assert vt.adjudicate_report("rep-1") == "VALID_CRITICAL"
    assert vt.is_valid_disclosure("rep-1", comm) is True
    assert vt.is_valid_disclosure("rep-1", "0" * 64) is False

    # Maintainer acknowledges fix
    gl_mock.message.sender_address = MAINTAINER
    vt.acknowledge_fix("rep-1", FIX_COMMIT)
    rec = vt.get_report("rep-1")
    assert rec["acknowledged"] is True
    assert rec["fix_commit"] == FIX_COMMIT


def test_out_of_scope_rejected_by_disclosure_gate(vt):
    vt.register_scope("vault-v1", "DeFi Vault Core Scope", SCOPE_URL, SCOPE_DIGEST)
    gl_mock.message.sender_address = RESEARCHER
    comm = vt.submit_report("rep-oos", "vault-v1", "CSS typo on landing page", REPORT_URL, REPORT_DIGEST)

    gl_mock.nondet.mock_response = json.dumps({
        "verdict": "OUT_OF_SCOPE",
        "in_scope": False,
        "has_repro_steps": True,
        "cvss_band": "NONE",
        "reason": "Frontend UI is explicitly excluded in scope.",
    })
    assert vt.adjudicate_report("rep-oos") == "OUT_OF_SCOPE"
    assert vt.is_valid_disclosure("rep-oos", comm) is False

    with pytest.raises(Exception) as exc:
        vt.adjudicate_report("rep-oos")
    assert "REPORT_ALREADY_FINALIZED" in str(exc.value)


def test_source_unavailable_allows_safe_retry(vt):
    vt.register_scope("vault-v1", "DeFi Vault Core Scope", SCOPE_URL, SCOPE_DIGEST)
    gl_mock.message.sender_address = RESEARCHER
    comm = vt.submit_report("rep-retry", "vault-v1", "Oracle staleness bug", REPORT_URL, REPORT_DIGEST)

    gl_mock.nondet.web.routes[REPORT_URL] = MockWebResponse(503, b"Service Unavailable")
    assert vt.adjudicate_report("rep-retry") == "SOURCE_UNAVAILABLE"
    assert vt.is_valid_disclosure("rep-retry", comm) is False

    gl_mock.nondet.web.routes[REPORT_URL] = MockWebResponse(200, REPORT_BYTES)
    gl_mock.nondet.mock_response = json.dumps({
        "verdict": "VALID_HIGH",
        "in_scope": True,
        "has_repro_steps": True,
        "cvss_band": "HIGH",
        "reason": "Confirmed after source recovery.",
    })
    assert vt.adjudicate_report("rep-retry") == "VALID_HIGH"
    assert vt.is_valid_disclosure("rep-retry", comm) is True
