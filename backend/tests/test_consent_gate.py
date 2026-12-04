"""
Tests for the ConsentGate authorization model
=============================================
Covers per-target consent storage, hostname normalization, the legal prompt,
revocation, the session singleton, and the SecurityValidator hand-off.
"""

from __future__ import annotations

from datetime import datetime

import pytest

from backend.services.security.consent_gate import (
    ConsentGate,
    ConsentRequiredError,
    get_consent_gate,
    reset_consent_gate,
)


@pytest.fixture(autouse=True)
def fresh_singleton():
    """Keep the module-level singleton from leaking consent between tests."""
    reset_consent_gate()
    yield
    reset_consent_gate()


def test_unconsented_target_raises_with_target_and_disclaimer():
    gate = ConsentGate()

    assert gate.is_consented("example.com") is False

    with pytest.raises(ConsentRequiredError) as exc_info:
        gate.require_consent("example.com")

    assert exc_info.value.target == "example.com"
    assert "example.com" in exc_info.value.prompt
    assert "LEGAL NOTICE" in exc_info.value.prompt
    assert "YES" in exc_info.value.prompt


def test_require_consent_passes_after_grant():
    gate = ConsentGate()

    record = gate.grant_consent("10.0.0.5", acknowledgement="i have permission")

    assert gate.is_consented("10.0.0.5") is True
    assert record.target == "10.0.0.5"
    assert record.user_acknowledgement == "i have permission"
    assert record.scope == "vulnerability assessment"
    # consented_at must be a real ISO timestamp
    datetime.fromisoformat(record.consented_at)

    # Should not raise now
    gate.require_consent("10.0.0.5")


def test_grant_consent_defaults_to_yes():
    gate = ConsentGate()
    record = gate.grant_consent("scanme.example")
    assert record.user_acknowledgement == "yes"


def test_target_keys_are_normalized_to_hostname():
    gate = ConsentGate()

    gate.grant_consent("HTTPS://Example.COM:8443/login?next=/admin")

    assert gate.is_consented("example.com") is True
    assert gate.is_consented("EXAMPLE.com") is True
    assert gate.is_consented("https://example.com/other/path") is True
    # The original target is preserved for the audit log
    assert gate.all_consented_targets() == ["HTTPS://Example.COM:8443/login?next=/admin"]


def test_consent_log_records_every_target():
    gate = ConsentGate()

    gate.grant_consent("a.example")
    gate.grant_consent("b.example", acknowledgement="authorized")

    log = gate.consent_log()
    assert {entry["target"] for entry in log} == {"a.example", "b.example"}
    assert all(entry["consented_at"] for entry in log)
    assert {entry["acknowledgement"] for entry in log} == {"yes", "authorized"}


def test_revoke_consent_removes_access():
    gate = ConsentGate()
    gate.grant_consent("a.example")
    gate.grant_consent("b.example")

    gate.revoke_consent("a.example")

    assert gate.is_consented("a.example") is False
    assert [entry["target"] for entry in gate.consent_log()] == ["b.example"]

    # Revoking a target that was never consented is a no-op, not an error
    gate.revoke_consent("never-consented.example")
    assert gate.is_consented("never-consented.example") is False


@pytest.mark.parametrize(
    "answer",
    ["yes", "Y", "Authorized", "I HAVE PERMISSION", "confirmed", "i own it", "proceed"],
)
def test_parse_user_answer_affirmative(answer):
    assert ConsentGate.parse_user_answer(answer) is True


@pytest.mark.parametrize("answer", ["no", "nope", "cancel", "", "I do not have permission"])
def test_parse_user_answer_negative(answer):
    assert ConsentGate.parse_user_answer(answer) is False


def test_singleton_is_shared_and_reset():
    gate = get_consent_gate()
    gate.grant_consent("shared.example")

    assert get_consent_gate() is gate
    assert get_consent_gate().is_consented("shared.example") is True

    reset_consent_gate()

    assert get_consent_gate().is_consented("shared.example") is False


def test_security_validator_requires_consent_then_allows_target(monkeypatch):
    """
    With a non-wildcard ALLOWED_TARGETS, an unknown host is blocked with a
    CONSENT_REQUIRED marker and is allowed once the ConsentGate records consent.
    """
    from backend.core.config import get_settings
    from backend.models.schemas import ToolCallRequest
    from backend.services.security.validator import SecurityValidator
    from backend.services.tool_registry.registry import create_registry

    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1")
    get_settings.cache_clear()
    try:
        validator = SecurityValidator(create_registry())
        request = ToolCallRequest(
            tool_id="nmap_scan",
            arguments={"target": "scanme.example", "profile": "quick"},
            target="scanme.example",
        )

        blocked = validator.validate(request)
        assert blocked.is_valid is False
        assert any("CONSENT_REQUIRED" in err for err in blocked.errors)

        get_consent_gate().grant_consent("scanme.example")

        allowed = validator.validate(request)
        assert allowed.is_valid is True, allowed.errors
    finally:
        get_settings.cache_clear()


def test_security_validator_skips_consent_for_allowlisted_target(monkeypatch):
    from backend.core.config import get_settings
    from backend.models.schemas import ToolCallRequest
    from backend.services.security.validator import SecurityValidator
    from backend.services.tool_registry.registry import create_registry

    monkeypatch.setenv("ALLOWED_TARGETS", "127.0.0.1,10.0.0.0/8")
    get_settings.cache_clear()
    try:
        validator = SecurityValidator(create_registry())

        loopback = validator.validate(
            ToolCallRequest(
                tool_id="nmap_scan",
                arguments={"target": "127.0.0.1", "profile": "quick"},
                target="127.0.0.1",
            )
        )
        cidr = validator.validate(
            ToolCallRequest(
                tool_id="nmap_scan",
                arguments={"target": "10.1.2.3", "profile": "quick"},
                target="10.1.2.3",
            )
        )

        assert loopback.is_valid is True, loopback.errors
        assert cidr.is_valid is True, cidr.errors
    finally:
        get_settings.cache_clear()
