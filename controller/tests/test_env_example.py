from pathlib import Path

from c2hunter_controller.config import Settings


def test_sample_env_does_not_override_export_limit_inheritance() -> None:
    sample = (Path(__file__).parents[2] / ".env.example").read_text()
    assignments = {
        line.partition("=")[0]
        for line in sample.splitlines()
        if line and not line.startswith("#") and "=" in line
    }

    assert "C2HUNTER_PCAP_EXPORT_MAX_BYTES" not in assignments
    assert "C2HUNTER_PCAP_EXPORT_SCAN_MAX_BYTES" not in assignments
    assert "C2HUNTER_PCAP_EXPORT_SCAN_MAX_PACKETS" not in assignments


def test_sample_env_supports_default_account_auth_without_legacy_login(monkeypatch) -> None:
    import os

    # Validate only the public template, never the operator's .env or credentials.
    for key in tuple(os.environ):
        if key.startswith("C2HUNTER_"):
            monkeypatch.delenv(key)
    sample = Path(__file__).parents[2] / ".env.example"
    settings = Settings(_env_file=sample, environment="development")
    assert settings.api_auth_required is True
    assert settings.account_auth_enabled is True
    assert settings.dev_login_enabled is False
    assert settings.auth_public_origin is None  # Explicit setup, no invented public origin.
    assert settings.auth_insecure_loopback_http is False
