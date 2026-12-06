import os
from pathlib import Path

import pytest

from the_hive import fleet_codex_system_cache as cache
from the_hive import server


PROTECTED = Path("/usr/libexec/the-hive-native/codex")


def test_exact_protected_configured_path_uses_existing_root_gate():
    # The protected O_PATH handle is checked separately after this selection.
    server._require_managed_codex_replacement_source(PROTECTED, PROTECTED)


@pytest.mark.parametrize("configured_digest", ["stock", "different", "race"])
def test_only_verified_stock_configuration_can_select_the_protected_replacement(
    tmp_path, monkeypatch, configured_digest,
):
    configured = tmp_path / "codex"
    configured.write_bytes(b"fixture executable, not executed")
    identity = configured.stat()
    configured.chmod(0o555)
    observed = []

    def measure(fd):
        observed.append(os.fstat(fd).st_ino)
        if configured_digest == "race":
            replacement = tmp_path / "replacement"
            replacement.write_bytes(b"other fixture")
            replacement.chmod(0o555)
            os.replace(replacement, configured)
        return ("0" * 64 if configured_digest == "different"
                else cache._NATIVE_X64_0174_SHA256)

    monkeypatch.setattr(cache, "native_codex_payload_digest", measure)
    if configured_digest == "stock":
        server._require_managed_codex_replacement_source(configured, PROTECTED)
    else:
        with pytest.raises(server.AgentError, match="managed_codex_replacement_unqualified"):
            server._require_managed_codex_replacement_source(configured, PROTECTED)
    assert observed == [identity.st_ino]
