from contextlib import ExitStack
from dataclasses import replace
import os
from types import SimpleNamespace

import pytest

from the_hive import queen_start_authorization as grant
from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer
from the_hive.native_original import NativeBindingError


@pytest.mark.parametrize(
    "drift", (None, "worker", "owner", "unsealed", "expired", "inheritable"),
)
def test_queen_start_authorization_is_sealed_root_owned_and_peer_bound(
    monkeypatch, drift,
):
    peer = GatewaySocketPeer(123, 1000, 1000, 5, 6)
    issued = 100_000_000_000
    with ExitStack() as held:
        # Use real Linux seals. Simulate root ownership on an unprivileged runner.
        def fstat(descriptor):
            status = os.fstat(descriptor)
            return SimpleNamespace(
                st_uid=1000 if drift == "owner" else 0,
                st_nlink=status.st_nlink, st_mode=status.st_mode,
                st_size=status.st_size,
            )

        def memfd(name, flags):
            return os.memfd_create(name, flags)

        monkeypatch.setattr(grant, "os", SimpleNamespace(
            geteuid=lambda: 0, fstat=fstat, memfd_create=memfd, write=os.write,
            pread=os.pread, close=os.close, MFD_CLOEXEC=os.MFD_CLOEXEC,
            MFD_ALLOW_SEALING=os.MFD_ALLOW_SEALING,
            get_inheritable=os.get_inheritable,
        ))
        monkeypatch.setattr(grant, "monotonic_ns", lambda: issued)
        if drift == "unsealed":
            descriptor = os.memfd_create(
                "unsealed-authorization", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
            )
        else:
            descriptor = grant.seal_queen_start_authorization(
                "queen-repo", "repo", peer,
            )
        held.callback(os.close, descriptor)

        if drift == "worker":
            peer = replace(peer, pidfs_inode=9)
        elif drift == "expired":
            monkeypatch.setattr(grant, "monotonic_ns", lambda: issued + 10_000_000_000)
        elif drift == "inheritable":
            os.set_inheritable(descriptor, True)
        if drift is not None:
            with pytest.raises(
                NativeBindingError, match="queen_start_authorization_invalid",
            ):
                grant.read_queen_start_authorization(descriptor, peer)
            return
        observed = grant.read_queen_start_authorization(descriptor, peer)
        assert observed == grant.QueenStartAuthorization(
            observed.request_id, "queen-repo", "repo", peer, issued,
        )
        with pytest.raises(PermissionError):
            os.pwrite(descriptor, b"x", 0)
