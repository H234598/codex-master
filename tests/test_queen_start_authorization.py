from contextlib import ExitStack
from dataclasses import replace
import errno
import fcntl
import os
import socket
from types import SimpleNamespace

import pytest

from the_hive import queen_start_authorization as grant
from the_hive.dynamic_teamlead_gateway_socket import GatewaySocketPeer
from the_hive.native_original import NativeBindingError


@pytest.mark.parametrize(
    "drift", (None, "worker", "owner", "unsealed", "expired", "inheritable", "label"),
)
def test_queen_start_authorization_is_sealed_root_owned_and_peer_bound(
    monkeypatch, tmp_path, drift,
):
    peer = GatewaySocketPeer(123, 1000, 1000, 5, 6)
    issued = 100_000_000_000
    enforce = tmp_path / "enforce"
    enforce.write_text("1")
    monkeypatch.setattr(grant, "_SELINUX_ENFORCE", enforce)
    labels = {}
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

        def file_identity(descriptor):
            info = os.fstat(descriptor)
            return info.st_dev, info.st_ino

        def setxattr(descriptor, property_name, label):
            assert property_name == "security.selinux"
            assert label == b"system_u:object_r:the_hive_control_gateway_binding_t:s0\0"
            labels[file_identity(descriptor)] = label

        monkeypatch.setattr(grant, "os", SimpleNamespace(
            geteuid=lambda: 0, fstat=fstat, memfd_create=memfd, write=os.write,
            pread=os.pread, close=os.close, open=os.open,
            O_RDONLY=os.O_RDONLY, O_CLOEXEC=os.O_CLOEXEC, MFD_CLOEXEC=os.MFD_CLOEXEC,
            MFD_ALLOW_SEALING=os.MFD_ALLOW_SEALING,
            get_inheritable=os.get_inheritable,
            setxattr=setxattr, getxattr=lambda descriptor, _: labels[file_identity(descriptor)],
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
        elif drift == "label":
            labels[file_identity(descriptor)] = b"system_u:object_r:tmpfs_t:s0\0"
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
        assert fcntl.fcntl(descriptor, fcntl.F_GETFL) & os.O_ACCMODE == os.O_RDONLY
        with pytest.raises(OSError) as exc:
            os.pwrite(descriptor, b"x", 0)
        assert exc.value.errno == errno.EBADF


@pytest.mark.skipif(os.getuid() == 0, reason="The Gateway caller is non-root")
@pytest.mark.parametrize("drift", (
    None, "worker", "request", "fd", "resume", "sealed_resume", "review", "sealed_review", "both",
    "delivery", "answer_only", "sealed_delivery", "delivery_and_resume",
))
def test_gateway_reads_only_the_connected_workers_start_scope(
    monkeypatch, tmp_path, drift,
):
    monkeypatch.setattr(grant, "_SELINUX_ENFORCE", tmp_path / "disabled")
    with ExitStack() as held:
        pid = os.getpid()
        pidfd = os.pidfd_open(pid)
        held.callback(os.close, pidfd)
        status = os.fstat(pidfd)
        peer = GatewaySocketPeer(
            pid, os.getuid(), os.getgid(), status.st_dev, status.st_ino,
        )
        deadline = grant.monotonic_ns() + 4_000_000_000
        scope = grant.QueenStartAuthorization(
            "b" * 32, "queen", "repository", peer, grant.monotonic_ns(),
        )
        thread_id = "019de489-f2de-7e78-9aef-9753d389f710"
        delivery = grant.QueenWorkerDelivery("c" * 32, "tl-" + "d" * 32, answer_only=drift == "answer_only")
        stored = scope
        if drift == "worker":
            stored = replace(
                scope, worker=replace(peer, pidfs_inode=peer.pidfs_inode + 1),
            )
        elif drift == "request":
            stored = replace(scope, request_id="c" * 32)
        elif drift == "sealed_resume":
            stored = replace(scope, resume_thread_id=thread_id)
        elif drift == "sealed_review":
            stored = replace(scope, review_assignment_id=thread_id)
        elif drift == "sealed_delivery":
            stored = replace(scope, worker_delivery=delivery)
        sealed = os.memfd_create("start-scope", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        held.callback(os.close, sealed)
        os.write(sealed, grant.encode_queen_start_authorization(stored))
        if drift != "fd":
            fcntl.fcntl(sealed, fcntl.F_ADD_SEALS, grant._SEALS)

        def fstat(descriptor):
            info = os.fstat(descriptor)
            assert os.path.samestat(info, os.fstat(sealed))
            return SimpleNamespace(
                st_uid=0, st_nlink=info.st_nlink,
                st_mode=info.st_mode, st_size=info.st_size,
            )

        monkeypatch.setattr(grant, "os", SimpleNamespace(
            fstat=fstat, get_inheritable=os.get_inheritable,
            pread=os.pread, close=os.close,
        ))
        caller, gateway = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        for side in (caller, gateway):
            held.enter_context(side)
            side.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        options = {
            "resume_thread_id": thread_id if drift in {"resume", "both", "delivery_and_resume"} else None,
            "review_assignment_id": thread_id if drift in {"review", "both"} else None,
            "worker_delivery": delivery if drift in {"delivery", "answer_only", "delivery_and_resume"} else None,
        }
        if drift in {"both", "delivery_and_resume"}:
            with pytest.raises(NativeBindingError, match="queen_start_authorization_invalid"):
                grant.send_gateway_queen_start_authorization(
                    caller, scope, sealed, deadline_ns=deadline, **options,
                )
            gateway.setblocking(False)
            with pytest.raises(BlockingIOError):
                gateway.recv(1)
            return
        grant.send_gateway_queen_start_authorization(caller, scope, sealed, deadline_ns=deadline, **options)
        if drift in (None, "resume", "review", "delivery", "answer_only"):
            with grant.lease_gateway_queen_start_authorization(
                gateway, deadline_ns=deadline,
            ) as observed:
                assert observed == replace(scope, **options)
                assert grant.decode_queen_start_authorization(
                    grant.encode_queen_start_authorization(observed)
                ) == observed
        else:
            with pytest.raises(
                NativeBindingError, match="queen_start_authorization_invalid",
            ):
                with grant.lease_gateway_queen_start_authorization(
                    gateway, deadline_ns=deadline,
                ):
                    pytest.fail("unqualified Gateway start authorization")
