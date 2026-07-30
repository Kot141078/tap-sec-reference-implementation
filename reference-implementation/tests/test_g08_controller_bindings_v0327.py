from pathlib import Path

import pytest

from tapsec.m4.g08_controller import proc_start_ticks


def test_proc_stat_parser_handles_spaces_in_comm(tmp_path):
    proc = tmp_path / "123"
    proc.mkdir()
    # pid, comm, then fields 3..22. starttime is the 20th suffix item.
    suffix = ["S"] + [str(i) for i in range(4, 22)] + ["987654"]
    (proc / "stat").write_text("123 (qemu system test) " + " ".join(suffix) + "\n")
    assert proc_start_ticks(123, proc_root=tmp_path) == 987654


def test_proc_stat_parser_fails_closed(tmp_path):
    proc = tmp_path / "123"
    proc.mkdir()
    (proc / "stat").write_text("broken")
    with pytest.raises(Exception):
        proc_start_ticks(123, proc_root=tmp_path)


def test_qmp_identity_roundtrip(tmp_path):
    import json
    import socket
    import threading

    from tapsec.m4.g08_controller import qmp_identity

    sock_path = tmp_path / "qmp.sock"
    ready = threading.Event()

    def server():
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(sock_path))
        srv.listen(1)
        ready.set()
        conn, _ = srv.accept()
        stream = conn.makefile("rwb", buffering=0)
        stream.write(b'{"QMP":{"version":{"qemu":{"major":8,"minor":2,"micro":2},"package":""},"capabilities":[]}}\r\n')
        for response in [
            {"return": {}},
            {"return": {"name": "katy-test"}},
            {"return": {"running": True, "singlestep": False, "status": "running"}},
        ]:
            stream.readline()
            stream.write((json.dumps(response) + "\r\n").encode())
        conn.close()
        srv.close()

    thread = threading.Thread(target=server, daemon=True)
    thread.start()
    assert ready.wait(2)
    result = qmp_identity(sock_path)
    assert result["name"] == "katy-test"
    assert result["status"]["running"] is True
    thread.join(timeout=2)


def test_capture_start_context_uses_fresh_binding(monkeypatch, tmp_path):
    from tapsec.m4 import g08_controller

    monkeypatch.setattr(
        g08_controller,
        "validate_qemu_binding",
        lambda **_: {
            "pid": 42,
            "start_ticks": 100,
            "exe": "/usr/bin/qemu-system-x86_64",
            "cmdline_sha256": "a" * 64,
            "qmp_socket": "/tmp/qmp.sock",
            "qmp_socket_dev": 1,
            "qmp_socket_inode": 2,
            "qmp_name": "katy-v0327",
            "qmp_status": {"running": True, "status": "running"},
            "overlay_path": "/tmp/katy.qcow2",
        },
    )
    output = tmp_path / "context.json"
    result = g08_controller.capture_start_context(
        output=output,
        run_id="run-v0327",
        lineage_id="urn:uuid:6a711935-1359-4382-a1ad-31f5aefd9782",
        fixture_id="M4-FX-24",
        pid=42,
        qmp_socket=Path("/tmp/qmp.sock"),
        expected_qmp_name="katy-v0327",
        overlay_path=Path("/tmp/katy.qcow2"),
    )
    assert output.is_file()
    assert result["qemu_binding"]["start_ticks"] == 100
    assert len(result["qemu_binding"]["start_nonce"]) == 64


def test_pidfd_timeout_preserves_signal_delivery(monkeypatch):
    import subprocess

    from tapsec.m4 import g08_controller

    class EmptyPoll:
        def register(self, *_args, **_kwargs):
            return None

        def poll(self, _timeout):
            return []

    child = subprocess.Popen(["sleep", "60"])
    try:
        ticks = g08_controller.proc_start_ticks(child.pid)
        monkeypatch.setattr(g08_controller.select, "poll", EmptyPoll)
        with pytest.raises(g08_controller.G08SignalOutcomeError) as caught:
            g08_controller._pidfd_kill_and_wait(child.pid, expected_start_ticks=ticks, timeout=0.01)
        assert caught.value.evidence["pidfd_send_signal"] == "SIGKILL"
        assert caught.value.evidence["process_exited"] is False
        child.wait(timeout=5)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
