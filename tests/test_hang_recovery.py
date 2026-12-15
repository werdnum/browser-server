from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from browser_handoff_service import registry as registry_mod
from browser_handoff_service.main import app, registry
from browser_handoff_service.models import AgentCommandRequest, SessionState, now_utc
from browser_handoff_service.runtime import (
    BrowserLaunchTimeoutError,
    PlaywrightBrowserWorker,
    RuntimeUnavailable,
)
from httpx import ASGITransport, AsyncClient

TEST_SERVICE_TOKEN = "test-service-token"


@pytest.fixture(autouse=True)
def reset_state(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BROWSER_RUNTIME", "fake")
    monkeypatch.setenv("BROWSER_HANDOFF_SERVICE_TOKEN", TEST_SERVICE_TOKEN)
    registry.sessions.clear()
    registry.locks.clear()
    registry.events.clear()
    registry.tokens.clear()
    registry.workers.clear()
    registry.consecutive_launch_timeouts = 0
    registry.last_launch_timeout_error = None


class _FakeDriverProc:
    def __init__(self, pid: int = 999999) -> None:
        self.pid = pid
        self.killed = False

    def kill(self) -> None:
        self.killed = True


def _fake_playwright_with_proc(
    proc: _FakeDriverProc,
    *,
    chromium: Any,
    stop_delay: float = 0.0,
) -> Any:
    stopped = False

    async def _stop() -> None:
        nonlocal stopped
        if stop_delay > 0:
            await asyncio.sleep(stop_delay)
        stopped = True

    transport = SimpleNamespace(_proc=proc)
    conn = SimpleNamespace(_transport=transport)
    impl_obj = SimpleNamespace(_connection=conn)
    pw = SimpleNamespace(chromium=chromium, stop=_stop, _impl_obj=impl_obj)
    pw.was_stopped = lambda: stopped
    return pw


@pytest.mark.asyncio
async def test_worker_start_times_out_and_cleans_up_profile_and_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BROWSER_CONTEXT_PERSISTENT", "1")
    monkeypatch.setenv("BROWSER_HEADED", "1")
    monkeypatch.setenv("BROWSER_REMOTE_MODE", "screencast")
    monkeypatch.setenv("BROWSER_LAUNCH_TIMEOUT_SECONDS", "0.05")
    monkeypatch.setenv("BROWSER_CLOSE_TIMEOUT_SECONDS", "0.05")

    proc = _FakeDriverProc()
    captured_profile_dirs: list[Path] = []

    class _HangingChromium:
        async def launch_persistent_context(self, profile_dir: str, **_kwargs: Any) -> Any:
            captured_profile_dirs.append(Path(profile_dir))
            await asyncio.sleep(5.0)
            raise AssertionError("unreachable")

    pw = _fake_playwright_with_proc(proc, chromium=_HangingChromium(), stop_delay=5.0)

    class _AsyncPlaywrightCtx:
        async def start(self) -> Any:
            return pw

    monkeypatch.setitem(
        sys.modules,
        "patchright.async_api",
        SimpleNamespace(async_playwright=_AsyncPlaywrightCtx, TimeoutError=RuntimeError, Error=RuntimeError),
    )
    monkeypatch.setattr(
        "browser_handoff_service.runtime.LocalNovncDisplay.start_xvfb_only",
        lambda self: (_ for _ in ()).throw(RuntimeUnavailable("no xvfb")),
    )
    monkeypatch.setattr("browser_handoff_service.runtime._child_pids", lambda _pid: [])

    worker = PlaywrightBrowserWorker("worker_timeout")
    with pytest.raises(BrowserLaunchTimeoutError, match="timed out"):
        await worker.start()

    assert worker.closed is True
    assert proc.killed is True
    assert len(captured_profile_dirs) == 1
    assert not captured_profile_dirs[0].exists()


@pytest.mark.asyncio
async def test_headless_ua_probe_hang_does_not_block_launch_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("BROWSER_CONTEXT_PERSISTENT", raising=False)
    monkeypatch.setenv("BROWSER_HEADED", "0")
    monkeypatch.setenv("BROWSER_LAUNCH_TIMEOUT_SECONDS", "0.05")
    monkeypatch.setenv("BROWSER_CLOSE_TIMEOUT_SECONDS", "0.05")

    proc = _FakeDriverProc()

    class _HangingPage:
        async def evaluate(self, _expr: str) -> Any:
            await asyncio.sleep(5.0)
            return ""

    class _HangingProbeContext:
        async def new_page(self) -> Any:
            return _HangingPage()

        async def close(self) -> None:
            await asyncio.sleep(5.0)

    class _HangingBrowser:
        async def new_context(self, **_kwargs: Any) -> Any:
            return _HangingProbeContext()

        async def close(self) -> None:
            await asyncio.sleep(5.0)

    class _StubChromium:
        async def launch(self, **_kwargs: Any) -> Any:
            return _HangingBrowser()

    pw = _fake_playwright_with_proc(proc, chromium=_StubChromium(), stop_delay=5.0)

    class _AsyncPlaywrightCtx:
        async def start(self) -> Any:
            return pw

    monkeypatch.setitem(
        sys.modules,
        "patchright.async_api",
        SimpleNamespace(async_playwright=_AsyncPlaywrightCtx, TimeoutError=RuntimeError, Error=RuntimeError),
    )
    monkeypatch.setattr("browser_handoff_service.runtime._child_pids", lambda _pid: [])

    worker = PlaywrightBrowserWorker("worker_ua_probe_hang", headed=False)
    t0 = time.monotonic()
    with pytest.raises(BrowserLaunchTimeoutError, match="timed out"):
        await worker.start()
    elapsed = time.monotonic() - t0

    assert elapsed < 1.0
    assert worker.closed is True
    assert proc.killed is True


@pytest.mark.asyncio
async def test_worker_start_cancellation_cleans_up_profile_and_driver(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BROWSER_CONTEXT_PERSISTENT", "1")
    monkeypatch.setenv("BROWSER_HEADED", "1")
    monkeypatch.setenv("BROWSER_REMOTE_MODE", "screencast")
    monkeypatch.setenv("BROWSER_LAUNCH_TIMEOUT_SECONDS", "5.0")
    monkeypatch.setenv("BROWSER_CLOSE_TIMEOUT_SECONDS", "0.05")

    proc = _FakeDriverProc()
    started = asyncio.Event()
    captured_profile_dirs: list[Path] = []

    class _HangingChromium:
        async def launch_persistent_context(self, profile_dir: str, **_kwargs: Any) -> Any:
            captured_profile_dirs.append(Path(profile_dir))
            started.set()
            await asyncio.sleep(5.0)
            raise AssertionError("unreachable")

    pw = _fake_playwright_with_proc(proc, chromium=_HangingChromium())

    class _AsyncPlaywrightCtx:
        async def start(self) -> Any:
            return pw

    monkeypatch.setitem(
        sys.modules,
        "patchright.async_api",
        SimpleNamespace(async_playwright=_AsyncPlaywrightCtx, TimeoutError=RuntimeError, Error=RuntimeError),
    )
    monkeypatch.setattr(
        "browser_handoff_service.runtime.LocalNovncDisplay.start_xvfb_only",
        lambda self: (_ for _ in ()).throw(RuntimeUnavailable("no xvfb")),
    )
    monkeypatch.setattr("browser_handoff_service.runtime._child_pids", lambda _pid: [])

    worker = PlaywrightBrowserWorker("worker_cancel")
    task = asyncio.create_task(worker.start())
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    assert worker.closed is True
    assert pw.was_stopped() is True
    assert len(captured_profile_dirs) == 1
    assert not captured_profile_dirs[0].exists()


@pytest.mark.asyncio
async def test_worker_close_force_kills_driver_on_hung_context_and_cleans_profile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("browser_handoff_service.runtime._child_pids", lambda _pid: [])
    profile_dir = tmp_path / "worker_stuck_profile"
    profile_dir.mkdir()
    (profile_dir / "SingletonLock").write_text("lock", encoding="utf-8")

    proc = _FakeDriverProc()
    display_closed = False

    class _HungContext:
        async def close(self) -> None:
            await asyncio.sleep(5.0)

    class _FakeDisplay:
        def close(self) -> None:
            nonlocal display_closed
            display_closed = True

    worker = PlaywrightBrowserWorker("worker_stuck_close")
    worker.close_timeout_seconds = 0.05
    worker._context = _HungContext()
    worker._playwright = _fake_playwright_with_proc(proc, chromium=None, stop_delay=5.0)
    worker._profile_dir = str(profile_dir)
    worker._display = cast(Any, _FakeDisplay())

    t0 = time.monotonic()
    await worker.close()
    elapsed = time.monotonic() - t0

    assert elapsed < 1.0
    assert worker.closed is True
    assert proc.killed is True
    assert display_closed is True
    assert not profile_dir.exists()


@pytest.mark.asyncio
async def test_hung_agent_command_fails_session_and_returns_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers = {"authorization": f"Bearer {TEST_SERVICE_TOKEN}"}
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        created = await client.post("/v1/sessions", headers=headers, json={"conversation_id": "conv_hang_cmd"})
        assert created.status_code == 200
        body = created.json()
        session_id = body["session_id"]
        worker_id = body["worker_id"]

        pw_worker = PlaywrightBrowserWorker(worker_id)
        pw_worker.command_timeout_seconds = 0.05
        pw_worker._page = SimpleNamespace(url="https://example.com/")

        async def _hang_dispatch(_req: AgentCommandRequest, _page: Any) -> dict[str, Any]:
            await asyncio.sleep(5.0)
            return {}

        monkeypatch.setattr(pw_worker, "_dispatch_command", _hang_dispatch)
        registry.workers[worker_id] = pw_worker

        res = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            headers=headers,
            json={"type": "snapshot", "args": {}},
        )
        assert res.status_code == 503
        assert "timed out" in res.json()["detail"]
        assert registry.sessions[session_id].state == SessionState.FAILED
        assert pw_worker.closed is True


@pytest.mark.asyncio
async def test_hung_frame_protection_inside_command_timeout_fails_session_and_returns_503(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    headers = {"authorization": f"Bearer {TEST_SERVICE_TOKEN}"}
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        created = await client.post("/v1/sessions", headers=headers, json={"conversation_id": "conv_hang_mask"})
        assert created.status_code == 200
        body = created.json()
        session_id = body["session_id"]
        worker_id = body["worker_id"]

        pw_worker = PlaywrightBrowserWorker(worker_id, mask_protected=True)
        pw_worker.command_timeout_seconds = 0.05
        pw_worker._page = SimpleNamespace(url="https://example.com/")

        async def _hang_frame_protection(_page: Any) -> None:
            await asyncio.sleep(5.0)

        monkeypatch.setattr(pw_worker, "_apply_frame_protection", _hang_frame_protection)
        registry.workers[worker_id] = pw_worker

        res = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            headers=headers,
            json={"type": "snapshot", "args": {}},
        )
        assert res.status_code == 503
        assert "timed out" in res.json()["detail"]
        assert registry.sessions[session_id].state == SessionState.FAILED
        assert pw_worker.closed is True


@pytest.mark.asyncio
async def test_close_cancelled_by_shutdown_budget_still_force_kills_and_cleans_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("browser_handoff_service.runtime._child_pids", lambda _pid: [])
    headers = {"authorization": f"Bearer {TEST_SERVICE_TOKEN}"}
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        created = (await client.post("/v1/sessions", headers=headers, json={"conversation_id": "cancel_close"})).json()

        profile_dir = tmp_path / "worker_cancel_profile"
        profile_dir.mkdir()
        download_dir = tmp_path / "worker_cancel_downloads"
        download_dir.mkdir()
        proc = _FakeDriverProc()
        display_closed = False

        class _SlowClose:
            async def close(self) -> None:
                await asyncio.sleep(5.0)

        class _FakeDisplay:
            def close(self) -> None:
                nonlocal display_closed
                display_closed = True

        pw_worker = PlaywrightBrowserWorker(created["worker_id"])
        pw_worker.close_timeout_seconds = 0.2
        pw_worker._context = cast(Any, _SlowClose())
        pw_worker._browser = cast(Any, _SlowClose())
        pw_worker._playwright = _fake_playwright_with_proc(proc, chromium=None, stop_delay=5.0)
        pw_worker._profile_dir = str(profile_dir)
        pw_worker._downloads._dir = str(download_dir)
        pw_worker._display = cast(Any, _FakeDisplay())
        registry.workers[created["worker_id"]] = pw_worker

        # Shutdown budget expires before context.close() finishes, cancelling worker.close().
        await registry.close_all(timeout_seconds=0.05)

        assert proc.killed is True
        assert display_closed is True
        assert not profile_dir.exists()
        assert not download_dir.exists()


@pytest.mark.asyncio
async def test_healthz_flips_to_503_after_consecutive_launch_timeouts_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("BROWSER_UNHEALTHY_LAUNCH_TIMEOUTS", "2")
    headers = {"authorization": f"Bearer {TEST_SERVICE_TOKEN}"}
    outcomes: list[Exception | None] = [
        RuntimeUnavailable("non-timeout config error"),
        BrowserLaunchTimeoutError("browser launch timed out after 45.0s"),
        BrowserLaunchTimeoutError("browser launch timed out after 45.0s"),
        None,
    ]

    class _ControlledWorker:
        def __init__(self, worker_id: str) -> None:
            self.worker_id = worker_id
            self.closed = False
            self.remote_url = None
            self.supports_cdp_screencast = False

        def set_download_callback(self, _cb: Any) -> None:
            return

        async def start(self) -> None:
            outcome = outcomes.pop(0)
            if outcome is not None:
                raise outcome

        async def close(self) -> None:
            self.closed = True

    monkeypatch.setattr(registry_mod, "make_worker", lambda worker_id, **_kw: _ControlledWorker(worker_id))

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Non-timeout RuntimeUnavailable does NOT count as a launch timeout.
        r0 = await client.post("/v1/sessions", headers=headers, json={"conversation_id": "c0"})
        assert r0.status_code == 503
        h0 = await client.get("/healthz")
        assert h0.status_code == 200
        assert h0.json()["consecutive_launch_timeouts"] == 0

        # First launch timeout: still below threshold (1/2).
        r1 = await client.post("/v1/sessions", headers=headers, json={"conversation_id": "c1"})
        assert r1.status_code == 503
        h1 = await client.get("/healthz")
        assert h1.status_code == 200
        assert h1.json()["consecutive_launch_timeouts"] == 1

        # Second consecutive launch timeout: /healthz flips to 503.
        r2 = await client.post("/v1/sessions", headers=headers, json={"conversation_id": "c2"})
        assert r2.status_code == 503
        h2 = await client.get("/healthz")
        assert h2.status_code == 503
        assert h2.json()["ok"] is False
        assert h2.json()["consecutive_launch_timeouts"] == 2
        assert h2.json()["reason"] == "consecutive_launch_timeouts"

        # Successful launch resets consecutive counter and restores /healthz 200.
        r3 = await client.post("/v1/sessions", headers=headers, json={"conversation_id": "c3"})
        assert r3.status_code == 200
        h3 = await client.get("/healthz")
        assert h3.status_code == 200
        assert h3.json()["ok"] is True
        assert h3.json()["consecutive_launch_timeouts"] == 0


@pytest.mark.asyncio
async def test_reap_expired_skips_locked_session_and_reaps_others() -> None:
    headers = {"authorization": f"Bearer {TEST_SERVICE_TOKEN}"}
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        s1 = (await client.post("/v1/sessions", headers=headers, json={"conversation_id": "locked"})).json()[
            "session_id"
        ]
        s2 = (await client.post("/v1/sessions", headers=headers, json={"conversation_id": "unlocked"})).json()[
            "session_id"
        ]
        past = now_utc() - timedelta(minutes=1)
        registry.sessions[s1].idle_expires_at = past
        registry.sessions[s2].idle_expires_at = past

        async with registry.locks[s1]:
            reaped = await registry.reap_expired()
            assert reaped == [s2]
            assert registry.sessions[s2].state == SessionState.EXPIRED
            assert registry.sessions[s1].state == SessionState.AGENT_ACTIVE


@pytest.mark.asyncio
async def test_close_all_bounds_shutdown_when_one_worker_hangs() -> None:
    headers = {"authorization": f"Bearer {TEST_SERVICE_TOKEN}"}
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        s_hang = (await client.post("/v1/sessions", headers=headers, json={"conversation_id": "hang"})).json()
        s_ok = (await client.post("/v1/sessions", headers=headers, json={"conversation_id": "ok"})).json()

        class _HungCloseWorker:
            closed = False

            async def close(self) -> None:
                await asyncio.sleep(5.0)

        registry.workers[s_hang["worker_id"]] = cast(Any, _HungCloseWorker())
        ok_worker = registry.workers[s_ok["worker_id"]]

        t0 = time.monotonic()
        await registry.close_all(timeout_seconds=0.1)
        elapsed = time.monotonic() - t0

        assert elapsed < 1.0
        assert ok_worker.closed is True


def test_macos_watchdog_restarts_after_consecutive_failures_and_resets_on_recovery(tmp_path: Path) -> None:
    script_src = Path(__file__).resolve().parents[1] / "scripts" / "macos" / "watchdog.sh"

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    kickstart_log = tmp_path / "launchctl.log"
    launchctl_stub = bin_dir / "launchctl"
    launchctl_stub.write_text(
        f'#!/usr/bin/env bash\necho "$@" >> "{kickstart_log}"\n',
        encoding="utf-8",
    )
    launchctl_stub.chmod(0o755)

    # Sequence of (status_code, body) responses returned by the stub health server.
    responses: list[tuple[int, dict[str, Any]]] = [
        (200, {"ok": True, "active_sessions": 0}),
        (503, {"ok": False, "reason": "consecutive_launch_timeouts"}),
        (200, {"ok": True, "active_sessions": 0}),
        (503, {"ok": False, "reason": "consecutive_launch_timeouts"}),
        (503, {"ok": False, "reason": "consecutive_launch_timeouts"}),
    ]

    class _HealthHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            status, payload = responses.pop(0) if len(responses) > 1 else responses[0]
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: Any) -> None:
            del format, args
            return

    server = HTTPServer(("127.0.0.1", 0), _HealthHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        env = {
            **os.environ,
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "BROWSER_SERVER_STATE_DIR": str(tmp_path / "state"),
            "BROWSER_SERVER_ENV_FILE": str(tmp_path / "nonexistent.env"),
            "BROWSER_SERVER_HEALTH_URL": f"http://127.0.0.1:{port}/healthz",
            "BROWSER_SERVER_WATCHDOG_FAILURES": "2",
            "BROWSER_SERVER_WATCHDOG_TIMEOUT": "2",
            "BROWSER_SERVER_SKIP_ORPHAN_CLEANUP": "1",
            "BROWSER_SERVER_MIN_FREE_MB": "0",
        }
        # 1. Healthy probe: no restart.
        subprocess.run(["bash", str(script_src)], env=env, check=True, capture_output=True, text=True)
        assert not kickstart_log.exists()

        # 2. Single 503 failure: below threshold, no restart yet.
        subprocess.run(["bash", str(script_src)], env=env, check=True, capture_output=True, text=True)
        assert not kickstart_log.exists()
        assert (tmp_path / "state" / "watchdog.failures").read_text(encoding="utf-8").strip() == "1"

        # 3. Healthy probe resets failure counter.
        subprocess.run(["bash", str(script_src)], env=env, check=True, capture_output=True, text=True)
        assert not kickstart_log.exists()
        assert (tmp_path / "state" / "watchdog.failures").read_text(encoding="utf-8").strip() == "0"

        # 4. First of two consecutive 503 failures: still no restart.
        subprocess.run(["bash", str(script_src)], env=env, check=True, capture_output=True, text=True)
        assert not kickstart_log.exists()

        # 5. Second consecutive 503 failure: restarts via launchctl kickstart -k and resets counter.
        subprocess.run(["bash", str(script_src)], env=env, check=True, capture_output=True, text=True)
        assert "kickstart -k" in kickstart_log.read_text(encoding="utf-8")
        assert (tmp_path / "state" / "watchdog.failures").read_text(encoding="utf-8").strip() == "0"
    finally:
        server.shutdown()
        thread.join(timeout=5)
