from __future__ import annotations

import asyncio
import hashlib

import anyio
import pytest
from browser_handoff_service import main
from browser_handoff_service.downloads import (
    DownloadNotFoundError,
    DownloadValidationError,
    SessionDownloadStore,
    content_disposition_header,
    download_source_origin,
    guess_download_mime_type,
    redact_download_url,
    sanitize_download_filename,
    validate_download_id,
)
from browser_handoff_service.main import app, registry
from browser_handoff_service.runtime import FakeBrowserWorker
from httpx import ASGITransport, AsyncClient

TEST_SERVICE_TOKEN = "test-service-token"


@pytest.fixture(autouse=True)
def clear_registry():
    for attr in ("sessions", "locks", "events", "tokens", "workers", "jar_locks"):
        getattr(registry, attr).clear()
    main._jwks_client = None
    yield
    for attr in ("sessions", "locks", "events", "tokens", "workers", "jar_locks"):
        getattr(registry, attr).clear()
    main._jwks_client = None


def _headers() -> dict[str, str]:
    return {"authorization": f"Bearer {TEST_SERVICE_TOKEN}"}


# --- helper unit tests ----------------------------------------------------


def test_sanitize_download_filename():
    assert sanitize_download_filename("transactions-2026.csv") == "transactions-2026.csv"
    assert sanitize_download_filename("../../etc/passwd") == "passwd"
    assert sanitize_download_filename(r"C:\Users\bob\statement.ofx") == "statement.ofx"
    assert sanitize_download_filename("bad\r\nheader: evil\x00.csv") == "badheader: evil.csv"
    assert sanitize_download_filename("...") == "download"
    assert sanitize_download_filename("") == "download"
    assert sanitize_download_filename(None) == "download"
    long_name = "a" * 250 + ".csv"
    sanitized = sanitize_download_filename(long_name)
    assert len(sanitized) == 200
    assert sanitized.endswith(".csv")


def test_redact_download_url_and_origin():
    assert (
        redact_download_url("https://bank.example/export.csv?token=secret&account=123#frag")
        == "https://bank.example/export.csv"
    )
    assert redact_download_url("blob:https://bank.example/550e8400-e29b-41d4") == "blob:https://bank.example"
    assert redact_download_url("data:text/csv;base64,c2VjcmV0") == "data:"
    assert redact_download_url(None) is None

    assert download_source_origin("https://bank.example:8443/export.csv?token=x") == "https://bank.example:8443"
    assert download_source_origin("blob:https://bank.example/uuid") == "https://bank.example"
    assert download_source_origin("data:text/csv,a,b") is None


def test_guess_download_mime_type():
    assert guess_download_mime_type("transactions.csv", b"Date,Amount\n") == "text/csv"
    assert guess_download_mime_type("statement.ofx", b"OFXHEADER:100\n") == "application/x-ofx"
    assert guess_download_mime_type("statement.qfx", b"OFXHEADER:100\n") == "application/x-ofx"
    assert guess_download_mime_type("transactions.qif", b"!Type:Bank\n") == "application/x-qif"
    # Magic bytes override misleading filename extension for binary formats
    assert guess_download_mime_type("statement.txt", b"%PDF-1.7\n...") == "application/pdf"
    assert guess_download_mime_type("img.bin", b"\x89PNG\r\n\x1a\n...") == "image/png"
    assert guess_download_mime_type("archive.bin", b"PK\x03\x04...") == "application/zip"
    assert guess_download_mime_type("unknown.unknownext", b"opaque") == "application/octet-stream"


def test_content_disposition_header_safe():
    header = content_disposition_header('bank "nov";\r\n2026.csv')
    assert "\r" not in header and "\n" not in header
    assert header.startswith('attachment; filename="')
    assert "filename*=UTF-8''" in header


def test_validate_download_id():
    valid = "dl_" + "a" * 32
    assert validate_download_id(valid) == valid
    for bad in ("dl_short", "../etc/passwd", "dl_" + "z" * 32, "jar_" + "a" * 32, ""):
        with pytest.raises(DownloadValidationError):
            validate_download_id(bad)


# --- HTTP API & session lifecycle tests (FakeBrowserWorker) ---------------


async def _create_session(client: AsyncClient, **extra) -> tuple[str, FakeBrowserWorker]:
    payload = {"conversation_id": "conv_dl", "interface_type": "web", **extra}
    resp = await client.post("/v1/sessions", json=payload, headers=_headers())
    assert resp.status_code == 200, resp.text
    body = resp.json()
    session_id = body["session_id"]
    worker = registry.workers[body["worker_id"]]
    assert isinstance(worker, FakeBrowserWorker)
    return session_id, worker


@pytest.mark.asyncio
async def test_click_triggers_download_inline_notification_sse_and_content_fetch():
    csv_bytes = b"Date,Description,Amount\n2026-11-01,Grocery Store,-42.50\n"
    expected_sha = hashlib.sha256(csv_bytes).hexdigest()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        session_id, worker = await _create_session(client)
        await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "navigate", "args": {"url": "https://bank.example/accounts"}},
            headers=_headers(),
        )
        snap = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "snapshot", "args": {"next_ref": 1}},
            headers=_headers(),
        )
        ref = snap.json()["result"]["roots"][0]["ref"]
        assert "downloads" not in snap.json()["result"]

        worker.click_downloads.append(
            {
                "filename": "transactions-nov-2026.csv",
                "content": csv_bytes,
                "url": "https://bank.example/export.csv?token=secret123",
            }
        )

        click_resp = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "click", "args": {"ref": ref}},
            headers=_headers(),
        )
        assert click_resp.status_code == 200
        click_result = click_resp.json()["result"]
        assert "downloads" in click_result
        assert len(click_result["downloads"]) == 1
        dl = click_result["downloads"][0]
        dl_id = dl["download_id"]
        assert dl["suggested_filename"] == "transactions-nov-2026.csv"
        assert dl["url_redacted"] == "https://bank.example/export.csv"
        assert "secret123" not in (dl["url_redacted"] or "")
        assert dl["state"] == "completed"
        assert dl["size_bytes"] == len(csv_bytes)
        assert dl["mime_type"] == "text/csv"
        assert dl["sha256"] == expected_sha

        # Subsequent snapshot also includes the session's downloads
        snap2 = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "snapshot", "args": {"next_ref": 2}},
            headers=_headers(),
        )
        assert len(snap2.json()["result"]["downloads"]) == 1
        assert snap2.json()["result"]["downloads"][0]["download_id"] == dl_id

        # SSE event log contains download_completed with redacted metadata
        events = registry.events[session_id]
        dl_events = [e for e in events if e.event_type == "download_completed"]
        assert len(dl_events) == 1
        assert dl_events[0].metadata["download_id"] == dl_id
        assert dl_events[0].metadata["url_redacted"] == "https://bank.example/export.csv"

        # GET /downloads lists the download
        list_resp = await client.get(f"/v1/sessions/{session_id}/downloads", headers=_headers())
        assert list_resp.status_code == 200
        assert list_resp.json()["session_id"] == session_id
        assert len(list_resp.json()["downloads"]) == 1
        assert list_resp.json()["downloads"][0]["download_id"] == dl_id

        # GET /downloads/{id} returns metadata
        meta_resp = await client.get(f"/v1/sessions/{session_id}/downloads/{dl_id}", headers=_headers())
        assert meta_resp.status_code == 200
        assert meta_resp.json()["download_id"] == dl_id

        # GET /downloads/{id}/content streams raw bytes + security headers
        content_resp = await client.get(f"/v1/sessions/{session_id}/downloads/{dl_id}/content", headers=_headers())
        assert content_resp.status_code == 200
        assert content_resp.content == csv_bytes
        assert content_resp.headers["content-type"].startswith("text/csv")
        assert 'filename="transactions-nov-2026.csv"' in content_resp.headers["content-disposition"]
        assert content_resp.headers["x-content-type-options"] == "nosniff"
        assert content_resp.headers["cache-control"] == "no-store"
        assert content_resp.headers["x-download-id"] == dl_id
        assert content_resp.headers["x-download-sha256"] == expected_sha

        # DELETE /downloads/{id} removes the file and metadata
        del_resp = await client.delete(f"/v1/sessions/{session_id}/downloads/{dl_id}", headers=_headers())
        assert del_resp.status_code == 200
        assert del_resp.json()["download_id"] == dl_id

        missing = await client.get(f"/v1/sessions/{session_id}/downloads/{dl_id}", headers=_headers())
        assert missing.status_code == 404
        assert missing.json()["detail"] == "unknown download"


@pytest.mark.asyncio
async def test_navigate_direct_download_and_wait_seconds_for_in_progress():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        session_id, worker = await _create_session(client)
        worker.url_downloads["https://bank.example/direct.ofx"] = {
            "filename": "october.ofx",
            "content": b"OFXHEADER:100\nDATA:OFXSGML\n",
        }
        nav = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "navigate", "args": {"url": "https://bank.example/direct.ofx"}},
            headers=_headers(),
        )
        assert nav.status_code == 200
        res = nav.json()["result"]
        assert res["download_started"] is True
        assert res["downloads"][0]["mime_type"] == "application/x-ofx"

        # Start an in_progress download and verify wait_seconds blocks until completion
        pending = worker.register_download("slow.csv", None, state="in_progress")
        # Without waiting, content returns 409 Conflict
        not_ready = await client.get(
            f"/v1/sessions/{session_id}/downloads/{pending.download_id}/content",
            headers=_headers(),
        )
        assert not_ready.status_code == 409

        async def _finish_later() -> None:
            await asyncio.sleep(0.05)
            worker.complete_download(pending.download_id, b"a,b\n1,2\n")

        finisher = asyncio.create_task(_finish_later())
        try:
            ready_resp = await client.get(
                f"/v1/sessions/{session_id}/downloads/{pending.download_id}/content?wait_seconds=5",
                headers=_headers(),
            )
            assert ready_resp.status_code == 200
            assert ready_resp.content == b"a,b\n1,2\n"
        finally:
            await finisher


@pytest.mark.asyncio
async def test_failed_download_oversized_and_malformed_id():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        session_id, worker = await _create_session(client)

        bad_resp = await client.get(f"/v1/sessions/{session_id}/downloads/not-a-valid-id", headers=_headers())
        assert bad_resp.status_code == 400

        failed = worker.register_download("broken.pdf", None, state="failed", error="network interrupted")
        meta = await client.get(f"/v1/sessions/{session_id}/downloads/{failed.download_id}", headers=_headers())
        assert meta.status_code == 200
        assert meta.json()["state"] == "failed"
        assert meta.json()["error"] == "network interrupted"

        content = await client.get(
            f"/v1/sessions/{session_id}/downloads/{failed.download_id}/content", headers=_headers()
        )
        assert content.status_code == 409
        assert "network interrupted" in content.json()["detail"]


@pytest.mark.asyncio
async def test_size_and_count_limits_enforced(monkeypatch):
    monkeypatch.setenv("BROWSER_DOWNLOAD_MAX_BYTES", "10")
    monkeypatch.setenv("BROWSER_DOWNLOAD_SESSION_MAX_BYTES", "15")
    monkeypatch.setenv("BROWSER_DOWNLOAD_MAX_COUNT", "3")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        session_id, worker = await _create_session(client)

        # Over per-file max -> marked failed, no content stored
        too_big = worker.register_download("big.csv", b"01234567890")
        assert too_big.state == "failed"
        assert "max file size" in (too_big.error or "")

        # Within per-file and session max -> succeeds (8 bytes)
        ok = worker.register_download("ok.csv", b"12345678")
        assert ok.state == "completed"

        # Second file pushes session total past 15 -> marked failed
        over_session = worker.register_download("second.csv", b"12345678")
        assert over_session.state == "failed"
        assert "session total" in (over_session.error or "")

        # Fourth download hits max count
        with pytest.raises(DownloadValidationError):
            worker.register_download("fourth.csv", b"1")

        # Deleting the 8-byte file reclaims session quota & count
        del_resp = await client.delete(f"/v1/sessions/{session_id}/downloads/{ok.download_id}", headers=_headers())
        assert del_resp.status_code == 200
        ok2 = worker.register_download("ok2.csv", b"12345678")
        assert ok2.state == "completed"


@pytest.mark.asyncio
async def test_lease_enforcement_authenticated_site_and_sanitized_resume():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        # Authenticated-site / readback_protected session allows in-scope downloads (bank use case)
        # and blocks off-scope downloads.
        session_id, worker = await _create_session(
            client,
            authenticated_site=True,
            confine_origins=["https://bank.example"],
        )
        await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "navigate", "args": {"url": "https://bank.example/statements"}},
            headers=_headers(),
        )
        worker.click_downloads.append(
            {
                "filename": "statement.csv",
                "content": b"a,b\n1,2\n",
                "url": "https://bank.example/download/statement.csv",
            }
        )
        worker.click_downloads.append(
            {
                "filename": "evil.exe",
                "content": b"MZ",
                "url": "https://evil.example/evil.exe",
            }
        )
        snap = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "snapshot", "args": {"next_ref": 1}},
            headers=_headers(),
        )
        ref = snap.json()["result"]["roots"][0]["ref"]

        r1 = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "click", "args": {"ref": ref}},
            headers=_headers(),
        )
        assert r1.json()["result"]["downloads"][0]["state"] == "completed"
        r2 = await client.post(
            f"/v1/sessions/{session_id}/agent-command",
            json={"type": "click", "args": {"ref": ref}},
            headers=_headers(),
        )
        assert r2.json()["result"]["downloads"][0]["state"] == "failed"
        assert "off-scope" in r2.json()["result"]["downloads"][0]["error"]

        # Handoff parks the session -> agent download endpoints return 403 while human owns lease
        handoff = await client.post(
            f"/v1/sessions/{session_id}/handoff",
            json={"reason": "otp", "allowed_resume": "after_sanitize"},
            headers=_headers(),
        )
        assert handoff.status_code == 200
        handoff_token = handoff.json()["handoff_url"].split("token=")[-1]

        denied = await client.get(f"/v1/sessions/{session_id}/downloads", headers=_headers())
        assert denied.status_code == 403

        claim = await client.post(f"/v1/sessions/{session_id}/claim", json={"token": handoff_token})
        control_token = claim.json()["control_token"]

        # Downloads triggered during human control must NOT emit onto the agent SSE stream
        events_before = len(registry.events[session_id])
        worker.register_download("human-private.pdf", b"%PDF-1.7\nsecret")
        assert len(registry.events[session_id]) == events_before

        # Handover on authenticated_site runs sanitized resume, clearing pre-sanitize downloads
        handover = await client.post(
            f"/v1/sessions/{session_id}/handover",
            json={"token": control_token},
        )
        assert handover.status_code == 200

        agent_claim = await client.post(f"/v1/sessions/{session_id}/agent-claim", json={}, headers=_headers())
        assert agent_claim.status_code == 200

        after_resume = await client.get(f"/v1/sessions/{session_id}/downloads", headers=_headers())
        assert after_resume.status_code == 200
        assert after_resume.json()["downloads"] == []


@pytest.mark.asyncio
async def test_session_close_removes_download_directory_and_returns_410():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver") as client:
        session_id, worker = await _create_session(client)
        dl = worker.register_download("tx.csv", b"1,2,3\n")
        dl_dir = worker._downloads._dir
        assert dl_dir is not None
        assert await anyio.Path(dl_dir).is_dir()

        close_resp = await client.post(f"/v1/sessions/{session_id}/close", headers=_headers())
        assert close_resp.status_code == 200
        assert not await anyio.Path(dl_dir).exists()

        # Accessing downloads on a closed session returns 410 Gone
        after_close = await client.get(f"/v1/sessions/{session_id}/downloads", headers=_headers())
        assert after_close.status_code == 410
        after_close_item = await client.get(f"/v1/sessions/{session_id}/downloads/{dl.download_id}", headers=_headers())
        assert after_close_item.status_code == 410
        with pytest.raises(DownloadNotFoundError):
            worker.get_download(dl.download_id)


class _StubPlaywrightDownload:
    def __init__(self, filename: str = "stream.csv", url: str = "https://bank.example/stream.csv") -> None:
        self.suggested_filename = filename
        self.url = url
        self._done = asyncio.Event()
        self.cancelled = False
        self.deleted = False

    async def failure(self) -> str | None:
        await self._done.wait()
        return "canceled" if self.cancelled else None

    async def path(self) -> str | None:
        return None

    async def cancel(self) -> None:
        self.cancelled = True
        self._done.set()

    async def delete(self) -> None:
        self.deleted = True


@pytest.mark.asyncio
async def test_delete_and_clear_dispose_pending_playwright_downloads():
    store = SessionDownloadStore("worker_dispose")
    try:
        dl1 = _StubPlaywrightDownload("first.csv")
        info1 = store.start_playwright_download(dl1)
        assert info1 is not None
        assert info1.state == "in_progress"

        # Deleting an in_progress download cancels and deletes the underlying Playwright download.
        store.delete(info1.download_id)
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        assert dl1.cancelled is True
        assert dl1.deleted is True

        # clear() (used on sanitized resume) cancels and deletes remaining pending Playwright downloads.
        dl2 = _StubPlaywrightDownload("second.csv")
        info2 = store.start_playwright_download(dl2)
        assert info2 is not None
        await store.clear()
        assert dl2.cancelled is True
        assert dl2.deleted is True
        assert store.list_downloads() == []
    finally:
        await store.cleanup()
