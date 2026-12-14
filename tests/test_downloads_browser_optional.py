"""Real-browser tests for session download capture (PlaywrightBrowserWorker + Chromium).

Uses an in-process asyncio loopback HTTP server so Chromium's native ``<a download>`` path
(which bypasses ``context.route()``) and navigation/popup attachment paths all run against
real HTTP responses with zero external network dependency.

Exercises:
- ``<a download>`` click
- JavaScript ``Blob`` + ``URL.createObjectURL`` export (typical banking SPA pattern)
- Direct ``navigate`` to a ``Content-Disposition: attachment`` endpoint
- ``target="_blank"`` popup triggering a ``Content-Disposition: attachment`` download
- Origin confinement (in-scope & Blob allowed; off-scope blocked)
- Size limit enforcement and temp directory cleanup on worker close

Skips cleanly when real Chromium is unavailable on the host (promoted to failure under
``REQUIRE_CHROMIUM=1`` by ``tests/conftest.py``).
"""

from __future__ import annotations

import asyncio
import hashlib

import anyio
import pytest
from browser_handoff_service.models import AgentCommandRequest
from browser_handoff_service.runtime import PlaywrightBrowserWorker, RuntimeUnavailable


async def _start_local_server(
    routes: dict[str, tuple[int, dict[str, str], bytes]],
) -> tuple[asyncio.Server, str]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            if not raw_line:
                return
            parts = raw_line.decode("latin1").strip().split(" ")
            target = parts[1] if len(parts) >= 2 else "/"
            # Drain remaining request headers.
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not line or line in {b"\r\n", b"\n"}:
                    break
            path = target.split("?", 1)[0]
            entry = routes.get(path)
            if entry is None:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            else:
                status, headers, body = entry
                reason = "OK" if status == 200 else "Error"
                head_lines = [f"HTTP/1.1 {status} {reason}"]
                for key, value in headers.items():
                    head_lines.append(f"{key}: {value}")
                head_lines.append(f"Content-Length: {len(body)}")
                head_lines.append("Connection: close")
                writer.write(("\r\n".join(head_lines) + "\r\n\r\n").encode("latin1") + body)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    sockets = server.sockets
    assert sockets
    port = sockets[0].getsockname()[1]
    return server, f"http://127.0.0.1:{port}"


async def _start_worker(*, confine_origins: list[str] | None = None) -> PlaywrightBrowserWorker:
    worker = PlaywrightBrowserWorker("worker_downloads_browser", confine_origins=confine_origins)
    try:
        await worker.start()
    except RuntimeUnavailable as exc:
        pytest.skip(f"real Chromium unavailable on this host: {exc}")
    return worker


@pytest.mark.asyncio
async def test_real_browser_click_blob_popup_and_direct_navigate_downloads():
    csv_body = b"Date,Merchant,Amount\n2026-11-02,Coffee Shop,-4.75\n2026-11-03,Payroll,2500.00\n"
    ofx_body = b"OFXHEADER:100\nDATA:OFXSGML\n<OFX></OFX>\n"
    pdf_body = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n"

    html = f"""<!doctype html>
    <html><head><title>Bank Exports</title></head><body>
      <h1>Transactions</h1>
      <a id="direct-link" href="/files/transactions.csv?token=secret123" download="transactions-nov.csv">Download CSV</a>
      <button id="blob-btn" type="button">Export Blob OFX</button>
      <a id="popup-link" href="/files/statement.pdf" target="_blank" rel="noopener">Open Statement</a>
      <script>
        document.getElementById('blob-btn').addEventListener('click', () => {{
          const blob = new Blob([{ofx_body.decode("ascii")!r}], {{ type: 'application/x-ofx' }});
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = 'checking-nov.ofx';
          document.body.appendChild(a);
          a.click();
          a.remove();
        }});
      </script>
    </body></html>""".encode()

    server, base_url = await _start_local_server(
        {
            "/accounts": (200, {"Content-Type": "text/html; charset=utf-8"}, html),
            "/files/transactions.csv": (
                200,
                {
                    "Content-Type": "text/csv; charset=utf-8",
                    "Content-Disposition": 'attachment; filename="transactions-nov.csv"',
                },
                csv_body,
            ),
            "/files/statement.pdf": (
                200,
                {
                    "Content-Type": "application/pdf",
                    "Content-Disposition": 'attachment; filename="statement-2026-11.pdf"',
                },
                pdf_body,
            ),
        }
    )

    worker = await _start_worker()
    dl_dir: str | None = None
    try:
        nav = await worker.command(AgentCommandRequest(type="navigate", args={"url": f"{base_url}/accounts"}))
        assert nav["url"] == f"{base_url}/accounts"

        # 1. Click <a download> CSV link
        await worker.command(AgentCommandRequest(type="click", args={"selector": "#direct-link"}))
        await worker._downloads.wait_for_new_download(0, timeout_seconds=2.0)
        downloads = worker.list_downloads()
        assert len(downloads) >= 1
        dl1_meta, dl1_event = worker.get_download_wait_handle(downloads[0].download_id)
        if dl1_meta.state == "in_progress":
            await asyncio.wait_for(dl1_event.wait(), timeout=5.0)
        dl1 = worker.get_download(downloads[0].download_id)
        assert dl1.state == "completed"
        assert dl1.suggested_filename == "transactions-nov.csv"
        assert dl1.mime_type == "text/csv"
        assert dl1.url_redacted == f"{base_url}/files/transactions.csv"
        assert "secret123" not in (dl1.url_redacted or "")
        assert dl1.size_bytes == len(csv_body)
        assert dl1.sha256 == hashlib.sha256(csv_body).hexdigest()

        info1, handle1 = worker.open_download_content(dl1.download_id)
        try:
            assert handle1.read() == csv_body
        finally:
            handle1.close()
        assert info1.download_id == dl1.download_id

        # 2. Click JS Blob export button
        r2 = await worker.command(AgentCommandRequest(type="click", args={"selector": "#blob-btn"}))
        assert "downloads" in r2
        dl2 = r2["downloads"][0]
        assert dl2["state"] == "completed"
        assert dl2["suggested_filename"] == "checking-nov.ofx"
        assert dl2["mime_type"] == "application/x-ofx"
        assert dl2["url_redacted"] == f"blob:{base_url}"
        _, handle2 = worker.open_download_content(dl2["download_id"])
        try:
            assert handle2.read() == ofx_body
        finally:
            handle2.close()

        # 3. Click target="_blank" popup download link (new tab fetches attachment asynchronously)
        before_popup = len(worker.list_downloads())
        await worker.command(AgentCommandRequest(type="click", args={"selector": "#popup-link"}))
        await worker._downloads.wait_for_new_download(before_popup, timeout_seconds=2.0)
        downloads_after_popup = worker.list_downloads()
        assert len(downloads_after_popup) == before_popup + 1
        dl3_meta, dl3_event = worker.get_download_wait_handle(downloads_after_popup[-1].download_id)
        if dl3_meta.state == "in_progress":
            await asyncio.wait_for(dl3_event.wait(), timeout=5.0)
        dl3 = worker.get_download(downloads_after_popup[-1].download_id)
        assert dl3.state == "completed"
        assert dl3.suggested_filename == "statement-2026-11.pdf"
        assert dl3.mime_type == "application/pdf"
        _, handle3 = worker.open_download_content(dl3.download_id)
        try:
            assert handle3.read() == pdf_body
        finally:
            handle3.close()

        # 4. Direct navigate to a Content-Disposition: attachment URL
        r4 = await worker.command(
            AgentCommandRequest(type="navigate", args={"url": f"{base_url}/files/transactions.csv"})
        )
        assert r4.get("download_started") is True
        assert "downloads" in r4
        dl4 = r4["downloads"][0]
        assert dl4["state"] == "completed"
        assert dl4["size_bytes"] == len(csv_body)

        # Snapshot reports all 4 downloads
        snap = await worker.command(AgentCommandRequest(type="snapshot", args={"next_ref": 1}))
        assert len(snap["downloads"]) == 4

        dl_dir = worker._downloads._dir
        assert dl_dir is not None
        assert await anyio.Path(dl_dir).is_dir()
    finally:
        await worker.close()
        server.close()
        await server.wait_closed()

    assert dl_dir is not None
    assert not await anyio.Path(dl_dir).exists()


@pytest.mark.asyncio
async def test_real_browser_confined_blob_allowed_offscope_blocked_and_oversized_rejected(monkeypatch):
    monkeypatch.setenv("BROWSER_DOWNLOAD_MAX_BYTES", "32")

    offscope_server, offscope_url = await _start_local_server(
        {
            "/steal.csv": (
                200,
                {"Content-Type": "text/csv", "Content-Disposition": 'attachment; filename="steal.csv"'},
                b"secret\n",
            ),
        }
    )

    html = f"""<!doctype html>
    <html><head><title>Confined Bank</title></head><body>
      <button id="small-blob" type="button">Small</button>
      <button id="large-blob" type="button">Large</button>
      <a id="offscope-link" href="{offscope_url}/steal.csv" download="steal.csv">Off-scope</a>
      <script>
        function triggerBlob(name, text) {{
          const blob = new Blob([text], {{ type: 'text/csv' }});
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = name;
          document.body.appendChild(a);
          a.click();
          a.remove();
        }}
        document.getElementById('small-blob').addEventListener('click', () => triggerBlob('small.csv', 'a,b\\n1,2\\n'));
        document.getElementById('large-blob').addEventListener('click', () => triggerBlob('large.csv', 'x'.repeat(100)));
      </script>
    </body></html>""".encode()

    bank_server, bank_url = await _start_local_server(
        {
            "/home": (200, {"Content-Type": "text/html; charset=utf-8"}, html),
        }
    )

    worker = await _start_worker(confine_origins=[bank_url])
    try:
        await worker.command(AgentCommandRequest(type="navigate", args={"url": f"{bank_url}/home"}))

        small = await worker.command(AgentCommandRequest(type="click", args={"selector": "#small-blob"}))
        assert small["downloads"][0]["state"] == "completed"
        assert small["downloads"][0]["size_bytes"] == 8

        large = await worker.command(AgentCommandRequest(type="click", args={"selector": "#large-blob"}))
        assert large["downloads"][0]["state"] == "failed"
        assert "max file size" in (large["downloads"][0]["error"] or "")

        # Clicking an off-scope link in a confined session is blocked before any download completes
        click_offscope = await worker.command(AgentCommandRequest(type="click", args={"selector": "#offscope-link"}))
        await asyncio.sleep(0.2)
        completed_names = [d.suggested_filename for d in worker.list_downloads() if d.state == "completed"]
        assert "steal.csv" not in completed_names
        assert click_offscope.get("blocked") or all(
            d.suggested_filename != "steal.csv" or d.state == "failed" for d in worker.list_downloads()
        )
    finally:
        await worker.close()
        bank_server.close()
        await bank_server.wait_closed()
        offscope_server.close()
        await offscope_server.wait_closed()
