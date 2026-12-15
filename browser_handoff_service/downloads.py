"""Download helpers, bounds, sanitization, storage, and MIME/header utilities."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import mimetypes
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import Any, BinaryIO
from urllib.parse import quote, urlsplit
from uuid import uuid4

from .models import DownloadInfo, DownloadState, now_utc
from .security import redact_url

logger = logging.getLogger(__name__)

DOWNLOAD_ID_RE = re.compile(r"^dl_[0-9a-f]{32}$")

DEFAULT_DOWNLOAD_MAX_BYTES = 50 * 1024 * 1024  # 50 MiB per file
DEFAULT_DOWNLOAD_SESSION_MAX_BYTES = 100 * 1024 * 1024  # 100 MiB total per session
DEFAULT_DOWNLOAD_MAX_COUNT = 50  # max downloads tracked per session

# Brief post-action settle so small files (e.g., bank CSV exports) finish before
# the triggering click/navigate command returns.
DOWNLOAD_SETTLE_WAIT_SECONDS = 1.0
DOWNLOAD_WAIT_MAX_SECONDS = 30.0
MAX_FILENAME_LENGTH = 200
_COPY_CHUNK_BYTES = 64 * 1024
_DIR_CLEANUP_ATTEMPTS = 3
_DIR_CLEANUP_RETRY_SECONDS = 0.5

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

# Financial and common export formats Python's default mimetypes table may omit.
_EXTRA_MIME_TYPES: dict[str, str] = {
    ".csv": "text/csv",
    ".tsv": "text/tab-separated-values",
    ".ofx": "application/x-ofx",
    ".qfx": "application/x-ofx",
    ".qif": "application/x-qif",
    ".qbo": "application/x-qbo",
    ".mt940": "text/plain",
    ".sta": "text/plain",
    ".json": "application/json",
    ".ndjson": "application/x-ndjson",
    ".xml": "application/xml",
    ".pdf": "application/pdf",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".xls": "application/vnd.ms-excel",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
    ".zip": "application/zip",
    ".gz": "application/gzip",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".txt": "text/plain",
    ".md": "text/markdown",
}


class DownloadError(Exception):
    """Base error for download operations."""


class DownloadNotFoundError(DownloadError):
    """Raised when a download_id is not present in the session."""


class DownloadValidationError(DownloadError):
    """Raised when a download_id or download parameter is malformed."""


class DownloadNotReadyError(DownloadError):
    """Raised when download content is requested before completion or after failure."""


def download_max_bytes() -> int:
    raw = os.environ.get("BROWSER_DOWNLOAD_MAX_BYTES", "").strip()
    if not raw:
        return DEFAULT_DOWNLOAD_MAX_BYTES
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_DOWNLOAD_MAX_BYTES
    return max(1, value)


def download_session_max_bytes() -> int:
    raw = os.environ.get("BROWSER_DOWNLOAD_SESSION_MAX_BYTES", "").strip()
    if not raw:
        return DEFAULT_DOWNLOAD_SESSION_MAX_BYTES
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_DOWNLOAD_SESSION_MAX_BYTES
    return max(1, value)


def download_max_count() -> int:
    raw = os.environ.get("BROWSER_DOWNLOAD_MAX_COUNT", "").strip()
    if not raw:
        return DEFAULT_DOWNLOAD_MAX_COUNT
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_DOWNLOAD_MAX_COUNT
    return max(1, value)


def validate_download_id(download_id: str) -> str:
    if not isinstance(download_id, str) or not DOWNLOAD_ID_RE.fullmatch(download_id):
        raise DownloadValidationError("invalid download_id")
    return download_id


def sanitize_download_filename(raw: str | None) -> str:
    """Normalize a page-supplied suggested filename into a safe single-segment basename.

    The returned string is metadata / Content-Disposition only — files on disk are
    always stored under their server-generated ``download_id``.
    """
    if not raw or not isinstance(raw, str):
        return "download"
    # Strip any Windows or POSIX directory components before sanitizing characters.
    cleaned = raw.replace("\\", "/")
    cleaned = cleaned.rsplit("/", 1)[-1]
    cleaned = _CONTROL_CHARS_RE.sub("", cleaned).strip()
    cleaned = cleaned.strip(".")
    if not cleaned or cleaned in {".", ".."}:
        return "download"
    if len(cleaned) > MAX_FILENAME_LENGTH:
        suffix = PurePosixPath(cleaned).suffix
        if suffix and len(suffix) <= 20:
            stem = cleaned[: MAX_FILENAME_LENGTH - len(suffix)]
            cleaned = f"{stem}{suffix}"
        else:
            cleaned = cleaned[:MAX_FILENAME_LENGTH]
    return cleaned


def redact_download_url(url: str | None) -> str | None:
    """Redact query/fragment/inline payloads from a download source URL."""
    if not url or not isinstance(url, str):
        return None
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme in {"http", "https"}:
        redacted, _ = redact_url(url)
        return redacted
    if scheme == "blob":
        inner = url[5:]
        inner_parts = urlsplit(inner)
        if inner_parts.scheme.lower() in {"http", "https"} and inner_parts.netloc:
            return f"blob:{inner_parts.scheme.lower()}://{inner_parts.netloc}"
        return "blob:"
    if scheme == "data":
        # Never echo inline data URI payloads into metadata or logs.
        return "data:"
    return f"{scheme}:" if scheme else None


def download_source_origin(url: str | None) -> str | None:
    """Return the HTTP(S) origin of a download URL (including ``blob:https://...``), or None."""
    if not url or not isinstance(url, str):
        return None
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme in {"http", "https"}:
        _, origin = redact_url(url)
        return origin
    if scheme == "blob":
        inner = url[5:]
        inner_parts = urlsplit(inner)
        if inner_parts.scheme.lower() in {"http", "https"}:
            _, origin = redact_url(inner)
            return origin
    return None


def guess_download_mime_type(filename: str, head: bytes = b"") -> str:
    """Best-effort MIME type from magic bytes and sanitized filename extension."""
    # Check unambiguous binary signatures first so a misnamed binary (e.g. a PDF
    # named statement.txt) gets its real content type.
    if head.startswith(b"%PDF-"):
        return "application/pdf"
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head.startswith(b"GIF87a") or head.startswith(b"GIF89a"):
        return "image/gif"
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"\x1f\x8b"):
        return "application/gzip"

    ext = PurePosixPath(filename).suffix.lower()
    if ext in _EXTRA_MIME_TYPES:
        return _EXTRA_MIME_TYPES[ext]

    if head.startswith(b"PK\x03\x04"):
        return "application/zip"

    guessed, _ = mimetypes.guess_type(filename)
    if guessed:
        return guessed
    return "application/octet-stream"


def content_disposition_header(filename: str) -> str:
    """Build an RFC 5987 ``Content-Disposition: attachment`` header safe from injection."""
    safe = sanitize_download_filename(filename)
    ascii_fallback = (
        "".join(ch if 32 <= ord(ch) <= 126 and ch not in {'"', "\\", ";"} else "_" for ch in safe).strip("_")
        or "download"
    )
    encoded = quote(safe, safe="")
    return f"attachment; filename=\"{ascii_fallback}\"; filename*=UTF-8''{encoded}"


def _copy_and_hash_bounded(
    src_path: str,
    dest_path: str,
    *,
    max_file_bytes: int,
    remaining_session_bytes: int,
) -> tuple[int, str, bytes]:
    """Copy ``src_path`` to ``dest_path`` while hashing and enforcing byte caps."""
    effective_limit = min(max_file_bytes, remaining_session_bytes)
    size = 0
    head = bytearray()
    digest = hashlib.sha256()
    try:
        with open(src_path, "rb") as src, open(dest_path, "wb") as dst:
            while True:
                chunk = src.read(_COPY_CHUNK_BYTES)
                if not chunk:
                    break
                size += len(chunk)
                if size > effective_limit:
                    if size > max_file_bytes:
                        raise ValueError(f"download exceeds max file size ({max_file_bytes} bytes)")
                    raise ValueError("download exceeds session total download size limit")
                if len(head) < 64:
                    head.extend(chunk[: 64 - len(head)])
                digest.update(chunk)
                dst.write(chunk)
    except Exception:
        try:
            os.unlink(dest_path)
        except OSError:
            pass
        raise
    return size, digest.hexdigest(), bytes(head)


@dataclass
class _DownloadEntry:
    info: DownloadInfo
    path: str | None = None
    done_event: asyncio.Event = field(default_factory=asyncio.Event)
    playwright_download: Any = None
    finalize_task: asyncio.Task[Any] | None = None


DownloadChangeCallback = Callable[[str, DownloadInfo], None]


class SessionDownloadStore:
    """Per-session storage and lifecycle tracker for browser downloads.

    Files are persisted in an isolated per-worker temporary directory strictly
    under their server-generated ``download_id`` and wiped on session cleanup
    or sanitized resume. ``BROWSER_DOWNLOAD_MAX_BYTES`` and
    ``BROWSER_DOWNLOAD_SESSION_MAX_BYTES`` bound the retained copies stored and
    served by the API (checked once Chromium finishes writing its temporary
    artifact, after which Playwright's copy is deleted); Chromium's in-flight
    temporary artifact prior to completion is bounded by session lifetime and
    container ``/tmp`` limits.
    """

    def __init__(self, worker_id: str) -> None:
        self.worker_id = worker_id
        self._dir: str | None = None
        self._entries: dict[str, _DownloadEntry] = {}
        self._tasks: set[asyncio.Task[Any]] = set()
        self._total_bytes = 0
        self._on_change: DownloadChangeCallback | None = None
        self._new_event = asyncio.Event()
        self._closed = False

    def set_on_change(self, callback: DownloadChangeCallback | None) -> None:
        self._on_change = callback

    def _notify(self, event_type: str, info: DownloadInfo) -> None:
        cb = self._on_change
        if cb is not None:
            try:
                cb(event_type, info)
            except Exception:
                logger.exception("download change callback failed for %s", info.download_id)

    def _ensure_dir(self) -> str:
        if self._dir is None:
            self._dir = tempfile.mkdtemp(prefix=f"{self.worker_id}_downloads_")
        return self._dir

    def _dest_path(self, download_id: str) -> str:
        validate_download_id(download_id)
        return os.path.join(self._ensure_dir(), download_id)

    def snapshot_states(self) -> dict[str, tuple[DownloadState, int | None, str | None]]:
        """Capture a lightweight state map to detect downloads added/updated during a command."""
        return {
            dl_id: (entry.info.state, entry.info.size_bytes, entry.info.error) for dl_id, entry in self._entries.items()
        }

    def list_downloads(self) -> list[DownloadInfo]:
        return [entry.info.model_copy() for entry in self._entries.values()]

    def get_download(self, download_id: str) -> DownloadInfo:
        validate_download_id(download_id)
        entry = self._entries.get(download_id)
        if entry is None:
            raise DownloadNotFoundError(download_id)
        return entry.info.model_copy()

    def get_wait_handle(self, download_id: str) -> tuple[DownloadInfo, asyncio.Event]:
        validate_download_id(download_id)
        entry = self._entries.get(download_id)
        if entry is None:
            raise DownloadNotFoundError(download_id)
        return entry.info.model_copy(), entry.done_event

    def open_content(self, download_id: str) -> tuple[DownloadInfo, BinaryIO]:
        validate_download_id(download_id)
        entry = self._entries.get(download_id)
        if entry is None:
            raise DownloadNotFoundError(download_id)
        if entry.info.state == "in_progress":
            raise DownloadNotReadyError("download is still in progress")
        if entry.info.state == "failed":
            reason = entry.info.error or "download failed"
            raise DownloadNotReadyError(f"download failed: {reason}")
        if not entry.path or not os.path.isfile(entry.path):
            raise DownloadNotFoundError(download_id)
        return entry.info.model_copy(), open(entry.path, "rb")  # noqa: SIM115

    def delete(self, download_id: str) -> DownloadInfo:
        validate_download_id(download_id)
        entry = self._entries.pop(download_id, None)
        if entry is None:
            raise DownloadNotFoundError(download_id)
        if entry.info.size_bytes is not None and entry.info.state == "completed":
            self._total_bytes = max(0, self._total_bytes - entry.info.size_bytes)
        if entry.finalize_task is not None and not entry.finalize_task.done():
            entry.finalize_task.cancel()
        if entry.playwright_download is not None:
            pending_download = entry.playwright_download
            entry.playwright_download = None
            self._spawn_dispose(pending_download)
        if entry.path:
            try:
                os.unlink(entry.path)
            except OSError:
                pass
            entry.path = None
        entry.done_event.set()
        return entry.info.model_copy()

    async def wait_for_new_download(self, before_count: int, timeout_seconds: float = 1.0) -> bool:
        """Wait briefly for a download event to arrive (e.g. after ``goto`` raises Download is starting)."""
        if len(self._entries) > before_count:
            return True
        deadline = asyncio.get_running_loop().time() + timeout_seconds
        while len(self._entries) <= before_count:
            remaining = deadline - asyncio.get_running_loop().time()
            if remaining <= 0:
                return False
            self._new_event.clear()
            if len(self._entries) > before_count:
                return True
            try:
                await asyncio.wait_for(self._new_event.wait(), timeout=remaining)
            except TimeoutError:
                return len(self._entries) > before_count
        return True

    async def settle_in_progress(
        self,
        before_states: dict[str, tuple[DownloadState, int | None, str | None]],
        timeout_seconds: float = DOWNLOAD_SETTLE_WAIT_SECONDS,
    ) -> list[DownloadInfo]:
        """Wait briefly for newly-triggered downloads to finish, then return all added/updated downloads."""
        new_pending = [
            entry
            for dl_id, entry in self._entries.items()
            if dl_id not in before_states and not entry.done_event.is_set()
        ]
        if new_pending and timeout_seconds > 0:
            waiters = [asyncio.create_task(entry.done_event.wait()) for entry in new_pending]
            try:
                await asyncio.wait(waiters, timeout=timeout_seconds)
            finally:
                for waiter in waiters:
                    if not waiter.done():
                        waiter.cancel()
        changed: list[DownloadInfo] = []
        for dl_id, entry in self._entries.items():
            prev = before_states.get(dl_id)
            curr = (entry.info.state, entry.info.size_bytes, entry.info.error)
            if prev != curr:
                changed.append(entry.info.model_copy())
        return changed

    def register_bytes(
        self,
        suggested_filename: str,
        content: bytes | None,
        *,
        url: str | None = None,
        mime_type: str | None = None,
        state: DownloadState = "completed",
        error: str | None = None,
    ) -> DownloadInfo:
        """Register a synthetic/in-memory download (used by FakeBrowserWorker and unit tests)."""
        if self._closed:
            raise RuntimeError("download store is closed")
        max_count = download_max_count()
        if len(self._entries) >= max_count:
            raise DownloadValidationError(f"session download limit reached ({max_count})")
        download_id = f"dl_{uuid4().hex}"
        safe_name = sanitize_download_filename(suggested_filename)
        redacted = redact_download_url(url)
        created = now_utc()
        entry_path: str | None = None
        size_bytes: int | None = None
        sha256_hex: str | None = None
        resolved_mime: str | None = mime_type
        completed_at = created if state in {"completed", "failed"} else None

        if state == "completed":
            payload = content if content is not None else b""
            max_file = download_max_bytes()
            max_session = download_session_max_bytes()
            if len(payload) > max_file:
                state = "failed"
                error = f"download exceeds max file size ({max_file} bytes)"
            elif self._total_bytes + len(payload) > max_session:
                state = "failed"
                error = "download exceeds session total download size limit"
            else:
                entry_path = self._dest_path(download_id)
                with open(entry_path, "wb") as handle:
                    handle.write(payload)
                size_bytes = len(payload)
                self._total_bytes += size_bytes
                sha256_hex = hashlib.sha256(payload).hexdigest()
                if not resolved_mime:
                    resolved_mime = guess_download_mime_type(safe_name, payload[:64])

        info = DownloadInfo(
            download_id=download_id,
            suggested_filename=safe_name,
            url_redacted=redacted,
            state=state,
            size_bytes=size_bytes,
            mime_type=resolved_mime,
            sha256=sha256_hex,
            created_at=created,
            completed_at=completed_at,
            error=error,
        )
        entry = _DownloadEntry(info=info, path=entry_path)
        if state in {"completed", "failed"}:
            entry.done_event.set()
        self._entries[download_id] = entry
        self._new_event.set()
        if state == "in_progress":
            self._notify("download_started", info.model_copy())
        elif state == "completed":
            self._notify("download_completed", info.model_copy())
        else:
            self._notify("download_failed", info.model_copy())
        return info.model_copy()

    def complete_registered(
        self,
        download_id: str,
        content: bytes | None = None,
        *,
        mime_type: str | None = None,
        error: str | None = None,
    ) -> DownloadInfo:
        """Transition a registered ``in_progress`` download to ``completed`` or ``failed``."""
        validate_download_id(download_id)
        entry = self._entries.get(download_id)
        if entry is None:
            raise DownloadNotFoundError(download_id)
        completed = now_utc()
        if error is not None:
            entry.info = entry.info.model_copy(update={"state": "failed", "error": error, "completed_at": completed})
            entry.done_event.set()
            self._notify("download_failed", entry.info.model_copy())
            return entry.info.model_copy()

        payload = content if content is not None else b""
        max_file = download_max_bytes()
        max_session = download_session_max_bytes()
        if len(payload) > max_file:
            entry.info = entry.info.model_copy(
                update={
                    "state": "failed",
                    "error": f"download exceeds max file size ({max_file} bytes)",
                    "completed_at": completed,
                }
            )
            entry.done_event.set()
            self._notify("download_failed", entry.info.model_copy())
            return entry.info.model_copy()
        if self._total_bytes + len(payload) > max_session:
            entry.info = entry.info.model_copy(
                update={
                    "state": "failed",
                    "error": "download exceeds session total download size limit",
                    "completed_at": completed,
                }
            )
            entry.done_event.set()
            self._notify("download_failed", entry.info.model_copy())
            return entry.info.model_copy()

        dest = self._dest_path(download_id)
        with open(dest, "wb") as handle:
            handle.write(payload)
        entry.path = dest
        self._total_bytes += len(payload)
        resolved_mime = (
            mime_type or entry.info.mime_type or guess_download_mime_type(entry.info.suggested_filename, payload[:64])
        )
        entry.info = entry.info.model_copy(
            update={
                "state": "completed",
                "size_bytes": len(payload),
                "mime_type": resolved_mime,
                "sha256": hashlib.sha256(payload).hexdigest(),
                "completed_at": completed,
                "error": None,
            }
        )
        entry.done_event.set()
        self._notify("download_completed", entry.info.model_copy())
        return entry.info.model_copy()

    def start_playwright_download(self, download: Any, *, blocked_reason: str | None = None) -> DownloadInfo | None:
        """Bind a Playwright ``Download`` event to this session and finalize it asynchronously."""
        if self._closed:
            self._spawn_dispose(download)
            return None
        max_count = download_max_count()
        if len(self._entries) >= max_count:
            logger.warning("worker %s reached max download count (%d); cancelling download", self.worker_id, max_count)
            self._spawn_dispose(download)
            return None

        download_id = f"dl_{uuid4().hex}"
        safe_name = sanitize_download_filename(getattr(download, "suggested_filename", None))
        redacted = redact_download_url(getattr(download, "url", None))
        created = now_utc()

        if blocked_reason is not None:
            info = DownloadInfo(
                download_id=download_id,
                suggested_filename=safe_name,
                url_redacted=redacted,
                state="failed",
                created_at=created,
                completed_at=created,
                error=blocked_reason,
            )
            entry = _DownloadEntry(info=info)
            entry.done_event.set()
            self._entries[download_id] = entry
            self._new_event.set()
            self._notify("download_failed", info.model_copy())
            self._spawn_dispose(download)
            return info.model_copy()

        info = DownloadInfo(
            download_id=download_id,
            suggested_filename=safe_name,
            url_redacted=redacted,
            state="in_progress",
            created_at=created,
        )
        entry = _DownloadEntry(info=info, playwright_download=download)
        self._entries[download_id] = entry
        self._new_event.set()
        self._notify("download_started", info.model_copy())

        task = asyncio.create_task(self._finalize_playwright_download(download_id, entry, download))
        entry.finalize_task = task
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)
        return info.model_copy()

    @staticmethod
    async def _dispose_playwright_download(download: Any) -> None:
        cancel_fn = getattr(download, "cancel", None)
        if callable(cancel_fn):
            try:
                await cancel_fn()
            except Exception:
                pass
        delete_fn = getattr(download, "delete", None)
        if callable(delete_fn):
            try:
                await delete_fn()
            except Exception:
                pass

    def _spawn_dispose(self, download: Any) -> None:
        task = asyncio.create_task(self._dispose_playwright_download(download))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _finalize_playwright_download(self, download_id: str, entry: _DownloadEntry, download: Any) -> None:
        dest: str | None = None
        pw_disposed = False
        try:
            failure = await download.failure()
            if self._entries.get(download_id) is not entry or self._closed:
                await self._dispose_playwright_download(download)
                pw_disposed = True
                return
            if failure:
                await self._dispose_playwright_download(download)
                pw_disposed = True
                entry.info = entry.info.model_copy(
                    update={"state": "failed", "error": str(failure)[:500], "completed_at": now_utc()}
                )
                entry.done_event.set()
                self._notify("download_failed", entry.info.model_copy())
                return

            src_path = await download.path()
            if self._entries.get(download_id) is not entry or self._closed:
                await self._dispose_playwright_download(download)
                pw_disposed = True
                return
            if not src_path:
                await self._dispose_playwright_download(download)
                pw_disposed = True
                entry.info = entry.info.model_copy(
                    update={"state": "failed", "error": "download file path unavailable", "completed_at": now_utc()}
                )
                entry.done_event.set()
                self._notify("download_failed", entry.info.model_copy())
                return

            max_file = download_max_bytes()
            max_session = download_session_max_bytes()
            remaining = max(0, max_session - self._total_bytes)
            dest = self._dest_path(download_id)
            try:
                size_bytes, sha256_hex, head = await asyncio.to_thread(
                    _copy_and_hash_bounded,
                    str(src_path),
                    dest,
                    max_file_bytes=max_file,
                    remaining_session_bytes=remaining,
                )
            except ValueError as exc:
                entry.info = entry.info.model_copy(
                    update={"state": "failed", "error": str(exc), "completed_at": now_utc()}
                )
                entry.done_event.set()
                self._notify("download_failed", entry.info.model_copy())
                return
            finally:
                # Best-effort release of Playwright's own temp artifact so we do not hold 2x disk.
                delete_fn = getattr(download, "delete", None)
                if callable(delete_fn):
                    try:
                        await delete_fn()
                    except Exception:
                        pass
                pw_disposed = True

            # Re-check after thread hop in case the download was deleted or session cleared/closed.
            if self._entries.get(download_id) is not entry or self._closed:
                try:
                    os.unlink(dest)
                except OSError:
                    pass
                return

            # Re-check session total in case another concurrent download completed during the copy.
            if self._total_bytes + size_bytes > max_session:
                try:
                    os.unlink(dest)
                except OSError:
                    pass
                entry.info = entry.info.model_copy(
                    update={
                        "state": "failed",
                        "error": "download exceeds session total download size limit",
                        "completed_at": now_utc(),
                    }
                )
                entry.done_event.set()
                self._notify("download_failed", entry.info.model_copy())
                return

            entry.path = dest
            self._total_bytes += size_bytes
            mime_type = guess_download_mime_type(entry.info.suggested_filename, head)
            entry.info = entry.info.model_copy(
                update={
                    "state": "completed",
                    "size_bytes": size_bytes,
                    "mime_type": mime_type,
                    "sha256": sha256_hex,
                    "completed_at": now_utc(),
                    "error": None,
                }
            )
            entry.done_event.set()
            self._notify("download_completed", entry.info.model_copy())
        except asyncio.CancelledError:
            if dest:
                try:
                    os.unlink(dest)
                except OSError:
                    pass
            entry.done_event.set()
            raise
        except Exception as exc:
            if dest:
                try:
                    os.unlink(dest)
                except OSError:
                    pass
            if not pw_disposed:
                await self._dispose_playwright_download(download)
            if self._entries.get(download_id) is entry and not self._closed:
                entry.info = entry.info.model_copy(
                    update={"state": "failed", "error": str(exc)[:500], "completed_at": now_utc()}
                )
                entry.done_event.set()
                self._notify("download_failed", entry.info.model_copy())
        finally:
            entry.playwright_download = None
            entry.finalize_task = None

    async def clear(self) -> None:
        """Cancel in-flight downloads, dispose browser artifacts, and remove stored files."""
        pending_downloads = [
            entry.playwright_download for entry in self._entries.values() if entry.playwright_download is not None
        ]
        for entry in self._entries.values():
            entry.playwright_download = None
        tasks = list(self._tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if pending_downloads:
            await asyncio.gather(
                *(self._dispose_playwright_download(dl) for dl in pending_downloads),
                return_exceptions=True,
            )
        for entry in self._entries.values():
            if entry.path:
                try:
                    os.unlink(entry.path)
                except OSError:
                    pass
                entry.path = None
            entry.done_event.set()
        self._entries.clear()
        self._total_bytes = 0

    async def cleanup(self) -> None:
        """Close the store, cancel pending tasks, and remove its temp directory."""
        self._closed = True
        await self.clear()
        if self._dir is not None:
            target = self._dir
            self._dir = None
            for attempt in range(_DIR_CLEANUP_ATTEMPTS):
                try:
                    shutil.rmtree(target)
                    break
                except OSError:
                    if attempt == _DIR_CLEANUP_ATTEMPTS - 1:
                        logger.warning("download directory %s could not be removed during cleanup", target)
                    else:
                        await asyncio.sleep(_DIR_CLEANUP_RETRY_SECONDS)
