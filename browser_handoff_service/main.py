from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from typing import TYPE_CHECKING, Annotated, Literal

if TYPE_CHECKING:
    from jwt.types import Options

import os
from contextlib import asynccontextmanager
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import anyio
import httpx
import jwt
import websockets
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response, StreamingResponse
from jinja2 import Environment, StrictUndefined, select_autoescape
from pydantic import HttpUrl, TypeAdapter, ValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException

from .downloads import (
    DOWNLOAD_WAIT_MAX_SECONDS,
    DownloadNotFoundError,
    DownloadNotReadyError,
    DownloadValidationError,
    content_disposition_header,
)
from .jars import (
    JarDecryptError,
    JarDisabledError,
    JarError,
    JarNotFoundError,
    JarRevokedError,
    JarValidationError,
    _stub_meta,
    validate_jar_id,
)
from .models import (
    AUTOFILL_MAX_CONTEXT_BYTES,
    AgentClaimRequest,
    AgentCommandRequest,
    AutofillOutcomeRequest,
    AutofillRequest,
    AutofillResponse,
    ClaimRequest,
    CookieJarMeta,
    CreateSessionRequest,
    DownloadInfo,
    DownloadListResponse,
    ExtendRequest,
    FillPaymentRequest,
    FillPaymentResponse,
    HandoffRequest,
    HandoffResponse,
    HandoverRequest,
    HumanActionRequest,
    SaveJarRequest,
    SessionState,
    WebMCPCallRequest,
    WebMCPCallResponse,
    form_factor_profile,
)
from .registry import AuthorizationError, ConflictError, NotFoundError, SessionInactiveError, SessionRegistry
from .runtime import RuntimeUnavailable, WorkerHangError, remote_display_status, remote_viewport_mode
from .transitions import TransitionError

SERVICE_TOKEN_ENV = "BROWSER_HANDOFF_SERVICE_TOKEN"
registry = SessionRegistry()

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthContext:
    actor_type: Literal["agent", "human"]
    subject: str | None = None


templates = Environment(
    autoescape=select_autoescape(enabled_extensions=("html", "xml"), default_for_string=True),
    undefined=StrictUndefined,
)

BASE_CSS = """
    :root {
      --bg: #f4f6fb; --surface: #ffffff; --surface-2: #eef2f8; --border: #e3e8ef;
      --text: #1b2433; --muted: #64748b; --primary: #2563eb; --primary-hover: #1d4ed8;
      --on-primary: #ffffff; --danger: #dc2626; --danger-hover: #b91c1c;
      --radius: 14px; --radius-sm: 9px;
      --shadow: 0 1px 2px rgba(16,24,40,.06), 0 4px 12px rgba(16,24,40,.05);
      --maxw: 880px;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b1220; --surface: #151d2e; --surface-2: #1d273b; --border: #2a3550;
        --text: #e6ecf5; --muted: #94a3b8; --primary: #3b82f6; --primary-hover: #60a5fa;
        --danger: #ef4444; --danger-hover: #f87171;
        --shadow: 0 1px 2px rgba(0,0,0,.4), 0 6px 18px rgba(0,0,0,.35);
      }
    }
    *, *::before, *::after { box-sizing: border-box; }
    html { -webkit-text-size-adjust: 100%; }
    body {
      margin: 0; background: var(--bg); color: var(--text); line-height: 1.55;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    .wrap { max-width: var(--maxw); margin: 0 auto; padding: 1.25rem 1rem 3rem; }
    .brand { display: flex; align-items: center; gap: .6rem; margin: 1rem 0 1.5rem; }
    .brand .logo {
      width: 38px; height: 38px; border-radius: 11px; flex: none; display: grid;
      place-items: center; background: linear-gradient(135deg, var(--primary), #7c3aed);
      color: #fff; font-size: 1.15rem;
    }
    .brand .name { font-size: 1.1rem; font-weight: 650; letter-spacing: -.01em; }
    h1 { letter-spacing: -.02em; line-height: 1.2; }
    .crumbs {
      font-size: .85rem; color: var(--muted); margin: 0 0 1.25rem;
      display: flex; flex-wrap: wrap; gap: .4rem; align-items: center;
    }
    .crumbs a { color: var(--muted); text-decoration: none; }
    .crumbs a:hover { color: var(--primary); text-decoration: underline; }
    .crumbs .sep { opacity: .5; }
    .card {
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
      box-shadow: var(--shadow); padding: 1.5rem; margin: 0 0 1.25rem;
    }
    .lead { color: var(--muted); margin-top: .35rem; }
    .actions { display: flex; flex-wrap: wrap; gap: .55rem; margin: 1rem 0; }
    .actions:last-child { margin-bottom: 0; }
    .btn {
      font: inherit; font-weight: 560; line-height: 1; display: inline-flex; align-items: center;
      justify-content: center; gap: .4rem; padding: .7rem 1.05rem; min-height: 44px;
      border: 1px solid var(--border); border-radius: var(--radius-sm); background: var(--surface);
      color: var(--text); cursor: pointer; text-decoration: none;
      transition: background .15s, border-color .15s, transform .05s;
      -webkit-tap-highlight-color: transparent;
    }
    .btn:hover { background: var(--surface-2); }
    .btn:active { transform: translateY(1px); }
    .btn:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
    .btn-primary { background: var(--primary); border-color: var(--primary); color: var(--on-primary); }
    .btn-primary:hover { background: var(--primary-hover); border-color: var(--primary-hover); }
    .btn-danger { color: var(--danger); border-color: var(--danger); }
    .btn-danger:hover { background: var(--danger); color: #fff; }
    input[type=text] {
      font: inherit; width: 100%; padding: .7rem .85rem; min-height: 44px;
      border: 1px solid var(--border); border-radius: var(--radius-sm);
      background: var(--surface); color: var(--text);
    }
    input[type=text]:focus-visible { outline: 2px solid var(--primary); outline-offset: 1px; border-color: var(--primary); }
    a { color: var(--primary); }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .9em;
      background: var(--surface-2); padding: .15rem .4rem; border-radius: 6px; word-break: break-all;
    }
    .badge {
      display: inline-block; font-size: .8rem; font-weight: 650; padding: .25rem .65rem;
      border-radius: 999px; background: var(--surface-2); color: var(--muted); border: 1px solid var(--border);
    }
    .muted { color: var(--muted); }
    @media (max-width: 560px) {
      .wrap { padding: 1rem .85rem 2.5rem; }
      .card { padding: 1.15rem; }
      .actions .btn { flex: 1 1 calc(50% - .55rem); }
    }
"""

_BRAND = '<div class="brand"><span class="logo">\U0001f5a5️</span><span class="name">Browser Handoff</span></div>'

# Small inline "copy" glyph reused by every click-to-copy control.
_COPY_ICON = (
    '<svg class="copy-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<rect x="9" y="9" width="13" height="13" rx="2"/>'
    '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>'
)


def _copy_button(target_id: str, label: str = "Copy") -> str:
    """Render a click-to-copy button that copies the text content of ``target_id``."""
    return (
        f'<button type="button" class="copy-btn" data-copy="{target_id}" '
        f'aria-label="Copy {label.lower()}">{_COPY_ICON}<span class="copy-text">{label}</span></button>'
    )


def _html_head(title: str, extra_css: str = "") -> str:
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n'
        '  <meta charset="utf-8" />\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1" />\n'
        '  <meta name="color-scheme" content="light dark" />\n'
        f"  <title>{title}</title>\n"
        "  <style>" + BASE_CSS + extra_css + "  </style>\n"
        "</head>\n"
    )


LANDING_PAGE_TEMPLATE = templates.from_string(
    _html_head("Browser Handoff Service")
    + """<body data-base-path="{{ base_path }}">
  <div class="wrap">
    """
    + _BRAND
    + """
    <main>
      <div class="card">
        <h1 style="margin-top:0">Hand off a browser, safely</h1>
        <p class="lead">Spin up a managed browser session and pass control between agents and humans without losing the thread.</p>
        <div class="actions">
          <button id="start" class="btn btn-primary">Start a browser session</button>
        </div>
        <p id="start-status" class="muted" role="status" aria-live="polite"></p>
      </div>
      <nav class="actions">
        <a class="btn" href="{{ base_path }}/sessions">View Sessions</a>
        <a class="btn" href="{{ base_path }}/jars">Saved logins</a>
        <a class="btn" href="{{ base_path }}/docs">API Docs</a>
        <a class="btn" href="{{ base_path }}/health">Health Status</a>
      </nav>
    </main>
  </div>
  <script>
    // Keep API calls under the public path prefix (configured public URL or proxy prefix).
    const basePath = document.body.dataset.basePath || "";
    document.querySelector("#start").onclick = async () => {
      const status = document.querySelector("#start-status");
      status.textContent = "Starting…";
      const res = await fetch(basePath + "/v1/sessions", {
        method: "POST",
        // The browser authenticates to Envoy with its OIDC session cookie; Envoy
        // validates it and forwards the OIDC access token upstream as Authorization.
        credentials: "same-origin",
        headers: {"content-type": "application/json"},
        body: JSON.stringify({
          conversation_id: `conv_${Date.now()}`,
          initial_owner: "human",
          // Detect the user's aspect ratio so the session matches their device.
          client_viewport: {
            width: window.innerWidth || screen.width,
            height: window.innerHeight || screen.height,
          },
        }),
      });
      let json = {};
      try {
        json = await res.json();
      } catch {
        json = {};
      }
      if (!res.ok || !json.session_url) {
        status.textContent = json.detail || "Could not start a session.";
        return;
      }
      window.location.href = json.session_url;
    };
  </script>
</body>
</html>"""
)

SESSION_LIST_TEMPLATE = templates.from_string(
    _html_head(
        "Sessions - Browser Handoff Service",
        extra_css="""
    .session-list { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: .6rem; }
    .session-list li {
      display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap;
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-sm);
      box-shadow: var(--shadow); padding: .85rem 1rem;
    }
    .session-list .sid { font-weight: 600; text-decoration: none; word-break: break-all; }
    .session-list .sid:hover { text-decoration: underline; }
""",
    )
    + """<body>
  <div class="wrap">
    """
    + _BRAND
    + """
    <nav class="crumbs"><a href="/">Home</a><span class="sep">›</span><span>Sessions</span></nav>
    <main>
      <h1>Sessions</h1>
      {% if sessions %}
        <ul class="session-list">
          {% for s in sessions %}
            <li>
              <a class="sid" href="/sessions/{{ s.session_id }}">{{ s.session_id }}</a>
              <span class="badge">{{ s.state }}</span>
            </li>
          {% endfor %}
        </ul>
      {% else %}
        <div class="card"><p class="empty muted" style="margin:0">No active sessions found.</p></div>
      {% endif %}
    </main>
  </div>
</body>
</html>"""
)

JARS_PAGE_TEMPLATE = templates.from_string(
    _html_head(
        "Saved logins - Browser Handoff Service",
        extra_css="""
    .jar-list { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: .6rem; }
    .jar-list li {
      display: flex; align-items: center; justify-content: space-between; gap: 1rem; flex-wrap: wrap;
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-sm);
      box-shadow: var(--shadow); padding: .85rem 1rem;
    }
    .jar-meta { min-width: 0; }
    .jar-label { font-weight: 600; word-break: break-word; }
    .jar-origins { font-size: .82rem; color: var(--muted); word-break: break-all; }
""",
    )
    + """<body data-base-path="{{ base_path }}">
  <div class="wrap">
    """
    + _BRAND
    + """
    <nav class="crumbs"><a href="/">Home</a><span class="sep">›</span><span>Saved logins</span></nav>
    <main>
      <h1>Saved logins</h1>
      <p class="lead">Logins you have saved for the assistant. Deleting one is a real-time kill switch: it forgets the stored session and closes any live browser using it.</p>
      {% if jars %}
        <ul class="jar-list">
          {% for j in jars %}
            <li data-jar-id="{{ j.jar_id }}">
              <span class="jar-meta">
                <span class="jar-label">{{ j.label }}</span><br />
                <span class="jar-origins">{{ j.origins | join(", ") }}</span>
                <span class="badge">{{ j.last_probe_result or "not probed" }}</span>
                {% if j.invalidated_at %}<span class="badge">needs re-login</span>{% endif %}
              </span>
              <button class="btn btn-danger jar-delete" type="button">Forget</button>
            </li>
          {% endfor %}
        </ul>
      {% else %}
        <div class="card"><p class="empty muted" style="margin:0">No saved logins.</p></div>
      {% endif %}
      <p id="jars-error" class="muted" role="alert"></p>
    </main>
  </div>
  <script>
    const basePath = document.body.dataset.basePath || "";
    document.addEventListener("click", async (event) => {
      const btn = event.target.closest(".jar-delete");
      if (!btn) return;
      const li = btn.closest("li");
      const jarId = li && li.dataset.jarId;
      if (!jarId) return;
      btn.disabled = true;
      const res = await fetch(`${basePath}/v1/jars/${encodeURIComponent(jarId)}`, {
        method: "DELETE",
        credentials: "same-origin",
      });
      if (res.ok) {
        li.remove();
      } else {
        btn.disabled = false;
        let detail = "Could not forget this login.";
        try { detail = (await res.json()).detail || detail; } catch {}
        document.querySelector("#jars-error").textContent = detail;
      }
    });
  </script>
</body>
</html>"""
)

SESSION_DETAIL_TEMPLATE = templates.from_string(
    _html_head(
        "Browser handoff {{ session.session_id }}",
        extra_css="""
    .status { margin: 0 0 1rem; font-size: .95rem; color: var(--muted); display: flex; align-items: center; gap: .5rem; flex-wrap: wrap; }
    .field { margin: 1.25rem 0; }
    .field label { display: block; font-weight: 600; font-size: .9rem; margin-bottom: .4rem; }
    .field .actions { margin-bottom: 0; }
    .notice {
      background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius-sm);
      padding: .9rem 1rem; margin: 1rem 0 0; font-size: .92rem;
    }
    .notice p { margin: .4rem 0; }
    .notice p:first-child { margin-top: 0; }
    .notice p:last-child { margin-bottom: 0; }
    .error { border-color: var(--danger); color: var(--danger); background: var(--surface); }
    .viewport {
      width: min(100%, calc(85vh * {{ viewport_width }} / {{ viewport_height }}));
      aspect-ratio: {{ viewport_width }} / {{ viewport_height }}; margin: 0 auto;
      border-top: 1px solid var(--border); border-bottom: 1px solid var(--border);
      display: grid; place-items: center; background: var(--surface-2); color: var(--muted);
      overflow: hidden;
    }
    .viewport.connected { display: block; }
    .viewport iframe { width: 100%; height: 100%; border: 0; display: block; }
    .screencast-shell { width: 100%; height: 100%; display: flex; flex-direction: column; background: var(--surface-2); }
    .screencast-bar {
      flex: 0 0 auto; display: flex; align-items: center; gap: .35rem; padding: .35rem .5rem;
      background: var(--surface); border-bottom: 1px solid var(--border);
    }
    .screencast-bar button {
      font: inherit; font-size: .85rem; padding: .3rem .6rem; min-height: 32px;
      border: 1px solid var(--border); border-radius: 6px; background: var(--surface);
      color: var(--text); cursor: pointer;
    }
    .screencast-bar button:hover { background: var(--surface-2); }
    .screencast-url {
      flex: 1 1 auto; min-width: 0; font: inherit; font-size: .85rem; padding: .3rem .55rem; min-height: 32px;
      border: 1px solid var(--border); border-radius: 6px; background: var(--surface-2); color: var(--text);
    }
    .screencast-canvas {
      flex: 1 1 auto; width: 100%; min-height: 0; object-fit: contain; display: block;
      background: #000; outline: none; touch-action: none; cursor: default;
    }
    .screencast-canvas:focus-visible { box-shadow: inset 0 0 0 2px var(--primary); }
    .copy-label { font-weight: 600; font-size: .85rem; margin: .9rem 0 .3rem; }
    .copy-row { display: flex; align-items: stretch; gap: .4rem; margin: .35rem 0; }
    .copy-row code, .copy-row pre {
      flex: 1 1 auto; min-width: 0; margin: 0; padding: .6rem .7rem; background: var(--surface-2);
      border: 1px solid var(--border); border-radius: var(--radius-sm); color: var(--text);
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .85rem;
      white-space: pre-wrap; word-break: break-word; max-height: 11rem; overflow: auto;
    }
    .copy-btn {
      flex: 0 0 auto; display: inline-flex; align-items: center; gap: .35rem; align-self: flex-start;
      padding: 0 .8rem; min-height: 40px; font: inherit; font-size: .85rem; font-weight: 560;
      border: 1px solid var(--border); border-radius: var(--radius-sm);
      background: var(--surface); color: var(--text); cursor: pointer;
    }
    .copy-btn:hover { background: var(--surface-2); }
    .copy-btn:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
    .copy-icon { width: 15px; height: 15px; flex: none; }
    .handover-details { margin-top: .75rem; }
    .handover-details summary { cursor: pointer; font-size: .88rem; color: var(--muted); }
""",
    )
    + """<body data-session-id="{{ session.session_id }}" data-token="{{ token }}" data-base-path="{{ base_path }}">
  <div class="wrap">
    """
    + _BRAND
    + """
    <nav class="crumbs">
      <a href="/">Home</a><span class="sep">›</span>
      <a href="/sessions">Sessions</a><span class="sep">›</span>
      <span>{{ session.session_id }}</span>
    </nav>
    <main>
      <div class="card">
        <h1 style="margin-top:0">Browser handoff</h1>
        <p class="status">State: <strong id="state" class="badge">{{ session.state }}</strong></p>
        <p id="handoff-note" class="lead">{{ session.handoff_note }}</p>
        <div class="actions">
          <button id="claim" class="btn btn-primary">Claim</button>
          <button id="extend" class="btn">Extend</button>
          <button id="sensitive" class="btn">Mark sensitive</button>
        </div>
        <div class="field">
          <label for="handover-note">Hand over to an agent</label>
          <input id="handover-note" type="text" placeholder="What should the agent do next?" />
          <div class="actions">
            <button id="handover" class="btn btn-primary">Hand over to agent</button>
          </div>
        </div>
        {% if not session.jar_id and save_jar_available %}
        <div class="field">
          <label for="save-jar-label">Save this login for the assistant</label>
          <input id="save-jar-label" type="text" placeholder="Name this login, e.g. Woolworths (me)" />
          <div class="actions">
            <button id="save-jar" class="btn">Save this login</button>
          </div>
          <p id="save-jar-status" class="muted" role="status" aria-live="polite"></p>
        </div>
        {% endif %}
        <div class="actions">
          <button id="complete" class="btn">Complete</button>
          <button id="cancel" class="btn btn-danger">Cancel</button>
        </div>
        {% if not session.authenticated_site %}
        <div id="handover-result" class="notice" hidden>
          <p><strong>Ready to hand back to your agent.</strong></p>
          <p class="muted">Copy the message below and send it to your agent — it has everything needed to take over.</p>
          <div class="copy-row">
            <pre id="agent-instruction"></pre>
            """
    + _copy_button("agent-instruction", "Copy message")
    + """
          </div>
          <details class="handover-details">
            <summary>Show the raw token and endpoint</summary>
            <p class="copy-label">One-time token</p>
            <div class="copy-row">
              <code id="handover-token"></code>
              """
    + _copy_button("handover-token")
    + """
            </div>
            <p class="copy-label">Claim endpoint</p>
            <div class="copy-row">
              <code id="handover-claim-url"></code>
              """
    + _copy_button("handover-claim-url")
    + """
            </div>
          </details>
        </div>
        <p id="handover-pending" class="notice" hidden>Handover pending — the one-time token was shown once and can't be shown again. Click Cancel to stop and start over.</p>
        {% else %}
        <p id="handover-pending" class="notice" hidden>Ready to resume. Tell your assistant to continue the website task.</p>
        {% endif %}
        <p id="action-error" class="notice error" role="alert" hidden></p>
      </div>
    </main>
  </div>
  <div class="viewport" id="viewport">Remote viewport not connected</div>
  <script>
    const sid = document.body.dataset.sessionId;
    let token = document.body.dataset.token;
    // When the service is reached under a path prefix (a configured public URL or an
    // X-Forwarded-Prefix proxy), API calls from this page must carry that prefix too.
    const basePath = document.body.dataset.basePath || "";
    function showError(message) {
      const el = document.querySelector("#action-error");
      el.textContent = message || "Something went wrong.";
      el.hidden = false;
    }
    function clearError() {
      const el = document.querySelector("#action-error");
      el.hidden = true;
      el.textContent = "";
    }
    function action(fn) {
      return async () => {
        try {
          clearError();
          await fn();
        } catch (err) {
          showError(err && err.message ? err.message : "Something went wrong.");
        }
      };
    }
    async function copyText(text, btn) {
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const area = document.createElement("textarea");
          area.value = text;
          area.style.position = "fixed";
          area.style.opacity = "0";
          document.body.appendChild(area);
          area.select();
          document.execCommand("copy");
          area.remove();
        }
        const label = btn.querySelector(".copy-text");
        if (label) {
          const original = label.dataset.label || label.textContent;
          label.dataset.label = original;
          label.textContent = "Copied";
          setTimeout(() => { label.textContent = original; }, 1500);
        }
      } catch (err) {
        showError("Couldn't copy to clipboard — select the text and copy manually.");
      }
    }
    document.addEventListener("click", (event) => {
      const btn = event.target.closest(".copy-btn");
      if (!btn) return;
      const target = document.getElementById(btn.dataset.copy);
      if (target) copyText(target.textContent, btn);
    });
    async function post(path, body) {
      const res = await fetch(basePath + path, {method: "POST", headers: {"content-type": "application/json"}, body: JSON.stringify(body)});
      let json = {};
      try {
        json = await res.json();
      } catch {
        json = {};
      }
      if (!res.ok) throw new Error(json.detail || res.statusText || "Request failed");
      if (json.state) document.querySelector("#state").textContent = json.state;
      return json;
    }
    let activeScreencastCleanup = null;
    function mountScreencast(viewport, wsUrl) {
      const shell = document.createElement("div");
      shell.className = "screencast-shell";
      const bar = document.createElement("div");
      bar.className = "screencast-bar";
      const backBtn = document.createElement("button");
      backBtn.type = "button";
      backBtn.title = "Back";
      backBtn.textContent = "←";
      const reloadBtn = document.createElement("button");
      reloadBtn.type = "button";
      reloadBtn.title = "Reload";
      reloadBtn.textContent = "↻";
      const urlInput = document.createElement("input");
      urlInput.type = "text";
      urlInput.className = "screencast-url";
      urlInput.placeholder = "https://...";
      urlInput.setAttribute("aria-label", "Page URL");
      const goBtn = document.createElement("button");
      goBtn.type = "button";
      goBtn.textContent = "Go";
      bar.append(backBtn, reloadBtn, urlInput, goBtn);
      const canvas = document.createElement("canvas");
      canvas.className = "screencast-canvas";
      canvas.tabIndex = 0;
      canvas.setAttribute("aria-label", "Remote browser tab");
      shell.append(bar, canvas);
      viewport.replaceChildren(shell);
      viewport.classList.add("connected");

      const ctx = canvas.getContext("2d");
      const ws = new WebSocket(wsUrl);
      let deviceWidth = {{ viewport_width }};
      let deviceHeight = {{ viewport_height }};
      let moveQueued = false;
      let pendingMove = null;
      const send = (payload) => {
        if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(payload));
      };
      const toDeviceCoords = (event) => {
        const rect = canvas.getBoundingClientRect();
        if (!rect.width || !rect.height) return {x: 0, y: 0};
        const scale = Math.min(rect.width / deviceWidth, rect.height / deviceHeight);
        const drawW = deviceWidth * scale;
        const drawH = deviceHeight * scale;
        const offsetX = (rect.width - drawW) / 2;
        const offsetY = (rect.height - drawH) / 2;
        return {
          x: Math.max(0, Math.min(deviceWidth, (event.clientX - rect.left - offsetX) / scale)),
          y: Math.max(0, Math.min(deviceHeight, (event.clientY - rect.top - offsetY) / scale)),
        };
      };
      const buttonName = (b) => (b === 1 ? "middle" : b === 2 ? "right" : "left");

      ws.onmessage = (event) => {
        let msg;
        try { msg = JSON.parse(event.data); } catch { return; }
        if (msg.type !== "frame" || !msg.data) return;
        if (msg.width > 0) deviceWidth = msg.width;
        if (msg.height > 0) deviceHeight = msg.height;
        if (typeof msg.url === "string" && /^https?:[/][/]/i.test(msg.url) && document.activeElement !== urlInput) {
          urlInput.value = msg.url;
        }
        const img = new Image();
        img.onload = () => {
          if (canvas.width !== img.naturalWidth || canvas.height !== img.naturalHeight) {
            canvas.width = img.naturalWidth;
            canvas.height = img.naturalHeight;
          }
          ctx.drawImage(img, 0, 0);
        };
        img.src = "data:image/jpeg;base64," + msg.data;
      };
      ws.onclose = () => {
        if (shell.isConnected) {
          viewport.classList.remove("connected");
          viewport.textContent = "Remote viewport disconnected";
        }
      };

      const goUrl = () => {
        let raw = urlInput.value.trim();
        if (!raw) return;
        if (!/^https?:[/][/]/i.test(raw)) raw = "https://" + raw;
        send({type: "navigate", action: "goto", url: raw});
        canvas.focus();
      };
      backBtn.onclick = () => { send({type: "navigate", action: "back"}); canvas.focus(); };
      reloadBtn.onclick = () => { send({type: "navigate", action: "reload"}); canvas.focus(); };
      goBtn.onclick = goUrl;
      urlInput.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); goUrl(); }
      });

      canvas.addEventListener("contextmenu", (e) => e.preventDefault());
      canvas.addEventListener("pointerdown", (e) => {
        canvas.focus();
        try { canvas.setPointerCapture(e.pointerId); } catch {}
        const pt = toDeviceCoords(e);
        send({type: "mouse", action: "down", x: pt.x, y: pt.y, button: buttonName(e.button), clickCount: e.detail || 1});
      });
      canvas.addEventListener("pointerup", (e) => {
        try { canvas.releasePointerCapture(e.pointerId); } catch {}
        const pt = toDeviceCoords(e);
        send({type: "mouse", action: "up", x: pt.x, y: pt.y, button: buttonName(e.button), clickCount: e.detail || 1});
      });
      canvas.addEventListener("pointermove", (e) => {
        pendingMove = toDeviceCoords(e);
        if (moveQueued) return;
        moveQueued = true;
        requestAnimationFrame(() => {
          moveQueued = false;
          if (pendingMove) send({type: "mouse", action: "move", x: pendingMove.x, y: pendingMove.y});
        });
      });
      canvas.addEventListener("wheel", (e) => {
        e.preventDefault();
        send({type: "wheel", deltaX: e.deltaX, deltaY: e.deltaY});
      }, {passive: false});

      const specialKeys = new Set([
        "Enter", "Tab", "Backspace", "Delete", "Escape",
        "ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown",
        "Home", "End", "PageUp", "PageDown",
      ]);
      canvas.addEventListener("keydown", (e) => {
        if (e.metaKey || e.ctrlKey) {
          if (e.key.toLowerCase() === "a") {
            e.preventDefault();
            send({type: "shortcut", action: "select_all"});
          } else if (e.key === "Backspace") {
            e.preventDefault();
            send({type: "shortcut", action: "backspace_word"});
          }
          return;
        }
        if (e.altKey && e.key === "Backspace") {
          e.preventDefault();
          send({type: "shortcut", action: "backspace_word"});
          return;
        }
        if (specialKeys.has(e.key)) {
          e.preventDefault();
          send({type: "key", key: (e.shiftKey ? "Shift+" : "") + e.key});
          return;
        }
        if (e.key.length === 1 && !e.altKey) {
          e.preventDefault();
          send({type: "text", text: e.key});
        }
      });
      const onPaste = (e) => {
        if (document.activeElement !== canvas) return;
        const pasted = e.clipboardData ? e.clipboardData.getData("text/plain") : "";
        if (pasted) {
          e.preventDefault();
          send({type: "text", text: pasted});
        }
      };
      window.addEventListener("paste", onPaste);
      activeScreencastCleanup = () => {
        window.removeEventListener("paste", onPaste);
        try { ws.close(); } catch {}
      };
    }
    async function connectViewport() {
      if (activeScreencastCleanup) {
        activeScreencastCleanup();
        activeScreencastCleanup = null;
      }
      const viewport = document.querySelector("#viewport");
      viewport.classList.remove("connected");
      viewport.textContent = "Connecting remote viewport...";
      const remote = await fetch(`${basePath}/v1/sessions/${sid}/remote?token=${encodeURIComponent(token)}`);
      let json = {};
      try {
        json = await remote.json();
      } catch {
        json = {};
      }
      if (!remote.ok || (!json.novnc_url && !json.screencast_url)) {
        viewport.textContent = json.detail || "Remote viewport unavailable";
        return;
      }
      if (json.novnc_url) {
        const frame = document.createElement("iframe");
        frame.title = "noVNC remote browser session";
        frame.src = json.novnc_url;
        frame.allow = "clipboard-read; clipboard-write";
        viewport.replaceChildren(frame);
        viewport.classList.add("connected");
        return;
      }
      mountScreencast(viewport, json.screencast_url);
    }
    document.querySelector("#claim").onclick = action(async () => {
      const claim = await post(`/v1/sessions/${sid}/claim`, {token});
      token = claim.control_token;
      document.body.dataset.token = token;
      await connectViewport();
    });
    document.querySelector("#extend").onclick = action(() => post(`/v1/sessions/${sid}/extend`, {token, minutes: 5}));
    document.querySelector("#sensitive").onclick = action(() => post(`/v1/sessions/${sid}/mark-sensitive`, {token}));
    document.querySelector("#handover").onclick = action(async () => {
      const result = await post(`/v1/sessions/${sid}/handover`, {token, handoff_note: document.querySelector("#handover-note").value});
      if (!result.handover_token) {
        document.querySelector("#handover-pending").hidden = false;
        return;
      }
      document.querySelector("#handover-token").textContent = result.handover_token;
      document.querySelector("#handover-claim-url").textContent = result.agent_claim_url;
      document.querySelector("#agent-instruction").textContent =
        "Take over the browser session I set up. Claim it using your own service credentials by sending:\\n\\n"
        + "POST " + result.agent_claim_url + "\\n"
        + "Content-Type: application/json\\n\\n"
        + JSON.stringify({token: result.handover_token});
      document.querySelector("#handover-result").hidden = false;
    });
    // The "Save this login" action is only rendered for a jarless session (a jar-loaded
    // session is re-filtered from its stored scope, never re-saved from the live page).
    const saveJarBtn = document.querySelector("#save-jar");
    if (saveJarBtn) saveJarBtn.onclick = action(async () => {
      const status = document.querySelector("#save-jar-status");
      const label = (document.querySelector("#save-jar-label").value || "").trim() || "Saved login";
      status.textContent = "Saving this login…";
      // origins omitted => the server captures the current origin under the control token;
      // an empty probe is a signal-less probe (surfaced as "uncertain", never a fake "fresh").
      const result = await post(`/v1/sessions/${sid}/save-jar`, {token, label, probe: {}});
      status.textContent = `Saved as “${result.label}”. Manage saved logins on the Saved logins page.`;
    });
    document.querySelector("#complete").onclick = action(() => post(`/v1/sessions/${sid}/complete`, {token, outcome: "done"}));
    document.querySelector("#cancel").onclick = action(() => post(`/v1/sessions/${sid}/cancel`, {token, outcome: "cancelled"}));
    const initialState = document.querySelector("#state").textContent.trim();
    if (token && initialState === "human_active") {
      connectViewport();
    }
    if (initialState === "handover_requested") {
      document.querySelector("#handover-pending").hidden = false;
    }
  </script>
</body>
</html>"""
)

ERROR_PAGE_TEMPLATE = templates.from_string(
    _html_head("{{ status_code }} · Browser Handoff Service")
    + """<body>
  <div class="wrap">
    """
    + _BRAND
    + """
    <main>
      <div class="card">
        <span class="badge">Error {{ status_code }}</span>
        <h1 style="margin:.7rem 0 0">{{ title }}</h1>
        <p class="lead">{{ message }}</p>
        <div class="actions">
          <a class="btn btn-primary" href="/">Back to home</a>
          <a class="btn" href="/sessions">View Sessions</a>
        </div>
      </div>
    </main>
  </div>
</body>
</html>"""
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    reaper = asyncio.create_task(_expiry_loop())
    try:
        yield
    finally:
        reaper.cancel()
        await registry.close_all()


app = FastAPI(title="Browser Handoff Service", lifespan=lifespan)


ERROR_TITLES = {
    400: "Bad request",
    401: "Sign in required",
    403: "Access denied",
    404: "Not found",
    409: "Session conflict",
    410: "Session expired",
    503: "Service unavailable",
}


def _renders_html_page(request: Request) -> bool:
    """The browser-facing pages live at /, /sessions and /sessions/{id}.

    Errors there should be a styled HTML page; everything else (the /v1 API,
    health checks, proxied assets) keeps returning JSON.
    """
    path = request.url.path
    return path in ("/", "/sessions", "/jars") or path.startswith("/sessions/")


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> Response:
    detail = exc.detail if isinstance(exc.detail, str) and exc.detail else "Something went wrong."
    if _renders_html_page(request):
        message = detail[:1].upper() + detail[1:]
        if message and message[-1] not in ".!?":
            message += "."
        html = ERROR_PAGE_TEMPLATE.render(
            status_code=exc.status_code,
            title=ERROR_TITLES.get(exc.status_code, "Something went wrong"),
            message=message,
        )
        return HTMLResponse(html, status_code=exc.status_code, headers=exc.headers)
    return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError) -> Response:
    if request.url.path.rstrip("/").endswith("/fill-payment"):
        # Never echo raw request payloads (card.number / card.cvc) back in 422 validation errors.
        sanitized = [
            {
                "type": err.get("type", "value_error"),
                "loc": list(err.get("loc", ())),
                "msg": err.get("msg", "validation error"),
            }
            for err in exc.errors()
        ]
        return JSONResponse({"detail": sanitized}, status_code=422)
    return await request_validation_exception_handler(request, exc)


OIDC_JWKS_URL_ENV = "BROWSER_HANDOFF_OIDC_JWKS_URL"
OIDC_AUDIENCE_ENV = "BROWSER_HANDOFF_OIDC_AUDIENCE"
OIDC_ISSUER_ENV = "BROWSER_HANDOFF_OIDC_ISSUER"
OIDC_LEEWAY_ENV = "BROWSER_HANDOFF_OIDC_LEEWAY_SECONDS"

# PyJWT validates iat/nbf/exp against the local clock with zero tolerance, so a
# token minted microseconds ago on another host can arrive with iat > now and be
# rejected as "not yet valid". Real deployments always allow some skew; 60s is
# the usual default (oauth2-proxy, the Keycloak adapters).
DEFAULT_OIDC_LEEWAY_SECONDS = 60.0

_jwks_client = None


def _get_jwks_client() -> jwt.PyJWKClient | None:
    global _jwks_client
    url = os.environ.get(OIDC_JWKS_URL_ENV)
    if url and _jwks_client is None:
        _jwks_client = jwt.PyJWKClient(url)
    return _jwks_client


def _oidc_leeway() -> float:
    raw = os.environ.get(OIDC_LEEWAY_ENV)
    if not raw:
        return DEFAULT_OIDC_LEEWAY_SECONDS
    try:
        leeway = float(raw)
    except ValueError:
        logger.warning("%s=%r is not a number; using %ss", OIDC_LEEWAY_ENV, raw, DEFAULT_OIDC_LEEWAY_SECONDS)
        return DEFAULT_OIDC_LEEWAY_SECONDS
    if leeway < 0:
        logger.warning("%s=%r is negative; using %ss", OIDC_LEEWAY_ENV, raw, DEFAULT_OIDC_LEEWAY_SECONDS)
        return DEFAULT_OIDC_LEEWAY_SECONDS
    return leeway


def require_service_auth(authorization: str | None = Header(default=None)) -> AuthContext:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="missing or invalid authorization header format")

    token = authorization[len("Bearer ") :]

    # Only a JWT can plausibly be an OIDC token; the agent's opaque service token
    # never is. Used to keep the failure reporting below aimed at the right side.
    looks_like_jwt = token.count(".") == 2
    oidc_error: str | None = None

    jwks_client = _get_jwks_client()
    if jwks_client:
        issuer = os.environ.get(OIDC_ISSUER_ENV)
        if not issuer:
            raise HTTPException(status_code=503, detail="OIDC issuer is not configured")

        try:
            signing_key = jwks_client.get_signing_key_from_jwt(token)
            audience = os.environ.get(OIDC_AUDIENCE_ENV)
            options: Options | None = {"verify_aud": False} if not audience else None

            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=audience,
                issuer=issuer,
                options=options,
                leeway=_oidc_leeway(),
            )
            subject = claims.get("sub") if isinstance(claims, dict) and isinstance(claims.get("sub"), str) else None
            return AuthContext(actor_type="human", subject=subject)
        except jwt.PyJWTError as e:
            # An agent authenticates with the opaque service token, which is not a
            # JWT and always fails here — that's the expected path, so keep it quiet.
            # A human comes in through the gateway with a real JWT; if that fails we
            # fall back to the service-token check. Surface the real reason (bad
            # audience/issuer, unreachable JWKS, expired token) so it isn't swallowed.
            if looks_like_jwt:
                oidc_error = str(e)
                logger.warning("OIDC token validation failed, falling back to service token: %s", e)
            else:
                logger.debug("Non-JWT bearer token; trying service-token fallback: %s", e)
            pass  # Try fallback
        except Exception as e:
            logging.error(f"Unexpected error during OIDC validation: {e}")
            raise HTTPException(status_code=500, detail="Internal server error during auth") from e

    service_token = os.environ.get(SERVICE_TOKEN_ENV)
    if not service_token:
        if jwks_client:
            raise HTTPException(status_code=401, detail="invalid OIDC token and no fallback service token configured")
        raise HTTPException(status_code=503, detail="service token is not configured")
    if token != service_token:
        # A caller who presented a JWT was never trying the service token, so
        # "invalid service token" sends them hunting in the wrong place. Report
        # why the OIDC check actually rejected them.
        if oidc_error:
            raise HTTPException(status_code=401, detail=f"invalid OIDC token: {oidc_error}")
        raise HTTPException(status_code=401, detail="invalid service token")
    return AuthContext(actor_type="agent")


def require_agent_auth(authorization: str | None = Header(default=None)) -> AuthContext:
    auth = require_service_auth(authorization)
    if auth.actor_type != "agent":
        raise HTTPException(status_code=403, detail="agent service token required")
    return auth


def map_errors(exc: Exception) -> HTTPException:
    if isinstance(exc, NotFoundError):
        return HTTPException(status_code=404, detail="unknown session")
    if isinstance(exc, DownloadNotFoundError):
        return HTTPException(status_code=404, detail="unknown download")
    if isinstance(exc, DownloadValidationError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, DownloadNotReadyError):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, AuthorizationError):
        return HTTPException(status_code=403, detail=str(exc))
    if isinstance(exc, SessionInactiveError):
        return HTTPException(status_code=410, detail=str(exc))
    # Cookie-jar failures. Order matters: subclasses before the JarError base.
    if isinstance(exc, JarDisabledError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, JarNotFoundError):
        return HTTPException(status_code=404, detail="unknown jar")
    if isinstance(exc, JarValidationError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, (JarRevokedError, JarDecryptError)):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, JarError):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, WorkerHangError):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, (ConflictError, TransitionError)):
        return HTTPException(status_code=409, detail=str(exc))
    # Unclassified failures collapse into an opaque 500 whose only detail is
    # str(exc); without the traceback in the container logs there is nothing to
    # debug from. Emit the full Python stack trace so the originating
    # runtime/Playwright failure is visible in Kubernetes logs.
    logger.exception("unhandled error mapped to HTTP 500: %s", exc, exc_info=exc)
    return HTTPException(status_code=500, detail=str(exc))


PUBLIC_URL_ENV = "BROWSER_HANDOFF_PUBLIC_URL"


def public_base_url(request: Request) -> str:
    """Resolve the externally reachable base URL used in links we hand to users and agents.

    When BROWSER_HANDOFF_PUBLIC_URL is set it always wins, so the service never tells a
    user or agent to visit an internal address (e.g. a cluster.local Service URL) it picked
    up from the request host. Otherwise we fall back to standard reverse-proxy forwarding
    headers, then to the request's own scheme/host.
    """
    configured = _configured_public_base_url()
    if configured is not None:
        return configured
    scheme = _first_forwarded_value(request.headers.get("x-forwarded-proto")) or request.url.scheme
    host = _first_forwarded_value(request.headers.get("x-forwarded-host")) or request.url.netloc
    prefix = _first_forwarded_value(request.headers.get("x-forwarded-prefix")) or request.scope.get("root_path", "")
    normalized_prefix = prefix.strip("/") if prefix else ""
    path = f"/{normalized_prefix}/" if normalized_prefix else "/"
    return urlunsplit((scheme, host, path, "", ""))


_PUBLIC_URL_ADAPTER = TypeAdapter(HttpUrl)


def _configured_public_base_url() -> str | None:
    raw = os.environ.get(PUBLIC_URL_ENV, "").strip()
    if not raw:
        return None
    parts = urlsplit(raw)
    normalized_prefix = parts.path.strip("/")
    path = f"/{normalized_prefix}/" if normalized_prefix else "/"
    normalized = urlunsplit((parts.scheme, parts.netloc, path, "", ""))
    # Validate scheme + authority (host/port) with a real URL validator so a malformed value
    # like "https://bad host" or "https://host:bad" is rejected here rather than later, after a
    # browser is launched or the session has already been mutated.
    if parts.scheme not in ("http", "https") or not _is_valid_http_url(normalized):
        raise HTTPException(
            status_code=500,
            detail=f"{PUBLIC_URL_ENV} must be an absolute http(s) URL with a valid host, e.g. https://browser.example.com",
        )
    return normalized


def _is_valid_http_url(value: str) -> bool:
    try:
        _PUBLIC_URL_ADAPTER.validate_python(value)
    except ValidationError:
        return False
    return True


def _public_base_path(request: Request) -> str:
    """The public path prefix (e.g. "/browser" or "") that browser-facing pages must prepend
    to their own API calls so they keep working when the service is exposed under a prefix."""
    return urlsplit(public_base_url(request)).path.rstrip("/")


def _first_forwarded_value(value: str | None) -> str | None:
    if not value:
        return None
    first = value.split(",", 1)[0].strip()
    return first or None


@app.get("/", response_class=HTMLResponse)
async def landing_page(request: Request):
    return LANDING_PAGE_TEMPLATE.render(base_path=_public_base_path(request))


DEFAULT_UNHEALTHY_LAUNCH_TIMEOUTS = 3


def _unhealthy_launch_timeout_threshold() -> int:
    raw = os.environ.get("BROWSER_UNHEALTHY_LAUNCH_TIMEOUTS", "").strip()
    if not raw:
        return DEFAULT_UNHEALTHY_LAUNCH_TIMEOUTS
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_UNHEALTHY_LAUNCH_TIMEOUTS
    return max(1, value)


@app.get("/health")
@app.get("/healthz")
async def health():
    threshold = _unhealthy_launch_timeout_threshold()
    consecutive_timeouts = registry.consecutive_launch_timeouts
    ok = consecutive_timeouts < threshold
    payload: dict[str, object] = {
        "ok": ok,
        "active_sessions": registry.active_session_count(),
        "consecutive_launch_timeouts": consecutive_timeouts,
        "remote_display": remote_display_status().__dict__,
    }
    if not ok:
        payload["reason"] = "consecutive_launch_timeouts"
        if registry.last_launch_timeout_error:
            payload["last_launch_timeout_error"] = registry.last_launch_timeout_error
        return JSONResponse(payload, status_code=503)
    return payload


@app.post("/v1/sessions")
async def create_session(
    req: CreateSessionRequest, request: Request, auth: Annotated[AuthContext, Depends(require_service_auth)]
):
    if auth.actor_type == "human":
        if "initial_owner" in req.model_fields_set and req.initial_owner != "human":
            raise HTTPException(status_code=403, detail="OIDC users can only start human-owned sessions")
        req = req.model_copy(update={"initial_owner": "human"})
    # Jar loads are the FA (service-token) path only. A direct OIDC human create must not be
    # able to seed a human-owned context with any saved jar and bypass FA's load-authorization
    # gate, so jar_id is rejected for OIDC callers.
    if req.jar_id is not None and auth.actor_type != "agent":
        raise HTTPException(status_code=403, detail="loading a saved session requires the service token")
    _validate_authenticated_site_request(req, auth)
    # Resolve (and validate) the public base URL before launching a browser, so a
    # misconfigured BROWSER_HANDOFF_PUBLIC_URL fails fast instead of leaking a started session.
    base_url = public_base_url(request).rstrip("/")
    try:
        session, control_token = await registry.create_session(req, owner_subject=auth.subject)
    except HTTPException:
        raise
    except Exception as exc:
        raise map_errors(exc) from exc
    if session.state == SessionState.FAILED:
        raise HTTPException(status_code=503, detail="browser runtime unavailable")
    if control_token is None:
        return session
    response = session.model_dump(mode="json")
    response["control_token"] = control_token
    response["session_url"] = f"{base_url}/sessions/{session.session_id}?token={control_token}"
    return response


def _validate_authenticated_site_request(req: CreateSessionRequest, auth: AuthContext) -> None:
    """Reject every authenticated-site request shape that would widen the session.

    Each check is a 400 for a combination whose only coherent reading is "the caller wanted a
    protection turned off"; silently winning either way is what this refuses to do."""
    requested = req.authenticated_site or req.confine_origins is not None or req.credential_alias is not None
    if requested and auth.actor_type != "agent":
        raise HTTPException(status_code=403, detail="authenticated-site sessions require the service token")
    if req.autofill_enabled:
        if auth.actor_type != "agent":
            raise HTTPException(status_code=403, detail="autofill sessions require the service token")
        if req.allow_exec:
            raise HTTPException(status_code=400, detail="allow_exec cannot be combined with autofill_enabled")
    if not req.authenticated_site:
        if req.confine_origins is not None:
            raise HTTPException(status_code=400, detail="confine_origins requires authenticated_site")
        if req.credential_alias is not None:
            raise HTTPException(status_code=400, detail="credential_alias requires authenticated_site")
        return
    if req.allow_exec:
        raise HTTPException(status_code=400, detail="allow_exec cannot be combined with authenticated_site")
    if req.confine_navigation is False:
        raise HTTPException(
            status_code=400, detail="confine_navigation cannot be disabled for an authenticated_site session"
        )
    if req.jar_id is None and not req.confine_origins:
        raise HTTPException(
            status_code=400,
            detail="a jarless authenticated_site session must supply a non-empty confine_origins",
        )


@app.get("/v1/sessions/{session_id}", dependencies=[Depends(require_service_auth)])
async def get_session(session_id: str):
    try:
        return registry.get(session_id)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/agent-command", dependencies=[Depends(require_agent_auth)])
async def agent_command(session_id: str, req: AgentCommandRequest):
    try:
        return await registry.agent_command(session_id, req)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post(
    "/v1/sessions/{session_id}/autofill",
    response_model=AutofillResponse,
    dependencies=[Depends(require_agent_auth)],
)
async def autofill(session_id: str, req: AutofillRequest):
    """Fill the session's pinned credential into the login form on the current page.

    Policy outcomes are a 200 with a typed status, not an HTTP code: "the operator has not
    decided yet" and "that field is a new-password field" are answers the agent acts on, while
    only infrastructure failures (unknown session, lost lease, dead worker) are errors."""
    if req.context is not None and len(json.dumps(req.context).encode("utf-8")) > AUTOFILL_MAX_CONTEXT_BYTES:
        raise HTTPException(status_code=400, detail=f"context exceeds {AUTOFILL_MAX_CONTEXT_BYTES} bytes")
    try:
        return await registry.autofill(session_id, req)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/autofill/outcome", dependencies=[Depends(require_agent_auth)])
async def autofill_outcome(session_id: str, req: AutofillOutcomeRequest):
    try:
        session = await registry.record_autofill_outcome(session_id, req.outcome)
    except Exception as exc:
        raise map_errors(exc) from exc
    return {"session_id": session.session_id, "autofill_bad_password": session.autofill_bad_password}


@app.post(
    "/v1/sessions/{session_id}/fill-payment",
    response_model=FillPaymentResponse,
    dependencies=[Depends(require_agent_auth)],
)
async def fill_payment(session_id: str, req: FillPaymentRequest):
    """Blindly fill payment card details into verified controls on the current HTTPS page.

    Policy and page refusals are HTTP 200 with a typed status/reason (matching /autofill),
    while session/auth/worker infrastructure failures map to HTTP 4xx/5xx."""
    try:
        return await registry.fill_payment(session_id, req)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post(
    "/v1/sessions/{session_id}/webmcp-call",
    response_model=WebMCPCallResponse,
    dependencies=[Depends(require_agent_auth)],
)
async def webmcp_call(session_id: str, req: WebMCPCallRequest):
    """Invoke a same-origin WebMCP tool published via ``document.modelContext``.

    Tool-level outcomes (unsupported, not found, error, timeout, off-scope block) return
    HTTP 200 with a typed status/reason; lease/session/worker failures map to HTTP 4xx/5xx."""
    try:
        return await registry.webmcp_call(session_id, req)
    except Exception as exc:
        raise map_errors(exc) from exc


_DOWNLOAD_STREAM_CHUNK_BYTES = 64 * 1024


@app.get(
    "/v1/sessions/{session_id}/downloads",
    response_model=DownloadListResponse,
    dependencies=[Depends(require_agent_auth)],
)
async def list_downloads(session_id: str):
    """List files downloaded in this session while the agent owns the lease."""
    try:
        return await registry.list_downloads(session_id)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.get(
    "/v1/sessions/{session_id}/downloads/{download_id}",
    response_model=DownloadInfo,
    dependencies=[Depends(require_agent_auth)],
)
async def get_download(
    session_id: str,
    download_id: str,
    wait_seconds: float = Query(default=0.0, ge=0.0, le=DOWNLOAD_WAIT_MAX_SECONDS),
):
    """Return metadata for a single download, optionally waiting for completion."""
    try:
        return await registry.get_download(session_id, download_id, wait_seconds=wait_seconds)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.get(
    "/v1/sessions/{session_id}/downloads/{download_id}/content",
    dependencies=[Depends(require_agent_auth)],
)
async def get_download_content(
    session_id: str,
    download_id: str,
    wait_seconds: float = Query(default=0.0, ge=0.0, le=DOWNLOAD_WAIT_MAX_SECONDS),
):
    """Stream the raw bytes of a completed session download."""
    try:
        info, handle = await registry.open_download_content(session_id, download_id, wait_seconds=wait_seconds)
    except Exception as exc:
        raise map_errors(exc) from exc

    async def _iter_chunks():
        try:
            while True:
                chunk = await asyncio.to_thread(handle.read, _DOWNLOAD_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                yield chunk
        finally:
            handle.close()

    headers: dict[str, str] = {
        "Content-Disposition": content_disposition_header(info.suggested_filename),
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "X-Download-Id": info.download_id,
    }
    if info.size_bytes is not None:
        headers["Content-Length"] = str(info.size_bytes)
    if info.sha256 is not None:
        headers["X-Download-Sha256"] = info.sha256
    return StreamingResponse(
        _iter_chunks(),
        media_type=info.mime_type or "application/octet-stream",
        headers=headers,
    )


@app.delete(
    "/v1/sessions/{session_id}/downloads/{download_id}",
    response_model=DownloadInfo,
    dependencies=[Depends(require_agent_auth)],
)
async def delete_download(session_id: str, download_id: str):
    """Delete a downloaded file from the session and reclaim its disk quota."""
    try:
        return await registry.delete_download(session_id, download_id)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post(
    "/v1/sessions/{session_id}/handoff", response_model=HandoffResponse, dependencies=[Depends(require_agent_auth)]
)
async def handoff(session_id: str, req: HandoffRequest, request: Request):
    # Resolve the public base URL before mutating session state so a misconfigured
    # BROWSER_HANDOFF_PUBLIC_URL never strands the session mid-handoff.
    base_url = public_base_url(request)
    try:
        session, url = await registry.handoff(session_id, req, base_url)
        return {
            "session_id": session.session_id,
            "state": session.state,
            "handoff_url": url,
            "expires_at": session.idle_expires_at,
        }
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/close", dependencies=[Depends(require_service_auth)])
async def close(session_id: str):
    try:
        return await registry.close(session_id)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/save-jar", response_model=CookieJarMeta)
async def save_jar(session_id: str, req: SaveJarRequest, authorization: str | None = Header(default=None)):
    # Two auth paths. A human save carries the control token in the body (no service/OIDC
    # header needed — the control token is the human authorization primitive). An agent save
    # carries no control token and must present the service token.
    if req.token:
        actor = "human"
    else:
        require_agent_auth(authorization)
        actor = "agent"
    try:
        return await registry.save_jar(session_id, req, actor=actor)
    except HTTPException:
        raise
    except Exception as exc:
        raise map_errors(exc) from exc


@app.get("/v1/jars", response_model=list[CookieJarMeta])
async def list_jars(auth: Annotated[AuthContext, Depends(require_service_auth)]):
    # Subject-scoped: the service token lists all jars; an OIDC human lists only their own.
    try:
        metas = registry.list_jars()
    except Exception as exc:
        raise map_errors(exc) from exc
    if auth.actor_type == "agent":
        return metas
    subject = auth.subject
    return [
        meta
        for meta in metas
        if subject is not None and meta.owner_subject == subject and registry.jar_store.verify_owner(meta, meta.jar_id)
    ]


def _authorize_jar_management(auth: AuthContext, jar_id: str, *, allow_missing: bool = False) -> CookieJarMeta:
    """Return the jar meta if the caller may manage it, else 403/404/503.

    The service token (FA) manages all jars and uses *cleartext* metadata without decrypting,
    so a jar under a rotated/removed key stays deletable (the design requires the kill-switch to
    keep working across key rotation). An OIDC human may manage only their own jar, so ownership
    is checked against *authenticated* metadata: get_jar verifies the AEAD envelope, so editing
    cleartext owner_subject in a file without the key cannot transfer management rights. A
    non-null subject is required — None == None is not ownership.

    ``allow_missing`` (service-token mutating paths only): a jar whose file has already vanished
    still resolves to a stub so DELETE/invalidate reach the store and record a terminal tombstone —
    otherwise a restored backup would revive the login. GET leaves it False and 404s."""
    if auth.actor_type == "agent":
        try:
            # A malformed jar_id (bad format) is a 400 here too, matching the mutating paths —
            # don't let it masquerade as a real jar via the stub fallback below.
            validate_jar_id(jar_id)
        except JarValidationError as exc:
            raise map_errors(exc) from exc
        try:
            return registry.get_jar_unverified(jar_id)
        except JarNotFoundError:
            if allow_missing:
                return _stub_meta(jar_id)
            raise map_errors(JarNotFoundError(jar_id)) from None
        except (JarValidationError, JarDecryptError):
            # A corrupt / id-mismatched file for a WELL-FORMED id must not block the service-token
            # kill-switch: return a stub so DELETE/invalidate still reach the store (tombstone by id).
            return _stub_meta(jar_id)
        except Exception as exc:
            raise map_errors(exc) from exc
    try:
        meta = registry.get_jar(jar_id)
    except Exception as exc:
        raise map_errors(exc) from exc
    if auth.subject is None or meta.owner_subject is None or meta.owner_subject != auth.subject:
        raise HTTPException(status_code=403, detail="not authorized to manage this jar")
    return meta


@app.get("/v1/jars/{jar_id}", response_model=CookieJarMeta)
async def get_jar(jar_id: str, auth: Annotated[AuthContext, Depends(require_service_auth)]):
    meta = _authorize_jar_management(auth, jar_id)
    # Match list_meta: a jar rolled back behind a refresh/invalidation tombstone must read as
    # needing re-login here too, so a caller cannot pick a jar that load()/probe() will reject.
    return registry.jar_store.annotate_revocation(meta)


def _audit_actor(auth: AuthContext) -> str:
    """Attribution for the durable jar-audit trail: the OIDC subject for a human, else the
    service actor. Keeps a user-initiated kill-switch from being logged as "service"."""
    if auth.actor_type == "human" and auth.subject:
        return f"subject:{auth.subject}"
    return "service"


@app.delete("/v1/jars/{jar_id}", response_model=CookieJarMeta)
async def delete_jar(jar_id: str, auth: Annotated[AuthContext, Depends(require_service_auth)]):
    # allow_missing: a service-token delete of an already-vanished jar must still record a terminal
    # tombstone (block a restored backup), so resolve it to a stub rather than 404 at authorization.
    _authorize_jar_management(auth, jar_id, allow_missing=auth.actor_type == "agent")
    try:
        return await registry.delete_jar(jar_id, actor=_audit_actor(auth))
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/jars/{jar_id}/invalidate", response_model=CookieJarMeta)
async def invalidate_jar(jar_id: str, auth: Annotated[AuthContext, Depends(require_service_auth)]):
    _authorize_jar_management(auth, jar_id, allow_missing=auth.actor_type == "agent")
    try:
        return await registry.invalidate_jar(jar_id, actor=_audit_actor(auth))
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/jars/{jar_id}/probe")
async def probe_jar(jar_id: str, auth: Annotated[AuthContext, Depends(require_service_auth)]):
    _authorize_jar_management(auth, jar_id)
    try:
        return await registry.probe_jar(jar_id)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.get("/v1/sessions/{session_id}/events", dependencies=[Depends(require_agent_auth)])
async def events(session_id: str):
    try:
        registry.get(session_id)
    except Exception as exc:
        raise map_errors(exc) from exc

    async def stream():
        cursor = 0
        while True:
            items = registry.events.get(session_id, [])
            while cursor < len(items):
                yield f"data: {items[cursor].model_dump_json()}\n\n"
                cursor += 1
            await asyncio.sleep(0.2)

    return StreamingResponse(stream(), media_type="text/event-stream")


@app.post("/v1/sessions/{session_id}/claim")
async def claim(session_id: str, req: ClaimRequest, authorization: str | None = Header(default=None)):
    # The claim itself is authorized by the one-time handoff token, but if the claiming human
    # also arrives with a valid OIDC bearer (via the gateway) capture their subject onto the
    # session so a later control-token save-jar records a non-null owner_subject.
    owner_subject = _best_effort_subject(authorization)
    try:
        session, control_token = await registry.claim(session_id, req.token, owner_subject=owner_subject)
        response = session.model_dump(mode="json")
        response["control_token"] = control_token
        return response
    except Exception as exc:
        raise map_errors(exc) from exc


def _best_effort_subject(authorization: str | None) -> str | None:
    """Resolve an OIDC subject from an Authorization header without failing the request when it
    is absent or is the opaque service token."""
    if not authorization:
        return None
    try:
        auth = require_service_auth(authorization)
    except HTTPException:
        return None
    return auth.subject if auth.actor_type == "human" else None


@app.post("/v1/sessions/{session_id}/complete")
async def complete(session_id: str, req: HumanActionRequest):
    try:
        return await registry.human_complete(session_id, req.token, req.outcome)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/cancel")
async def cancel(session_id: str, req: HumanActionRequest):
    try:
        return await registry.human_cancel(session_id, req.token, req.outcome)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/handover")
async def handover(session_id: str, req: HandoverRequest, request: Request):
    # Resolve the public base URL before mutating session state: a misconfigured
    # BROWSER_HANDOFF_PUBLIC_URL must not park the session and burn the one-time token.
    base_url = public_base_url(request).rstrip("/")
    try:
        session, handover_token = await registry.handover(session_id, req.token, req.handoff_note)
        return {
            "session_id": session.session_id,
            "state": session.state,
            "handover_token": handover_token,
            "agent_claim_url": f"{base_url}/v1/sessions/{session.session_id}/agent-claim",
            "expires_at": session.idle_expires_at,
        }
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/agent-claim", dependencies=[Depends(require_agent_auth)])
async def agent_claim(session_id: str, req: AgentClaimRequest | None = None):
    try:
        return await registry.agent_claim(session_id, req.token if req is not None else None)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/extend")
async def extend(session_id: str, req: ExtendRequest):
    try:
        return await registry.extend(session_id, req.token, req.minutes)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.post("/v1/sessions/{session_id}/mark-sensitive")
async def mark_sensitive(session_id: str, req: HumanActionRequest):
    try:
        return await registry.mark_sensitive(session_id, req.token)
    except Exception as exc:
        raise map_errors(exc) from exc


@app.get("/v1/sessions/{session_id}/remote")
async def remote(session_id: str, token: str, request: Request):
    try:
        session = await registry.authorize_remote(session_id, token)
    except Exception as exc:
        raise map_errors(exc) from exc
    try:
        mode = remote_viewport_mode()
    except RuntimeUnavailable as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    status = remote_display_status()
    worker = registry.workers.get(session.worker_id or "")
    remote_url = getattr(worker, "remote_url", None)
    base_url = public_base_url(request)
    secure_cookie = urlsplit(base_url).scheme == "https"
    if mode != "screencast" and status.available and remote_url:
        response = JSONResponse(
            {
                "session_id": session_id,
                "mode": "novnc",
                "novnc_url": novnc_proxy_url(session_id, base_url, remote_url),
            }
        )
        response.set_cookie(
            _novnc_cookie_name(session_id),
            token,
            httponly=True,
            samesite="lax",
            secure=secure_cookie,
            path=_novnc_cookie_path(base_url, session_id),
        )
        return response
    if mode != "novnc" and getattr(worker, "supports_cdp_screencast", False):
        response = JSONResponse(
            {
                "session_id": session_id,
                "mode": "screencast",
                "screencast_url": screencast_proxy_url(session_id, base_url),
            }
        )
        response.set_cookie(
            _screencast_cookie_name(session_id),
            token,
            httponly=True,
            samesite="lax",
            secure=secure_cookie,
            path=_screencast_cookie_path(base_url, session_id),
        )
        return response
    if mode == "screencast":
        raise HTTPException(status_code=503, detail="session runtime does not support CDP screencast")
    if not status.available:
        raise HTTPException(status_code=503, detail=status.reason)
    raise HTTPException(status_code=503, detail="session was not started with headed noVNC runtime")


@app.get("/v1/sessions/{session_id}/novnc/{asset_path:path}")
async def novnc_http_proxy(session_id: str, asset_path: str, request: Request, token: str | None = None):
    try:
        session = await _authorize_novnc_request(session_id, token, request.cookies.get(_novnc_cookie_name(session_id)))
    except Exception as exc:
        raise map_errors(exc) from exc
    try:
        mode = remote_viewport_mode()
    except RuntimeUnavailable as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
    if mode == "screencast":
        raise HTTPException(status_code=503, detail="noVNC disabled by BROWSER_REMOTE_MODE=screencast")
    worker = registry.workers.get(session.worker_id or "")
    remote_url = getattr(worker, "remote_url", None)
    if not remote_url:
        raise HTTPException(status_code=503, detail="session was not started with headed noVNC runtime")
    query_items = [(key, value) for key, value in request.query_params.multi_items() if key != "token"]
    response = await _proxy_novnc_http(remote_url, asset_path, query_items)
    if token:
        base_url = public_base_url(request)
        secure_cookie = urlsplit(base_url).scheme == "https"
        response.set_cookie(
            _novnc_cookie_name(session_id),
            token,
            httponly=True,
            samesite="lax",
            secure=secure_cookie,
            path=_novnc_cookie_path(base_url, session_id),
        )
    return response


@app.websocket("/v1/sessions/{session_id}/novnc/websockify")
async def novnc_websocket_proxy(session_id: str, websocket: WebSocket):
    try:
        session = await _authorize_novnc_request(
            session_id,
            websocket.query_params.get("token"),
            websocket.cookies.get(_novnc_cookie_name(session_id)),
        )
    except Exception:
        await websocket.close(code=1008)
        return
    try:
        if remote_viewport_mode() == "screencast":
            await websocket.close(code=1011)
            return
    except RuntimeUnavailable:
        await websocket.close(code=1011)
        return
    worker = registry.workers.get(session.worker_id or "")
    remote_url = getattr(worker, "remote_url", None)
    if not remote_url:
        await websocket.close(code=1011)
        return

    upstream_url = _novnc_upstream_websocket_url(remote_url)
    subprotocols = websocket.scope.get("subprotocols") or []
    try:
        async with websockets.connect(upstream_url, subprotocols=subprotocols, max_size=None) as upstream:
            await websocket.accept(subprotocol=upstream.subprotocol)
            token = websocket.query_params.get("token") or websocket.cookies.get(_novnc_cookie_name(session_id)) or ""
            watchdog = asyncio.create_task(_novnc_revocation_watchdog(session_id, token, upstream))
            try:
                await _bridge_websockets(websocket, upstream, session_id=session_id, token=token)
            finally:
                watchdog.cancel()
    except WebSocketDisconnect:
        return
    except Exception:
        try:
            await websocket.close(code=1011)
        except RuntimeError:
            pass


@app.websocket("/v1/sessions/{session_id}/screencast")
async def screencast_websocket(session_id: str, websocket: WebSocket):
    raw_token = websocket.query_params.get("token")
    cookie_token = websocket.cookies.get(_screencast_cookie_name(session_id))
    try:
        session = await _authorize_novnc_request(session_id, raw_token, cookie_token)
    except Exception:
        await websocket.close(code=1008)
        return
    try:
        if remote_viewport_mode() == "novnc":
            await websocket.close(code=1011)
            return
    except RuntimeUnavailable:
        await websocket.close(code=1011)
        return
    worker = registry.workers.get(session.worker_id or "")
    open_screencast = getattr(worker, "open_screencast", None)
    if not getattr(worker, "supports_cdp_screencast", False) or not callable(open_screencast):
        await websocket.close(code=1011)
        return

    try:
        screencast = await open_screencast()
    except Exception:
        await websocket.close(code=1011)
        return

    auth_token = raw_token or cookie_token or ""
    try:
        await websocket.accept()
        await _bridge_screencast(websocket, screencast, session_id=session_id, token=auth_token)
    except WebSocketDisconnect:
        return
    except Exception:
        try:
            await websocket.close(code=1011)
        except RuntimeError:
            pass
    finally:
        await screencast.close()


async def _novnc_stream_authorized(session_id: str, token: str, upstream) -> bool:
    try:
        await registry.authorize_remote(session_id, token)
    except (AuthorizationError, SessionInactiveError, NotFoundError):
        await upstream.close(code=1008)
        return False
    return True


async def _novnc_revocation_watchdog(session_id: str, token: str, upstream) -> None:
    """Recheck idle streams as well as traffic, including shared jar revocation."""
    while True:
        await asyncio.sleep(5)
        if not await _novnc_stream_authorized(session_id, token, upstream):
            return


@app.get("/sessions", response_class=HTMLResponse, dependencies=[Depends(require_service_auth)])
async def session_list():
    return SESSION_LIST_TEMPLATE.render(sessions=registry.list_sessions())


@app.get("/jars", response_class=HTMLResponse)
async def jars_page(request: Request, auth: Annotated[AuthContext, Depends(require_service_auth)]):
    # OIDC humans see only their own saved logins; the service token sees all. Rendered
    # server-side from the same subject-scoped view the API enforces.
    try:
        metas = registry.list_jars()
    except Exception as exc:
        raise map_errors(exc) from exc
    if auth.actor_type == "human":
        subject = auth.subject
        metas = [
            meta
            for meta in metas
            if subject is not None
            and meta.owner_subject == subject
            and registry.jar_store.verify_owner(meta, meta.jar_id)
        ]
    return JARS_PAGE_TEMPLATE.render(jars=metas, base_path=_public_base_path(request))


@app.get("/sessions/{session_id}", response_class=HTMLResponse)
async def session_detail(session_id: str, request: Request, token: str | None = None):
    try:
        session = await registry.authorize_handoff_page(session_id, token or "")
    except Exception as exc:
        raise map_errors(exc) from exc
    profile = form_factor_profile(session.form_factor)
    box_width, box_height = _viewport_box(profile.width, profile.height)
    # The built-in "Save this login" button posts only {token, label, probe}. When the save-auth
    # gate is enabled the save requires an FA-issued authorization this generic UI cannot supply,
    # so the server would always reject it — hide the button in that deployment (the FA renders its
    # own save flow) rather than offer an action that can only fail.
    save_jar_available = registry.jar_store.enabled and not registry.jar_store.require_save_authorization
    return SESSION_DETAIL_TEMPLATE.render(
        session=session,
        token=token or "",
        viewport_width=box_width,
        viewport_height=box_height,
        save_jar_available=save_jar_available,
        base_path=_public_base_path(request),
    )


def _viewport_box(width: int, height: int, max_width: int = 760, max_height: int = 620) -> tuple[int, int]:
    """Scale the session framebuffer into a bounding box, preserving its aspect ratio.

    Keeps the on-page viewport matching the session form factor (portrait for mobile,
    landscape for desktop) without exceeding the page layout.
    """
    scale = min(max_width / width, max_height / height, 1.0)
    return round(width * scale), round(height * scale)


async def _expiry_loop() -> None:
    while True:
        await asyncio.sleep(1)
        try:
            await registry.reap_expired()
        except Exception:
            logger.exception("session expiry loop failed; continuing")


def novnc_proxy_url(session_id: str, public_base_url: str, remote_url: str) -> str:
    public = urlsplit(public_base_url)
    prefix = public.path.rstrip("/")
    novnc_path = f"{prefix}/v1/sessions/{session_id}/novnc/vnc.html"
    websockify_path = f"{prefix}/v1/sessions/{session_id}/novnc/websockify"
    remote_query = dict(parse_qsl(urlsplit(remote_url).query, keep_blank_values=True))
    query = {
        "autoconnect": remote_query.get("autoconnect", "1"),
        "resize": remote_query.get("resize", "scale"),
        "path": websockify_path,
    }
    return urlunsplit((public.scheme, public.netloc, novnc_path, urlencode(query), ""))


def _novnc_cookie_name(session_id: str) -> str:
    return f"novnc_{session_id}"


def _novnc_cookie_path(base_url: str, session_id: str) -> str:
    """Scope the noVNC auth cookie to the same public-prefixed path the assets are served
    under, so the browser actually sends it (see novnc_proxy_url for the matching prefix)."""
    prefix = urlsplit(base_url).path.rstrip("/")
    return f"{prefix}/v1/sessions/{session_id}/novnc"


def screencast_proxy_url(session_id: str, public_base_url: str) -> str:
    public = urlsplit(public_base_url)
    prefix = public.path.rstrip("/")
    scheme = "wss" if public.scheme == "https" else "ws"
    screencast_path = f"{prefix}/v1/sessions/{session_id}/screencast"
    return urlunsplit((scheme, public.netloc, screencast_path, "", ""))


def _screencast_cookie_name(session_id: str) -> str:
    return f"screencast_{session_id}"


def _screencast_cookie_path(base_url: str, session_id: str) -> str:
    prefix = urlsplit(base_url).path.rstrip("/")
    return f"{prefix}/v1/sessions/{session_id}/screencast"


async def _authorize_novnc_request(session_id: str, token: str | None, cookie_token: str | None):
    auth_token = token or cookie_token or ""
    return await registry.authorize_remote(session_id, auth_token)


async def _proxy_novnc_http(remote_url: str, asset_path: str, query_items: list[tuple[str, str]]) -> Response:
    upstream_url = _novnc_upstream_http_url(remote_url, asset_path, query_items)
    async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
        upstream = await client.get(upstream_url)
    headers = {
        key: value
        for key, value in upstream.headers.items()
        if key.lower() in {"content-type", "cache-control", "etag", "last-modified"}
    }
    return Response(content=upstream.content, status_code=upstream.status_code, headers=headers)


def _novnc_upstream_http_url(remote_url: str, asset_path: str, query_items: list[tuple[str, str]]) -> str:
    remote = urlsplit(remote_url)
    path = f"/{asset_path.lstrip('/') or 'vnc.html'}"
    return urlunsplit((remote.scheme, remote.netloc, path, urlencode(query_items), ""))


def _novnc_upstream_websocket_url(remote_url: str) -> str:
    remote = urlsplit(remote_url)
    scheme = "wss" if remote.scheme == "https" else "ws"
    return urlunsplit((scheme, remote.netloc, "/websockify", "", ""))


async def _bridge_websockets(client: WebSocket, upstream, *, session_id: str, token: str) -> None:
    async def client_to_upstream() -> None:
        while True:
            message = await client.receive()
            if message["type"] == "websocket.disconnect":
                await upstream.close()
                return
            if not await _novnc_stream_authorized(session_id, token, upstream):
                return
            if message.get("bytes") is not None:
                await upstream.send(message["bytes"])
            elif message.get("text") is not None:
                await upstream.send(message["text"])

    async def upstream_to_client() -> None:
        async for message in upstream:
            if isinstance(message, bytes):
                await client.send_bytes(message)
            else:
                await client.send_text(message)

    tasks = {
        asyncio.create_task(client_to_upstream()),
        asyncio.create_task(upstream_to_client()),
    }
    done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for task in pending:
        task.cancel()
    for task in done:
        task.result()


_SCREENCAST_MAX_WS_BYTES = 65536


async def _screencast_stream_authorized(session_id: str, token: str, client: WebSocket) -> bool:
    try:
        await registry.authorize_remote(session_id, token)
    except (AuthorizationError, SessionInactiveError, NotFoundError):
        try:
            await client.close(code=1008)
        except RuntimeError:
            pass
        return False
    return True


async def _bridge_screencast(client: WebSocket, screencast, *, session_id: str, token: str) -> None:
    async def client_to_browser() -> None:
        while True:
            message = await client.receive()
            if message["type"] == "websocket.disconnect":
                return
            if not await _screencast_stream_authorized(session_id, token, client):
                return
            raw_text = message.get("text")
            if not isinstance(raw_text, str) or len(raw_text) > _SCREENCAST_MAX_WS_BYTES:
                continue
            try:
                payload = json.loads(raw_text)
            except json.JSONDecodeError:
                continue
            if isinstance(payload, dict):
                await screencast.dispatch_input(payload)

    async def browser_to_client() -> None:
        while True:
            event = await screencast.next_event()
            if not await _screencast_stream_authorized(session_id, token, client):
                return
            await client.send_text(json.dumps(event))

    async def revocation_watchdog() -> None:
        while True:
            await asyncio.sleep(5)
            if not await _screencast_stream_authorized(session_id, token, client):
                return

    tasks = {
        asyncio.create_task(client_to_browser()),
        asyncio.create_task(browser_to_client()),
        asyncio.create_task(revocation_watchdog()),
    }
    done = set()
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()
        with anyio.CancelScope(shield=True):
            await asyncio.gather(*tasks, return_exceptions=True)
    for task in done:
        task.result()
