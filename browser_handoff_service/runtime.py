from __future__ import annotations

import asyncio
import base64
import json
import logging
import math
import os
import random
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Any, BinaryIO, Literal, Protocol, cast
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import anyio
import httpx

from .downloads import (
    DownloadChangeCallback,
    SessionDownloadStore,
    download_source_origin,
)
from .models import AgentCommandRequest, DownloadInfo, DownloadState
from .security import redact_url
from .ucp import UCPDetector
from .webmcp import (
    WEBMCP_CALL_JS,
    WEBMCP_LIST_JS,
    WEBMCP_LIST_TIMEOUT_SECONDS,
    WEBMCP_MAX_DETAIL_CHARS,
    bound_webmcp_result,
    is_webmcp_eligible_origin,
    sanitize_webmcp_tools,
)

logger = logging.getLogger(__name__)

# Bound the merchant-controlled UCP probe so a huge or slow-trickle
# /.well-known/ucp response cannot tie up the snapshot — which the registry
# awaits while holding the session lock — past a small fixed budget.
_UCP_PROBE_TIMEOUT_S = 5.0
_UCP_PROBE_MAX_BYTES = 256 * 1024

# Product token Chromium's headless build puts in its native user agent, in place of "Chrome".
_HEADLESS_UA_TOKEN = "HeadlessChrome"

DEFAULT_LAUNCH_TIMEOUT_SECONDS = 45.0
DEFAULT_CLOSE_TIMEOUT_SECONDS = 10.0
DEFAULT_COMMAND_TIMEOUT_SECONDS = 90.0


def _timeout_seconds_from_env(env_name: str, default: float) -> float:
    raw = os.environ.get(env_name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    if not math.isfinite(value) or value <= 0:
        return default
    return value


def browser_launch_timeout_seconds() -> float:
    return _timeout_seconds_from_env("BROWSER_LAUNCH_TIMEOUT_SECONDS", DEFAULT_LAUNCH_TIMEOUT_SECONDS)


def browser_close_timeout_seconds() -> float:
    return _timeout_seconds_from_env("BROWSER_CLOSE_TIMEOUT_SECONDS", DEFAULT_CLOSE_TIMEOUT_SECONDS)


def browser_command_timeout_seconds() -> float:
    return _timeout_seconds_from_env("BROWSER_COMMAND_TIMEOUT_SECONDS", DEFAULT_COMMAND_TIMEOUT_SECONDS)


def _child_pids(parent_pid: int) -> list[int]:
    """Return direct child PIDs of ``parent_pid`` on POSIX hosts, or ``[]`` on failure."""
    if os.name != "posix" or parent_pid <= 0:
        return []
    try:
        out = subprocess.check_output(
            ["pgrep", "-P", str(parent_pid)],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2.0,
        )
    except (OSError, subprocess.SubprocessError):
        return []
    pids: list[int] = []
    for line in out.splitlines():
        try:
            pids.append(int(line.strip()))
        except ValueError:
            continue
    return pids


def _descendant_pids(root_pid: int) -> list[int]:
    """Return descendant PIDs of ``root_pid`` (children before parents) on POSIX hosts."""
    if os.name != "posix" or root_pid <= 0:
        return []
    seen: set[int] = {root_pid}
    order: list[int] = []
    frontier = [root_pid]
    while frontier:
        parent_pid = frontier.pop(0)
        for child_pid in _child_pids(parent_pid):
            if child_pid not in seen:
                seen.add(child_pid)
                order.append(child_pid)
                frontier.append(child_pid)
    order.reverse()
    return order


def _force_kill_driver_process(proc: Any) -> None:
    """Force-kill a wedged Playwright driver and any browser descendant processes it spawned."""
    if proc is None:
        return
    pid = getattr(proc, "pid", None)
    if isinstance(pid, int) and pid > 0:
        for desc_pid in _descendant_pids(pid):
            try:
                os.kill(desc_pid, signal.SIGKILL)
            except OSError:
                pass
    kill = getattr(proc, "kill", None)
    if callable(kill):
        try:
            kill()
        except ProcessLookupError:
            pass
        except OSError:
            pass


def stealth_enabled() -> bool:
    """Whether the JS-fingerprint patches and humanized input timing are active.

    On by default; ``BROWSER_STEALTH=0`` (or false/no/off) turns them off, e.g. to
    debug a site that misbehaves under the patched ``navigator``/``window.chrome``
    surfaces. The launch-flag hardening below is gated on this too so an operator
    can get a plain vanilla Playwright browser back with one variable.
    """
    return os.environ.get("BROWSER_STEALTH", "1").strip().lower() not in {"0", "false", "no", "off"}


def persistent_context_enabled() -> bool:
    """Whether Chromium sessions launch as headed *persistent* browser contexts.

    Off by default. ``BROWSER_CONTEXT_PERSISTENT=1`` launches every session as a
    ``launch_persistent_context`` (a real on-disk profile in a per-session temp
    directory) on a visible display instead of an incognito ``new_context`` — the
    posture patchright itself documents as its best practice against
    Cloudflare-class interstitials, because a real profile has no
    incognito/artifact inconsistencies to fingerprint and patchright's
    driver-level patches are fully engaged on that path. Branded Chrome is
    strongly recommended alongside it: ``BROWSER_CHROMIUM_CHANNEL=chrome`` with
    Chrome installed (``patchright install chrome``).
    """
    return os.environ.get("BROWSER_CONTEXT_PERSISTENT", "0").strip().lower() in {"1", "true", "yes", "on"}


REMOTE_MODE_ENV = "BROWSER_REMOTE_MODE"
RemoteViewportMode = Literal["auto", "novnc", "screencast"]


def remote_viewport_mode() -> RemoteViewportMode:
    """Select the human handoff viewport transport (``auto``, ``novnc``, or ``screencast``).

    ``auto`` (default) uses noVNC when the X11/noVNC stack is available on the session
    and falls back to CDP ``Page.startScreencast`` otherwise. ``novnc`` disables the
    CDP screencast fallback, and ``screencast`` forces CDP screencast even on Linux
    hosts with ``Xvfb`` installed (spawning ``Xvfb`` without ``x11vnc``/``websockify``).
    """
    raw = os.environ.get(REMOTE_MODE_ENV, "").strip().lower()
    if not raw or raw == "auto":
        return "auto"
    if raw == "novnc":
        return "novnc"
    if raw == "screencast":
        return "screencast"
    raise RuntimeUnavailable(f"{REMOTE_MODE_ENV} must be 'auto', 'novnc', or 'screencast' (got {raw!r})")


# Runs in every frame (main + iframes) before page scripts on each navigation.
# Covers the cheap JS-level tells: ``navigator.webdriver``, the missing
# ``window.chrome`` object of a non-Chrome UA, the empty plugins/mimeTypes arrays
# of headless builds, the permissions-query inconsistency, and the SwiftShader /
# llvmpipe software-renderer strings headless WebGL reports. Deliberately NOT a
# full anti-fingerprinting layer: CDP-protocol and TLS-level detection are out of
# scope here (patchright handles part of the former).
STEALTH_INIT_SCRIPT = """
(() => {
  const win = window;
  // Init scripts run exactly once per document, so no re-entry guard is needed —
  // and a page-visible marker would itself be a trivial automation tell.

  try {
    Object.defineProperty(Navigator.prototype, 'webdriver', {
      get: () => false,
      set: () => {},
      configurable: true,
    });
  } catch (err) {}

  if (!win.chrome) {
    win.chrome = {};
  }
  if (!win.chrome.runtime) {
    win.chrome.runtime = {
      connect: () => ({ onMessage: { addListener: () => {} }, postMessage: () => {} }),
      sendMessage: () => {},
      id: undefined,
    };
  }
  if (!win.chrome.app) {
    win.chrome.app = {
      isInstalled: false,
      InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
      RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' },
      getDetails: () => null,
      installState: () => 'not_installed',
    };
  }
  if (!win.chrome.csi) {
    win.chrome.csi = () => ({ startE: Date.now(), onloadT: Date.now(), pageT: 0, tran: 0 });
  }
  if (!win.chrome.loadTimes) {
    win.chrome.loadTimes = () => ({
      commitLoadTime: Date.now() / 1000,
      connectionInfo: 'h2',
      finishDocumentLoadTime: Date.now() / 1000,
      finishLoadTime: Date.now() / 1000,
      firstPaintAfterLoadTime: 0,
      firstPaintTime: Date.now() / 1000,
      navigationType: 'Other',
      npnNegotiatedProtocol: 'h2',
      requestTime: Date.now() / 1000,
      startLoadTime: Date.now() / 1000,
      wasAlternateProtocolAvailable: false,
      wasFetchedViaSpdy: true,
      wasNpnNegotiated: true,
    });
  }

  try {
    Object.defineProperty(Navigator.prototype, 'languages', {
      get: () => [navigator.language || 'en-US'],
      configurable: true,
    });
  } catch (err) {}

  if (win.Notification && navigator.permissions && navigator.permissions.query) {
    const originalQuery = navigator.permissions.query.bind(navigator.permissions);
    navigator.permissions.query = (parameters) => {
      if (parameters && parameters.name === 'notifications') {
        // Spoof only the state getter on the NATIVE PermissionStatus so sites
        // keep a real EventTarget (addEventListener/removeEventListener/onchange)
        // instead of the plain object a hand-rolled response would give them.
        return originalQuery(parameters).then((status) => {
          try {
            Object.defineProperty(status, 'state', {
              get: () => Notification.permission,
              configurable: true,
            });
          } catch (err) {}
          return status;
        });
      }
      return originalQuery(parameters);
    };
  }

  const maskWebGL = (proto) => {
    if (!proto || !proto.getParameter) return;
    const originalGetParameter = proto.getParameter;
    proto.getParameter = function (parameter) {
      const value = originalGetParameter.apply(this, arguments);
      // Only rewrite when the build reports a software renderer; a real GPU
      // string is consistent with everything else about the machine.
      if (parameter === 37445 || parameter === 37446) {
        if (/swiftshader|software|llvmpipe|basic render/i.test(String(value))) {
          return parameter === 37445 ? 'Intel Inc.' : 'Intel Iris OpenGL Engine';
        }
      }
      return value;
    };
  };
  maskWebGL(win.WebGLRenderingContext && win.WebGLRenderingContext.prototype);
  maskWebGL(win.WebGL2RenderingContext && win.WebGL2RenderingContext.prototype);

  if (navigator.hardwareConcurrency === 1) {
    Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 8, configurable: true });
  }
})();
"""

# Desktop-only companion to STEALTH_INIT_SCRIPT: synthesizes the classic desktop
# Chromium PDF plugin collections when the build reports both empty (headless).
# NEVER applied to mobile-profile sessions — Chrome on Android exposes no such
# plugin array, and pairing it with a mobile UA + touch is an internally
# impossible fingerprint.
PLUGIN_SYNTHESIS_SCRIPT = """
(() => {
  if (!(navigator.plugins.length === 0 && navigator.mimeTypes.length === 0)) return;
  const pluginFactories = [
    ['PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
    ['Chrome PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
    ['Chromium PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
    ['Microsoft Edge PDF Viewer', 'Portable Document Format', 'internal-pdf-viewer'],
    ['WebKit built-in PDF', 'Portable Document Format', 'internal-pdf-viewer'],
  ];
  const mimeObj = Object.create(MimeType.prototype);
  Object.defineProperties(mimeObj, {
    type: { value: 'application/pdf' },
    suffixes: { value: 'pdf' },
    description: { value: 'Portable Document Format' },
    enabledPlugin: { value: null, writable: true },
  });
  const plugins = pluginFactories.map(([name, description, filename]) => {
    const plugin = Object.create(Plugin.prototype);
    Object.defineProperties(plugin, {
      name: { value: name },
      description: { value: description },
      filename: { value: filename },
      length: { value: 1 },
      0: { value: mimeObj },
      item: { value: (index) => (index === 0 ? mimeObj : null) },
      namedItem: { value: (kind) => (kind === mimeObj.type ? mimeObj : null) },
    });
    return plugin;
  });
  mimeObj.enabledPlugin = plugins[0];
  const pluginArray = Object.create(PluginArray.prototype);
  plugins.forEach((plugin, index) => {
    Object.defineProperty(pluginArray, index, { value: plugin, enumerable: true });
  });
  // Native PluginArray also supports named lookup (navigator.plugins['PDF Viewer']),
  // as a non-enumerable own property per name.
  plugins.forEach((plugin) => {
    Object.defineProperty(pluginArray, plugin.name, { get: () => plugin });
  });
  Object.defineProperties(pluginArray, {
    length: { value: plugins.length },
    item: { value: (index) => plugins[index] || null },
    namedItem: { value: (name) => plugins.find((plugin) => plugin.name === name) || null },
    refresh: { value: () => {} },
    [Symbol.iterator]: { value: Array.prototype[Symbol.iterator] },
  });
  const mimeTypeArray = Object.create(MimeTypeArray.prototype);
  Object.defineProperties(mimeTypeArray, {
    length: { value: 1 },
    0: { value: mimeObj, enumerable: true },
    item: { value: (index) => (index === 0 ? mimeObj : null) },
    namedItem: { value: (kind) => (kind === mimeObj.type ? mimeObj : null) },
    [Symbol.iterator]: { value: Array.prototype[Symbol.iterator] },
  });
  // Native named access ("application/pdf") is a non-enumerable own property.
  Object.defineProperty(mimeTypeArray, 'application/pdf', { get: () => mimeObj });
  try {
    Object.defineProperty(Navigator.prototype, 'plugins', { get: () => pluginArray, configurable: true });
    Object.defineProperty(Navigator.prototype, 'mimeTypes', { get: () => mimeTypeArray, configurable: true });
  } catch (err) {}
})();
"""


class RuntimeUnavailable(RuntimeError):
    pass


class BrowserLaunchTimeoutError(RuntimeUnavailable):
    """Browser startup exceeded its launch timeout."""


class WorkerHangError(RuntimeUnavailable):
    """A live browser worker exceeded its hard command timeout and was torn down."""


class StorageTooLarge(RuntimeError):
    """A jar export exceeded its byte budget. Raised by the worker so the oversized
    ``storage_state`` is never fully held in the service (memory/disk DoS backstop)."""


def origin_of(url: str | None) -> str | None:
    """Exact web origin (scheme + host + port) of a URL, or None.

    Delegates to the canonical ``jars.normalize_origin`` so navigation confinement and jar
    scope-filtering compare origins computed by the *same* code — divergent normalizers would
    be exactly the mismatch that opens a confinement bypass."""
    if not url:
        return None
    from .jars import normalize_origin

    return normalize_origin(url)


# In-page accessibility walker and ref resolver.
#
# This block is shared VERBATIM by browser-server (browser_handoff_service/runtime.py)
# and Family Assistant (src/family_assistant/tools/browser_backend.py). Family
# Assistant has a unit test asserting its copy is byte-identical to the one
# installed from browser-server, so edit both or neither.
#
# Contract (docs/design/browser-ref-identity.md in family-assistant):
# - A ref names one node and is never issued for another node in the same
#   conversation. A node keeps its ref across snapshots while its role and
#   accessible name are unchanged; anything else is stamped with a fresh number.
# - Fresh numbers come from the caller-supplied counter (``nextRef``) and never
#   go below the highest number already stamped on the document. The walker
#   reports the advanced counter as ``next_ref``.
# - ``CHECK_REF_JS`` decides whether a ref resolves: exactly when a snapshot
#   taken now would list that node under it. It shares the walker's predicate.

_WALKER_HELPERS_JS = r"""
  const REF_ATTR = 'data-fa-ref';
  const ROLE_ATTR = 'data-fa-role';
  const NAME_ATTR = 'data-fa-name';
  // A control whose value must never be copied into a snapshot: every password
  // input, plus any element an autofill has touched (which keeps the stamp when
  // a "show password" toggle changes the input's type).
  const PROTECTED_ATTR = 'data-fa-protected';
  const REF_PATTERN = /^e[0-9]+$/;

  function isProtected(el) {
    if (el.hasAttribute && el.hasAttribute(PROTECTED_ATTR)) return true;
    return el.tagName === 'INPUT' && (el.getAttribute('type') || '').toLowerCase() === 'password';
  }

  const ROLE_MAP = {
    A: 'link', BUTTON: 'button', SELECT: 'combobox',
    TEXTAREA: 'textbox', FORM: 'form', NAV: 'navigation',
    MAIN: 'main', ASIDE: 'complementary', HEADER: 'banner',
    FOOTER: 'contentinfo', IMG: 'img',
  };
  const INPUT_ROLES = {
    submit: 'button', button: 'button', reset: 'button',
    checkbox: 'checkbox', radio: 'radio',
    range: 'slider', file: 'textbox',
  };
  const HEADING_TAGS = new Set(['H1','H2','H3','H4','H5','H6']);
  // Button-like inputs are labelled by their value, which is also what a page
  // changes when it repurposes one, so identity has to include it.
  const BUTTON_INPUT_TYPES = new Set(['submit', 'button', 'reset']);
  const NAME_FROM_CONTENT = new Set([
    'A', 'BUTTON', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6',
    'P', 'LI', 'SPAN', 'LABEL', 'OPTION', 'TD', 'TH', 'CAPTION',
  ]);

  function roleFor(el) {
    const aria = el.getAttribute('role');
    if (aria) return aria;
    if (HEADING_TAGS.has(el.tagName)) return 'heading';
    if (el.tagName === 'INPUT') {
      const t = (el.getAttribute('type') || 'text').toLowerCase();
      return INPUT_ROLES[t] || 'textbox';
    }
    return ROLE_MAP[el.tagName] || null;
  }

  function accName(el) {
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      const parts = [];
      for (const id of labelledBy.trim().split(/\s+/)) {
        const target = id && document.getElementById(id);
        if (target) parts.push(target.textContent.trim());
      }
      if (parts.length) return parts.join(' ');
    }
    const aria = el.getAttribute('aria-label');
    if (aria) return aria.trim();
    if (el.id) {
      const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
      if (lbl) return lbl.textContent.trim();
    }
    const parentLabel = el.closest && el.closest('label');
    if (parentLabel && parentLabel !== el) return parentLabel.textContent.trim();
    if (el.getAttribute('alt')) return el.getAttribute('alt').trim();
    if (el.getAttribute('title')) return el.getAttribute('title').trim();
    if (el.getAttribute('placeholder')) return el.getAttribute('placeholder').trim();
    if (el.tagName === 'INPUT' && BUTTON_INPUT_TYPES.has((el.getAttribute('type') || '').toLowerCase())) {
      return (el.value || '').trim();
    }
    if (!NAME_FROM_CONTENT.has(el.tagName)) return '';
    const txt = (el.innerText || el.textContent || '').trim();
    return txt.length > 120 ? txt.slice(0, 120) + '…' : txt;
  }

  function isVisible(el) {
    if (!el.getBoundingClientRect) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return false;
    const style = window.getComputedStyle(el);
    if (style.visibility === 'hidden' || style.display === 'none') return false;
    return true;
  }

  function interesting(el) {
    const role = roleFor(el);
    if (role) return role;
    if (el.tagName === 'P' || el.tagName === 'LI') return 'text';
    return null;
  }

  // Why a snapshot taken now would not list ``el`` under its stamped ref, or
  // null when it would. This is the one eligibility predicate the walker and
  // the resolver share: the walker lists exactly the nodes for which it is
  // null, and an action resolves a ref exactly when it is null.
  function ineligible(el) {
    let inBody = false;
    for (let n = el; n; n = n.parentElement) {
      if (n.nodeType !== 1 || !isVisible(n)) return 'hidden';
      if (n === document.body) { inBody = true; break; }
    }
    if (!inBody) return 'missing';
    const role = interesting(el);
    if (role === null) return 'changed';
    if (role !== el.getAttribute(ROLE_ATTR)) return 'changed';
    if (accName(el) !== el.getAttribute(NAME_ATTR)) return 'changed';
    return null;
  }
"""

# ``(nextRef) => snapshot``. ``nextRef`` is the lowest number the caller permits
# for a fresh ref; the result's ``next_ref`` is the counter after this walk.
SNAPSHOT_JS = (
    "(nextRef) => {"
    + _WALKER_HELPERS_JS
    + r"""
  let highest = 0;
  // How many elements carry each stamp, hidden ones included: a page that
  // clones a stamped node leaves two, and a ref shared by two nodes is no
  // ref at all, so neither keeps it.
  const carriers = new Map();
  for (const el of document.querySelectorAll('[' + REF_ATTR + ']')) {
    const stamped = el.getAttribute(REF_ATTR) || '';
    if (!REF_PATTERN.test(stamped)) continue;
    carriers.set(stamped, (carriers.get(stamped) || 0) + 1);
    const n = parseInt(stamped.slice(1), 10);
    if (n > highest) highest = n;
  }
  let counter = Math.max(Math.floor(Number(nextRef)) || 1, highest + 1);
  const issued = new Set();

  function refFor(el, role, name) {
    const existing = el.getAttribute(REF_ATTR) || '';
    if (
      REF_PATTERN.test(existing) &&
      carriers.get(existing) === 1 &&
      !issued.has(existing) &&
      el.getAttribute(ROLE_ATTR) === role &&
      el.getAttribute(NAME_ATTR) === name
    ) {
      issued.add(existing);
      return existing;
    }
    const ref = 'e' + (counter++);
    el.setAttribute(REF_ATTR, ref);
    el.setAttribute(ROLE_ATTR, role);
    el.setAttribute(NAME_ATTR, name);
    issued.add(ref);
    return ref;
  }

  let listed = 0;

  function walk(el, out) {
    if (el.nodeType !== 1) return;
    if (!isVisible(el)) return;
    const role = interesting(el);
    if (role) {
      const name = accName(el);
      const ref = refFor(el, role, name);
      listed += 1;
      const node = { ref, role, name };
      const href = el.getAttribute('href');
      if (href) node.href = href;
      if (isProtected(el)) {
        // Stamp on sight so the control stays protected after a type change, and
        // report only whether it holds something — never what.
        if (!el.hasAttribute(PROTECTED_ATTR)) el.setAttribute(PROTECTED_ATTR, '1');
        node.value_masked = true;
        node.has_value = typeof el.value === 'string' && el.value.length > 0;
      } else {
        const value = el.value;
        if (typeof value === 'string' && value) node.value = value;
      }
      if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'SELECT') {
        node.tag = el.tagName.toLowerCase();
        const t = el.getAttribute('type');
        if (t) node.input_type = t.toLowerCase();
      }
      out.push(node);
      node.children = [];
      for (const child of el.children) walk(child, node.children);
      if (node.children.length === 0) delete node.children;
    } else {
      for (const child of el.children) walk(child, out);
    }
  }

  const roots = [];
  walk(document.body, roots);

  const formCount = document.forms ? document.forms.length : 0;
  return {
    url: location.href,
    title: document.title,
    forms: formCount,
    elements: listed,
    next_ref: counter,
    roots,
  };
}
"""
)

# ``(ref) => {ok: true} | {ok: false, cause}``. ``cause`` is ``missing`` (no node
# carries the ref), ``hidden`` (the node or an ancestor is not visible) or
# ``changed`` (the node's role or name differs from what was snapshotted).
CHECK_REF_JS = (
    "(ref) => {"
    + _WALKER_HELPERS_JS
    + r"""
  if (typeof ref !== 'string' || !REF_PATTERN.test(ref)) return { ok: false, cause: 'missing' };
  const carriers = document.querySelectorAll('[' + REF_ATTR + '="' + ref + '"]');
  if (carriers.length !== 1) return { ok: false, cause: 'missing' };
  const el = carriers[0];
  const cause = ineligible(el);
  if (cause !== null) return { ok: false, cause };
  return { ok: true };
}
"""
)


# Autofill target selection and filling, in the page. Both scripts run in the MAIN FRAME only —
# V1 does not fill inside an iframe, and an out-of-frame target is reported as such rather than
# guessed at.
#
# The nonce pins the document: ``prepare`` stamps it on documentElement and ``apply`` refuses
# unless the same document, at the same origin, is still there with the same elements attached.
# A navigation replaces documentElement and takes the nonce with it.
_AUTOFILL_HELPERS_JS = r"""
  const TARGET_ATTR = 'data-fa-autofill-target';
  // Masking and field identity are two different questions about a control, so they get two
  // different marks. PROTECTED_ATTR says "never show this value" and is stamped on every fill;
  // FILL_KIND_ATTR records WHICH kind was filled. Deriving identity from the mask is what makes
  // an autofilled username look like a password field on the next auto-detect.
  const PROTECTED_ATTR = 'data-fa-protected';
  const FILL_KIND_ATTR = 'data-fa-autofill-kind';
  const NONCE_KEY = 'faAutofillNonce';
  const IDENTIFIER_TYPES = new Set(['text', 'email', 'tel']);

  function visible(el) {
    if (!el.getBoundingClientRect) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return false;
    const style = window.getComputedStyle(el);
    return style.visibility !== 'hidden' && style.display !== 'none';
  }

  function inputType(el) {
    return (el.getAttribute('type') || 'text').toLowerCase();
  }

  function autocompleteOf(el) {
    return (el.getAttribute('autocomplete') || '').trim().toLowerCase();
  }

  function filledAs(el) {
    return (el.getAttribute(FILL_KIND_ATTR) || '').toLowerCase();
  }

  // A password field is one the page declares as such, or one a PASSWORD fill already landed in
  // (which survives a "show password" toggle flipping the type away from password).
  function isPasswordField(el) {
    return el.tagName === 'INPUT' && (inputType(el) === 'password' || filledAs(el) === 'password');
  }

  function isNewPassword(el) {
    const hint = autocompleteOf(el);
    return hint === 'new-password' || hint.split(/\s+/).includes('new-password');
  }

  function isIdentifierField(el) {
    if (el.tagName !== 'INPUT' || filledAs(el) === 'password') return false;
    return IDENTIFIER_TYPES.has(inputType(el));
  }

  // Why this element cannot take a fill of ``kind``, or null when it can.
  function unfillable(el, kind) {
    if (!el || el.nodeType !== 1) return 'no_eligible_field';
    if (!el.isConnected || !visible(el)) return 'no_eligible_field';
    if (el.disabled || el.readOnly) return 'no_eligible_field';
    if (kind === 'password') {
      if (!isPasswordField(el)) return 'no_eligible_field';
      if (isNewPassword(el)) return 'new_password_field';
      return null;
    }
    if (!isIdentifierField(el)) return 'no_eligible_field';
    return null;
  }

  function describe(el, kind) {
    const ref = el.getAttribute('data-fa-ref');
    return { ref: ref && /^e[0-9]+$/.test(ref) ? ref : null, kind };
  }
"""

# ``({fields, nonce}) => {ok, origin, targets} | {error}``. ``fields`` is a list of
# ``{ref, kind}`` or null for auto-detection.
AUTOFILL_PREPARE_JS = (
    "(args) => {"
    + _AUTOFILL_HELPERS_JS
    + "const checkRef = "
    + CHECK_REF_JS
    + ";"
    + r"""
  const fail = (reason) => ({ error: true, reason, origin: location.origin, url: location.href });
  for (const stale of document.querySelectorAll('[' + TARGET_ATTR + ']')) stale.removeAttribute(TARGET_ATTR);

  const chosen = [];
  if (args.fields && args.fields.some(field => field.ref)) {
    for (const field of args.fields) {
      let el = null;
      if (field.ref) {
        if (!checkRef(field.ref).ok) return fail('stale_ref');
        const carriers = document.querySelectorAll('[data-fa-ref="' + field.ref + '"]');
        if (carriers.length !== 1) return fail('stale_ref');
        el = carriers[0];
      } else {
        return fail('no_eligible_field');
      }
      const why = unfillable(el, field.kind);
      if (why) return fail(why);
      chosen.push([el, field.kind]);
    }
  } else {
    const passwords = [];
    for (const el of document.querySelectorAll('input')) {
      if (!visible(el) || el.disabled || el.readOnly) continue;
      if (isPasswordField(el) && !isNewPassword(el)) passwords.push(el);
    }
    if (passwords.length > 1) return fail('ambiguous_fields');
    let identifier = null;
    const hinted = [];
    const plain = [];
    for (const el of document.querySelectorAll('input')) {
      if (!visible(el) || el.disabled || el.readOnly || !isIdentifierField(el)) continue;
      if (autocompleteOf(el).split(/\s+/).includes('username')) hinted.push(el);
      else plain.push(el);
    }
    if (hinted.length === 1) identifier = hinted[0];
    else if (hinted.length === 0 && plain.length === 1) identifier = plain[0];
    if (passwords.length === 1) {
      if (identifier) chosen.push([identifier, 'username']);
      chosen.push([passwords[0], 'password']);
    } else if (identifier) {
      chosen.push([identifier, 'username']);
    } else {
      return fail('no_eligible_field');
    }
  }

  const wanted = args.fields && args.fields.length ? new Set(args.fields.map(field => field.kind)) : null;
  const selected = wanted ? chosen.filter(([, kind]) => wanted.has(kind)) : chosen;
  if (wanted && [...wanted].some(kind => !selected.some(([, selectedKind]) => selectedKind === kind))) {
    return fail('no_eligible_field');
  }
  const targets = [];
  for (let i = 0; i < selected.length; i++) {
    const [el, kind] = selected[i];
    const ref = el.getAttribute('data-fa-ref');
    if (!ref || !checkRef(ref).ok) return fail('no_eligible_field');
    el.setAttribute(TARGET_ATTR, String(i));
    targets.push(Object.assign({ slot: String(i) }, describe(el, kind)));
  }
  document.documentElement.dataset[NONCE_KEY] = args.nonce;
  return { ok: true, origin: location.origin, url: location.href, targets };
}
"""
)

# ``({nonce, origin, slots}) => {ok} | {error}``. Re-checks the pinned document and every
# target, then reports which slots are still fillable. The values themselves never travel
# through page script: Playwright's ``locator.fill`` places them.
AUTOFILL_VERIFY_JS = (
    "(args) => {"
    + _AUTOFILL_HELPERS_JS
    + "const checkRef = "
    + CHECK_REF_JS
    + ";"
    + r"""
  if (document.documentElement.dataset[NONCE_KEY] !== args.nonce) return { error: true, reason: 'target_invalidated' };
  if (location.origin !== args.origin) return { error: true, reason: 'target_invalidated' };
  for (const slot of args.slots) {
    const carriers = document.querySelectorAll('[' + TARGET_ATTR + '="' + slot.slot + '"]');
    if (carriers.length !== 1) return { error: true, reason: 'target_invalidated' };
    if (slot.ref && (carriers[0].getAttribute('data-fa-ref') !== slot.ref || !checkRef(slot.ref).ok)) {
      return { error: true, reason: 'target_invalidated' };
    }
    if (unfillable(carriers[0], slot.kind)) return { error: true, reason: 'target_invalidated' };
  }
  return { ok: true };
}
"""
)

# ``({slot, kind}) => void``. Stamps a filled control protected so the walker masks it from here
# on, records which kind was filled, and drops the transient target marker.
AUTOFILL_STAMP_JS = (
    "(args) => {"
    + _AUTOFILL_HELPERS_JS
    + r"""
  for (const el of document.querySelectorAll('[' + TARGET_ATTR + '="' + args.slot + '"]')) {
    el.setAttribute(PROTECTED_ATTR, '1');
    el.setAttribute(FILL_KIND_ATTR, args.kind);
  }
}
"""
)

# ``(ref) => bool``. Read-only: does THIS frame hold the addressed ref, or (with no ref) a
# fillable login control? Used only to answer "the target is in an iframe" honestly instead of
# reporting a main-frame miss.
AUTOFILL_PROBE_JS = (
    "(args) => {"
    + _AUTOFILL_HELPERS_JS
    + r"""
  if (args.ref) return document.querySelectorAll('[data-fa-ref="' + args.ref + '"]').length === 1;
  for (const el of document.querySelectorAll('input')) {
    if (args.kinds.some(kind => unfillable(el, kind) === null)) return true;
  }
  return false;
}
"""
)

# Everything a screenshot must not show in an authenticated-site session.
PROTECTED_SELECTOR = "[data-fa-protected], input[type=password]"

# Cancel native transfers at their source, including after a show-password type change.
# This shares masking's best-effort DOM boundary; ordinary page drags remain available.
_PROTECTED_DRAG_JS = r"""selector => {
  const installed = Symbol.for('fa.protectedDragGuard');
  if (document[installed]) return;
  document.addEventListener('dragstart', event => {
    if (event.composedPath().some(node => node instanceof Element && node.matches(selector))) {
      event.preventDefault();
    }
  }, true);
  document[installed] = true;
}"""

# --- blind payment fill ---------------------------------------------------

# Built-in fail-closed allowlist of hosted payment-processor domains permitted for
# cross-origin payment iframes. Matched strictly on HTTPS standard port (443) with
# exact domain or subdomain label boundary (never substring suffix matching).
TRUSTED_PAYMENT_FRAME_DOMAINS: tuple[str, ...] = (
    "stripe.com",
    "stripe.network",
    "adyen.com",
    "adyenpayments.com",
    "braintreegateway.com",
    "braintree-api.com",
    "paypal.com",
    "shopifycs.com",
    "shop.app",
    "squareup.com",
    "squarecdn.com",
    "checkout.com",
    "recurly.com",
    "cybersource.com",
    "authorize.net",
    "worldpay.com",
    "spreedly.com",
    "basistheory.com",
    "klarna.com",
    "bluesnap.com",
    "nmi.com",
    "cardconnect.com",
    "chasepaymentech.com",
    "firstdata.com",
    "vantiv.com",
    "paymentech.com",
    "verygoodvault.com",
    "verygoodsecurity.com",
    "ebanx.com",
    "mollie.com",
    "razorpay.com",
    "payu.com",
    "2checkout.com",
    "paddle.com",
    "fastspring.com",
    "chargebee.com",
    "zuora.com",
    "ewaypayments.com",
    "pinpayments.com",
    "windcave.com",
)

_CORE_PAYMENT_CARD_KINDS = frozenset({"card_number", "card_exp", "card_exp_month", "card_exp_year", "card_cvc"})
_SELECT_ALLOWED_PAYMENT_KINDS = frozenset({"card_exp_month", "card_exp_year", "billing_state", "billing_country"})

_MONTH_NAMES: dict[int, tuple[str, str]] = {
    1: ("january", "jan"),
    2: ("february", "feb"),
    3: ("march", "mar"),
    4: ("april", "apr"),
    5: ("may", "may"),
    6: ("june", "jun"),
    7: ("july", "jul"),
    8: ("august", "aug"),
    9: ("september", "sep"),
    10: ("october", "oct"),
    11: ("november", "nov"),
    12: ("december", "dec"),
}


def is_trusted_payment_frame_origin(frame_origin: str | None, top_origin: str) -> bool:
    """Whether ``frame_origin`` may hold payment fields for a page at ``top_origin``.

    Both origins must be valid HTTPS origins. Same-origin child frames (exact origin match
    with ``top_origin``) are always allowed; cross-origin child frames must be on the
    built-in payment-processor domain allowlist over HTTPS on standard port 443.
    """
    normalized_top = origin_of(top_origin)
    normalized_frame = origin_of(frame_origin)
    if normalized_top is None or normalized_frame is None:
        return False
    if not normalized_top.startswith("https://") or not normalized_frame.startswith("https://"):
        return False
    if normalized_frame == normalized_top:
        return True
    parsed = urlsplit(normalized_frame)
    if parsed.scheme != "https" or parsed.port not in (None, 443):
        return False
    host = (parsed.hostname or "").lower()
    if not host or host.endswith("."):
        return False
    return any(host == domain or host.endswith(f".{domain}") for domain in TRUSTED_PAYMENT_FRAME_DOMAINS)


def _format_payment_input_value(
    kind: str,
    value: str,
    placeholder: str,
    maxlength: int | None,
    exp_month: int,
    exp_year: int,
) -> str:
    if kind == "card_exp":
        if re.search(r"yyyy", placeholder, re.IGNORECASE) and (maxlength is None or maxlength >= 7):
            return f"{exp_month:02d}/{exp_year}"
        return f"{exp_month:02d}/{exp_year % 100:02d}"
    if kind == "card_exp_year":
        if maxlength == 2 or (
            re.search(r"\byy\b", placeholder, re.IGNORECASE) and not re.search(r"yyyy", placeholder, re.IGNORECASE)
        ):
            return f"{exp_year % 100:02d}"
        return str(exp_year)
    return value


def _match_select_option(
    kind: str,
    options: list[dict[str, str]],
    value: str,
    exp_month: int,
    exp_year: int,
) -> str | None:
    """Choose the best matching ``<option>`` value for a ``<select>`` payment control."""
    usable = [opt for opt in options if opt.get("value", "") != "" or opt.get("label", "").strip() != ""]
    if kind == "card_exp_month":
        month_targets = {f"{exp_month:02d}", str(exp_month)}
        full_name, short_name = _MONTH_NAMES[exp_month]
        # Prefer unambiguous month labels (name or leading 1..12 number) before numeric option
        # values so 0-indexed month selects (value="0" -> "January", value="3" -> "April") do not
        # pick the wrong month.
        for opt in usable:
            opt_lbl = opt.get("label", "").strip().lower()
            if opt_lbl in {full_name, short_name} or re.search(rf"\b({full_name}|{short_name})\b", opt_lbl):
                return opt["value"]
        for opt in usable:
            opt_lbl = opt.get("label", "").strip()
            if opt_lbl in month_targets:
                return opt["value"]
            match = re.match(r"^\s*0?(\d{1,2})\b", opt_lbl)
            if match and int(match.group(1)) == exp_month:
                return opt["value"]
        for opt in usable:
            opt_val = opt.get("value", "").strip().lower()
            if opt_val in {full_name, short_name}:
                return opt["value"]
        for opt in usable:
            opt_val = opt.get("value", "").strip()
            if opt_val not in month_targets:
                continue
            opt_lbl = opt.get("label", "").strip().lower()
            # Reject a numeric value fallback if the displayed label clearly names a different month.
            other_month_named = any(
                m != exp_month and re.search(rf"\b({fn}|{sn})\b", opt_lbl) for m, (fn, sn) in _MONTH_NAMES.items()
            )
            num_match = re.match(r"^\s*0?(\d{1,2})\b", opt_lbl)
            other_month_numbered = bool(
                num_match and 1 <= int(num_match.group(1)) <= 12 and int(num_match.group(1)) != exp_month
            )
            if not other_month_named and not other_month_numbered:
                return opt["value"]
        return None
    if kind == "card_exp_year":
        year_targets = [str(exp_year), f"{exp_year % 100:02d}"]
        for target in year_targets:
            for opt in usable:
                if opt.get("value", "").strip() == target:
                    return opt["value"]
        for target in year_targets:
            for opt in usable:
                if opt.get("label", "").strip() == target:
                    return opt["value"]
        return None
    needle = value.strip().lower()
    if not needle:
        return None
    for opt in usable:
        if opt.get("value", "").strip().lower() == needle:
            return opt["value"]
    for opt in usable:
        if opt.get("label", "").strip().lower() == needle:
            return opt["value"]
    return None


_PAYMENT_HELPERS_JS = r"""
  const PAYMENT_TARGET_ATTR = 'data-fa-payment-target';
  const PAYMENT_CAND_ATTR = 'data-fa-payment-cand';
  const PAYMENT_PROTECTED_ATTR = 'data-fa-protected';
  const PAYMENT_NONCE_KEY = 'faPaymentNonce';
  const PAYMENT_INPUT_TYPES = new Set(['text', 'tel', 'number', 'password']);
  const SELECT_ALLOWED_KINDS = new Set([
    'card_exp_month', 'card_exp_year', 'billing_state', 'billing_country'
  ]);
  const NON_PAYMENT_AUTOCOMPLETE = new Set([
    'username', 'current-password', 'new-password', 'one-time-code', 'email'
  ]);
  const STRIPE_STABLE_MAP = {
    cardnumber: 'card_number',
    cardexpiry: 'card_exp',
    cardcvc: 'card_cvc',
    postalcode: 'billing_postal_code',
  };

  function payInputType(el) {
    return (el.getAttribute('type') || 'text').toLowerCase();
  }

  function payNodeVisible(el) {
    if (!el || !el.getBoundingClientRect) return false;
    const rect = el.getBoundingClientRect();
    if (rect.width === 0 && rect.height === 0) return false;
    const style = window.getComputedStyle(el);
    return style.visibility !== 'hidden' && style.display !== 'none';
  }

  function payVisible(el) {
    if (!el || !el.isConnected) return false;
    let inBody = false;
    for (let n = el; n; n = n.parentElement) {
      if (n.nodeType !== 1 || !payNodeVisible(n)) return false;
      if (n === document.body) { inBody = true; break; }
    }
    return inBody;
  }

  function payNormalize(s) {
    return String(s || '')
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
      .toLowerCase()
      .replace(/[_-]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function payLabelText(lbl) {
    if (!lbl) return '';
    let out = '';
    for (const node of lbl.childNodes) {
      if (node.nodeType === 3) out += ' ' + node.textContent;
      else if (
        node.nodeType === 1 &&
        node.tagName !== 'SELECT' &&
        node.tagName !== 'INPUT' &&
        node.tagName !== 'TEXTAREA'
      ) {
        out += ' ' + node.textContent;
      }
    }
    return out.trim();
  }

  function payHintsFor(el) {
    const parts = [];
    const labelledBy = el.getAttribute('aria-labelledby');
    if (labelledBy) {
      for (const id of labelledBy.trim().split(/\s+/)) {
        const target = id && document.getElementById(id);
        if (target) parts.push(target.textContent || '');
      }
    }
    for (const attr of ['aria-label', 'name', 'id', 'placeholder', 'title']) {
      const val = el.getAttribute(attr);
      if (val) parts.push(val);
    }
    if (el.id) {
      const lbl = document.querySelector('label[for="' + CSS.escape(el.id) + '"]');
      if (lbl) parts.push(payLabelText(lbl));
    }
    const parentLabel = el.closest && el.closest('label');
    if (parentLabel && parentLabel !== el) parts.push(payLabelText(parentLabel));
    return payNormalize(parts.join(' '));
  }

  function payEligible(el, kind) {
    if (!el || el.nodeType !== 1 || !payVisible(el) || el.disabled || el.readOnly) return false;
    if (el.tagName === 'SELECT') return SELECT_ALLOWED_KINDS.has(kind);
    if (el.tagName === 'INPUT') return PAYMENT_INPUT_TYPES.has(payInputType(el));
    return false;
  }

  function payClassify(el) {
    if (!el || el.nodeType !== 1 || !payVisible(el) || el.disabled || el.readOnly) return null;
    const isSelect = el.tagName === 'SELECT';
    const isInput = el.tagName === 'INPUT' && PAYMENT_INPUT_TYPES.has(payInputType(el));
    if (!isSelect && !isInput) return null;

    const acRaw = (el.getAttribute('autocomplete') || '').trim().toLowerCase();
    const acTokens = acRaw ? acRaw.split(/\s+/) : [];
    for (const tok of acTokens) {
      if (NON_PAYMENT_AUTOCOMPLETE.has(tok)) return null;
    }
    const isShippingOnly = acTokens.includes('shipping') && !acTokens.includes('billing');
    let tier1 = null;
    if (acTokens.includes('cc-number')) tier1 = 'card_number';
    else if (acTokens.includes('cc-csc')) tier1 = 'card_cvc';
    else if (acTokens.includes('cc-exp-month')) tier1 = 'card_exp_month';
    else if (acTokens.includes('cc-exp-year')) tier1 = 'card_exp_year';
    else if (acTokens.includes('cc-exp')) tier1 = 'card_exp';
    else if (acTokens.includes('cc-name')) tier1 = 'card_name';
    else if (!isShippingOnly) {
      if (acTokens.includes('billing') && acTokens.includes('name')) tier1 = 'billing_name';
      else if (acTokens.includes('address-line1') || acTokens.includes('street-address')) tier1 = 'billing_line1';
      else if (acTokens.includes('address-line2')) tier1 = 'billing_line2';
      else if (acTokens.includes('address-level2')) tier1 = 'billing_city';
      else if (acTokens.includes('address-level1')) tier1 = 'billing_state';
      else if (acTokens.includes('postal-code')) tier1 = 'billing_postal_code';
      else if (acTokens.includes('country') || acTokens.includes('country-name')) tier1 = 'billing_country';
    }
    if (tier1) {
      if (isSelect && !SELECT_ALLOWED_KINDS.has(tier1)) return null;
      return { kind: tier1, tier: 1 };
    }

    const stable = (el.getAttribute('data-elements-stable-field-name') || '').trim().toLowerCase();
    if (stable && STRIPE_STABLE_MAP[stable]) {
      const kind = STRIPE_STABLE_MAP[stable];
      if (!isSelect || SELECT_ALLOWED_KINDS.has(kind)) return { kind, tier: 1 };
    }

    const hints = payHintsFor(el);
    const placeholder = (el.getAttribute('placeholder') || '').trim();
    if (!hints && !placeholder) return null;

    if (/\b(cvc|cvv|cvv2|csc|cvn|security code|card code|verification code|card verification)\b/.test(hints)) {
      return isInput ? { kind: 'card_cvc', tier: 2 } : null;
    }
    if (/\b(exp(ir(y|ation))? month|cc exp month|card exp(ir(y|ation))? month|exp mm|month of exp(ir(y|ation))?)\b/.test(hints)) {
      return { kind: 'card_exp_month', tier: 2 };
    }
    if (/\b(exp(ir(y|ation))? year|cc exp year|card exp(ir(y|ation))? year|exp yy(yy)?|year of exp(ir(y|ation))?)\b/.test(hints)) {
      return { kind: 'card_exp_year', tier: 2 };
    }
    if (/\b(exp(ir(y|ation))?( date)?|cc exp|card exp(ir(y|ation))?|valid thru)\b/.test(hints) || /\bmm\s*\/\s*yy(yy)?\b/i.test(placeholder)) {
      return isInput ? { kind: 'card_exp', tier: 2 } : null;
    }
    if (
      /\b(card number|credit card number|debit card number|cc num(ber)?|cardnumber|card no|pan)\b/.test(hints) ||
      /^\s*(?:[0-9x•*]{4}[\s-]){3}[0-9x•*]{3,4}\s*$/i.test(placeholder)
    ) {
      return isInput ? { kind: 'card_number', tier: 2 } : null;
    }
    if (/\b(cardholder( name)?|card holder( name)?|name on card|cc name|card name)\b/.test(hints)) {
      return isInput ? { kind: 'card_name', tier: 2 } : null;
    }

    const shippingText = /\b(shipping|delivery)\b/.test(hints) && !/\bbilling\b/.test(hints);
    if (shippingText || isShippingOnly) return null;

    if (/\bbilling (full )?name\b/.test(hints)) {
      return isInput ? { kind: 'billing_name', tier: 2 } : null;
    }
    if (/\b(billing )?(address line ?1|street address|billing address( ?1)?|address ?1)\b/.test(hints)) {
      return isInput ? { kind: 'billing_line1', tier: 2 } : null;
    }
    if (/\b(billing )?(address line ?2|apt|suite|unit|address ?2)\b/.test(hints)) {
      return isInput ? { kind: 'billing_line2', tier: 2 } : null;
    }
    if (/\b(billing )?(city|town|locality)\b/.test(hints)) {
      return isInput ? { kind: 'billing_city', tier: 2 } : null;
    }
    if (/\b(billing )?(state|province|region)\b/.test(hints)) {
      return { kind: 'billing_state', tier: 2 };
    }
    if (/\b(billing )?(postal code|zip( code)?|postcode)\b/.test(hints)) {
      return isInput ? { kind: 'billing_postal_code', tier: 2 } : null;
    }
    if (/\b(billing )?country\b/.test(hints)) {
      return { kind: 'billing_country', tier: 2 };
    }
    return null;
  }

  function payMeta(el) {
    const rawRef = el.getAttribute('data-fa-ref');
    const ref = rawRef && /^e[0-9]+$/.test(rawRef) ? rawRef : null;
    const rawMax = el.getAttribute('maxlength');
    const parsedMax = rawMax !== null && /^\d+$/.test(rawMax.trim()) ? parseInt(rawMax.trim(), 10) : null;
    return {
      ref,
      tag: el.tagName.toLowerCase(),
      placeholder: el.getAttribute('placeholder') || '',
      maxlength: parsedMax,
    };
  }
"""

PAYMENT_COLLECT_JS = (
    "() => {"
    + _PAYMENT_HELPERS_JS
    + r"""
  for (const stale of document.querySelectorAll('[' + PAYMENT_TARGET_ATTR + ']')) stale.removeAttribute(PAYMENT_TARGET_ATTR);
  for (const stale of document.querySelectorAll('[' + PAYMENT_CAND_ATTR + ']')) stale.removeAttribute(PAYMENT_CAND_ATTR);
  const candidates = [];
  let idx = 0;
  for (const el of document.querySelectorAll('input, select')) {
    const match = payClassify(el);
    if (!match) continue;
    const cand = String(idx++);
    el.setAttribute(PAYMENT_CAND_ATTR, cand);
    candidates.push(Object.assign({ cand, kind: match.kind, tier: match.tier }, payMeta(el)));
  }
  return { origin: location.origin, url: location.href, candidates };
}
"""
)

PAYMENT_PROBE_UNTRUSTED_JS = (
    "(args) => {"
    + _PAYMENT_HELPERS_JS
    + r"""
  const kinds = [];
  for (const el of document.querySelectorAll('input, select')) {
    const match = payClassify(el);
    if (match) kinds.push(match.kind);
  }
  let hasRef = false;
  for (const ref of (args.refs || [])) {
    if (document.querySelectorAll('[data-fa-ref="' + ref + '"]').length > 0) {
      hasRef = true;
      break;
    }
  }
  return { origin: location.origin, kinds, has_ref: hasRef };
}
"""
)

PAYMENT_RESOLVE_REFS_JS = (
    "(args) => {"
    + _PAYMENT_HELPERS_JS
    + "const checkRef = "
    + CHECK_REF_JS
    + ";"
    + r"""
  for (const stale of document.querySelectorAll('[' + PAYMENT_TARGET_ATTR + ']')) stale.removeAttribute(PAYMENT_TARGET_ATTR);
  for (const stale of document.querySelectorAll('[' + PAYMENT_CAND_ATTR + ']')) stale.removeAttribute(PAYMENT_CAND_ATTR);
  const resolved = [];
  let idx = 0;
  for (const spec of args.fields) {
    const carriers = document.querySelectorAll('[data-fa-ref="' + spec.ref + '"]');
    if (carriers.length === 0) continue;
    if (carriers.length > 1) {
      resolved.push({ ref: spec.ref, kind: spec.kind, status: 'ambiguous' });
      continue;
    }
    const el = carriers[0];
    if (el.hasAttribute('data-fa-role') || el.hasAttribute('data-fa-name')) {
      if (!checkRef(spec.ref).ok) {
        resolved.push({ ref: spec.ref, kind: spec.kind, status: 'invalid_ref' });
        continue;
      }
    }
    if (!payEligible(el, spec.kind)) {
      resolved.push({ ref: spec.ref, kind: spec.kind, status: 'no_eligible_field' });
      continue;
    }
    const cand = String(idx++);
    el.setAttribute(PAYMENT_CAND_ATTR, cand);
    resolved.push(Object.assign({ status: 'ok', cand, kind: spec.kind }, payMeta(el)));
  }
  return { origin: location.origin, resolved };
}
"""
)

PAYMENT_PIN_FRAME_JS = (
    "(args) => {"
    + _PAYMENT_HELPERS_JS
    + r"""
  if (args.expected_frame_origin && location.origin !== args.expected_frame_origin) {
    return { error: true, reason: 'target_invalidated' };
  }
  for (const pin of (args.pins || [])) {
    const carriers = document.querySelectorAll('[' + PAYMENT_CAND_ATTR + '="' + pin.cand + '"]');
    if (carriers.length !== 1 || !payEligible(carriers[0], pin.kind)) {
      return { error: true, reason: 'target_invalidated' };
    }
    carriers[0].setAttribute(PAYMENT_TARGET_ATTR, pin.slot);
  }
  for (const el of document.querySelectorAll('[' + PAYMENT_CAND_ATTR + ']')) {
    el.removeAttribute(PAYMENT_CAND_ATTR);
  }
  document.documentElement.dataset[PAYMENT_NONCE_KEY] = args.nonce;
  return { ok: true, origin: location.origin };
}
"""
)

PAYMENT_VERIFY_MAIN_JS = (
    "(args) => {"
    + _PAYMENT_HELPERS_JS
    + r"""
  if (document.documentElement.dataset[PAYMENT_NONCE_KEY] !== args.nonce) {
    return { error: true, reason: 'target_invalidated' };
  }
  if (location.origin !== args.expected_origin) {
    return { error: true, reason: 'target_invalidated' };
  }
  return { ok: true };
}
"""
)

PAYMENT_VERIFY_TARGET_JS = (
    "(args) => {"
    + _PAYMENT_HELPERS_JS
    + "const checkRef = "
    + CHECK_REF_JS
    + ";"
    + r"""
  if (document.documentElement.dataset[PAYMENT_NONCE_KEY] !== args.nonce) {
    return { error: true, reason: 'target_invalidated' };
  }
  if (location.origin !== args.frame_origin) {
    return { error: true, reason: 'target_invalidated' };
  }
  const carriers = document.querySelectorAll('[' + PAYMENT_TARGET_ATTR + '="' + args.slot + '"]');
  if (carriers.length !== 1) return { error: true, reason: 'target_invalidated' };
  const el = carriers[0];
  if (args.ref) {
    if (el.getAttribute('data-fa-ref') !== args.ref) return { error: true, reason: 'target_invalidated' };
    if ((el.hasAttribute('data-fa-role') || el.hasAttribute('data-fa-name')) && !checkRef(args.ref).ok) {
      return { error: true, reason: 'target_invalidated' };
    }
  }
  if (!payEligible(el, args.kind)) return { error: true, reason: 'target_invalidated' };
  return { ok: true };
}
"""
)

PAYMENT_STAMP_JS = (
    "(args) => {"
    + _PAYMENT_HELPERS_JS
    + r"""
  for (const el of document.querySelectorAll('[' + PAYMENT_TARGET_ATTR + '="' + args.slot + '"]')) {
    el.setAttribute(PAYMENT_PROTECTED_ATTR, 'true');
  }
}
"""
)

PAYMENT_SELECT_OPTIONS_JS = (
    "(args) => {"
    + _PAYMENT_HELPERS_JS
    + r"""
  const el = document.querySelector('[' + PAYMENT_TARGET_ATTR + '="' + args.slot + '"]');
  if (!el || el.tagName !== 'SELECT') return [];
  return Array.from(el.options)
    .filter(opt => !opt.disabled)
    .map(opt => ({ value: String(opt.value || ''), label: String(opt.textContent || opt.label || '').trim() }));
}
"""
)

PAYMENT_CLEAR_TARGETS_JS = (
    "() => {"
    + _PAYMENT_HELPERS_JS
    + r"""
  for (const el of document.querySelectorAll('[' + PAYMENT_TARGET_ATTR + ']')) el.removeAttribute(PAYMENT_TARGET_ATTR);
  for (const el of document.querySelectorAll('[' + PAYMENT_CAND_ATTR + ']')) el.removeAttribute(PAYMENT_CAND_ATTR);
}
"""
)

_REF_PATTERN = re.compile(r"e[0-9]+")
# The walker increments the counter in JavaScript, which stops advancing exactly past 2**53 - 1.
# Capping the starting point 2**32 below that leaves any real walk room to allocate.
_MAX_SAFE_NEXT_REF = 2**53 - 2**32

# What a caller is told when a ref no longer names a listable node. One sentence for the model:
# the ref is not wrong, the page moved on, and the fix is a fresh snapshot.
_STALE_REF_REASON = "ref {ref} is no longer on the page as snapshotted; the page has changed since the last snapshot"


def coerce_next_ref(raw: Any) -> int:
    """The lowest number a snapshot may issue as a fresh ref.

    Callers thread this counter through their snapshots so a number is never issued twice within a
    conversation. Anything unusable falls back to 1; the walker then raises it above the document's
    own stamps anyway.
    """
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        return 1
    return min(max(value, 1), _MAX_SAFE_NEXT_REF)


def invalid_ref_result(ref: str, url: str | None) -> dict[str, Any]:
    return {
        "error": True,
        "code": "invalid_ref",
        "ref": ref,
        "reason": "a ref looks like e12",
        "url": url,
    }


def stale_ref_result(ref: str, cause: str, url: str | None, title: str) -> dict[str, Any]:
    return {
        "error": True,
        "code": "stale_ref",
        "ref": ref,
        "cause": cause,
        "reason": _STALE_REF_REASON.format(ref=ref),
        "url": url,
        "title": title,
    }


# How long click/type_text/select wait for their element to become actionable. Playwright's own
# default is 30s, which is also how long a caller like Family Assistant waits for the HTTP reply,
# so a covered or hidden element used to reach the caller as a bare client timeout. Finishing well
# inside that window returns Playwright's explanation ("<div> intercepts pointer events") instead.
ACTION_TIMEOUT_MS = 10_000
_ACTION_TIMEOUT_REASON_MAX_CHARS = 1500


def action_timeout_result(
    command: str, exc: Exception, timeout_ms: float, url: str | None, title: str
) -> dict[str, Any]:
    """The result for an action whose element never became actionable.

    Playwright's message carries a call log that repeats each retry; only distinct lines are kept,
    so the cause it names survives the length cap.
    """
    lines = list(dict.fromkeys(line.rstrip() for line in str(exc).splitlines() if line.strip()))
    detail = "\n".join(lines)[:_ACTION_TIMEOUT_REASON_MAX_CHARS]
    return {
        "error": True,
        "code": "action_timeout",
        "reason": f"{command} could not act on the element within {timeout_ms / 1000:g}s: {detail}",
        "url": url,
        "title": title,
    }


def _wrap_exec_code(code: str) -> str:
    """Wrap caller-provided JS so ``page.evaluate`` runs it uniformly.

    Playwright treats a function-shaped string as callable and a bare
    expression as a value. Accept both ``document.title`` (expression) and
    ``return document.title`` (statement body).
    """
    stripped = code.strip()
    if not stripped:
        return "async () => null"
    if stripped.startswith(("(", "async ", "function ")):
        return stripped
    if stripped.startswith("{"):
        return f"async () => {stripped}"
    looks_like_statements = "return " in stripped or ";" in stripped or "\n" in stripped
    if looks_like_statements:
        return f"async () => {{ {stripped} }}"
    return f"async () => ({stripped})"


def _resolve_payment_candidates(
    trusted_candidates: list[dict[str, Any]],
    untrusted_kinds: set[str],
    available_kinds: list[str],
) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Select payment targets across trusted frames; return ``(selected, refusal_reason)``."""
    wanted = set(available_kinds)
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for cand in trusted_candidates:
        kind = str(cand["kind"])
        if kind in wanted:
            by_kind.setdefault(kind, []).append(cand)

    selected_by_kind: dict[str, dict[str, Any]] = {}
    for kind, items in by_kind.items():
        if len(items) == 1:
            selected_by_kind[kind] = items[0]
            continue
        tier1 = [item for item in items if item.get("tier") == 1]
        if len(tier1) == 1:
            selected_by_kind[kind] = tier1[0]
            continue
        return None, "ambiguous_fields"

    if "card_exp" in selected_by_kind and ("card_exp_month" in selected_by_kind or "card_exp_year" in selected_by_kind):
        return None, "ambiguous_fields"

    if untrusted_kinds & _CORE_PAYMENT_CARD_KINDS:
        return None, "untrusted_payment_frame"

    if "card_number" not in selected_by_kind:
        if untrusted_kinds & (_CORE_PAYMENT_CARD_KINDS | {"card_name"}):
            return None, "untrusted_payment_frame"
        return None, "no_eligible_field"

    ordered = [selected_by_kind[kind] for kind in available_kinds if kind in selected_by_kind]
    return ordered, None


class BrowserRuntime(Protocol):
    worker_id: str
    closed: bool
    remote_url: str | None
    mask_protected: bool

    async def start(self) -> None: ...
    async def command(self, request: AgentCommandRequest) -> dict[str, Any]: ...
    async def close(self) -> None: ...
    async def export_storage_state(self, max_bytes: int, *, cookies_only: bool = False) -> dict[str, Any]: ...
    async def selector_present(self, selector: str) -> bool | None: ...
    def set_confinement_active(self, enabled: bool) -> None: ...
    def set_confine_origins(self, origins: list[str]) -> None: ...
    async def evict_off_scope_page(self) -> None: ...
    async def enable_readback_protection(self) -> None: ...
    async def autofill_prepare(self, fields: list[dict[str, Any]] | None, nonce: str) -> dict[str, Any]: ...
    async def autofill_fill(
        self, nonce: str, origin: str, targets: list[dict[str, Any]], values: dict[str, str]
    ) -> dict[str, Any]: ...
    async def payment_prepare(
        self,
        expected_origin: str,
        fields: list[dict[str, Any]] | None,
        available_kinds: list[str],
        nonce: str,
    ) -> dict[str, Any]: ...
    async def payment_fill(
        self,
        nonce: str,
        expected_origin: str,
        targets: list[dict[str, Any]],
        values: dict[str, str],
        *,
        exp_month: int,
        exp_year: int,
    ) -> dict[str, Any]: ...
    async def webmcp_call(
        self, tool_name: str, arguments: dict[str, Any], *, expected_origin: str, timeout_seconds: float
    ) -> dict[str, Any]: ...
    def set_download_callback(self, callback: DownloadChangeCallback | None) -> None: ...
    def list_downloads(self) -> list[DownloadInfo]: ...
    def get_download(self, download_id: str) -> DownloadInfo: ...
    def get_download_wait_handle(self, download_id: str) -> tuple[DownloadInfo, asyncio.Event]: ...
    def open_download_content(self, download_id: str) -> tuple[DownloadInfo, BinaryIO]: ...
    def delete_download(self, download_id: str) -> DownloadInfo: ...
    async def clear_downloads(self) -> None: ...


DEFAULT_DISPLAY_WIDTH = 1280
DEFAULT_DISPLAY_HEIGHT = 720


class FakeBrowserWorker:
    def __init__(
        self,
        worker_id: str,
        *,
        width: int = DEFAULT_DISPLAY_WIDTH,
        height: int = DEFAULT_DISPLAY_HEIGHT,
        storage_state: dict[str, Any] | None = None,
        confine_origins: list[str] | None = None,
        timezone_id: str | None = None,
        mask_protected: bool = False,
    ) -> None:
        self.worker_id = worker_id
        self.width = width
        self.height = height
        self.device_pixel_ratio: float = 1.0
        self.scroll_x: float = 0.0
        self.scroll_y: float = 0.0
        self.closed = False
        self.remote_url: str | None = None
        self.url: str | None = None
        self.title = "Blank"
        self.timezone_id = timezone_id
        self.actions: list[dict[str, Any]] = []
        # Fixture UCP profiles keyed by well-known URL ("{origin}/.well-known/ucp"),
        # so tests can simulate a merchant advertising shopping support.
        self.ucp_documents: dict[str, Any] = {}
        self._ucp = UCPDetector(self._ucp_fetch)
        # Cookie-jar test fixtures. ``storage_state`` is what an export returns (settable so a
        # test can simulate a login accumulating state); ``confine_origins`` mirrors a
        # jar-loaded context's navigation confinement; ``present_selectors`` are the selectors
        # querySelector "finds" (drives probe classification); ``redirect_map`` simulates an
        # expired session bouncing to a login origin.
        self.storage_state: dict[str, Any] = (
            storage_state if storage_state is not None else {"cookies": [], "origins": []}
        )
        self.confine_origins = [o for o in (confine_origins or [])]
        self._confinement_active = True
        self.present_selectors: set[str] = set()
        # Selectors whose evaluation "fails" (malformed/transient) -> selector_present returns None.
        self.error_selectors: set[str] = set()
        self.redirect_map: dict[str, str] = {}
        # URLs that simulate an in-scope network failure (DNS/TLS/connection outage) on navigate.
        self.nav_error_urls: set[str] = set()
        self.last_blocked: dict[str, Any] | None = None
        # Ref identity, mirrored from the real walker at fake scale: the single listed node keeps
        # its ref for as long as the fake document is unchanged, fresh numbers come from the
        # caller's counter, and no number is ever issued twice by this worker.
        self._ref: str | None = None
        self._highest_ref = 0
        # Autofill fixtures. Each entry describes one control the fake "page" holds:
        # {"ref", "kind" (the kind it can take), "input_type", "autocomplete", "iframe",
        #  "visible", "name"}. ``filled`` records what a fill placed, so a test can assert both
        # that the value reached the control AND that it appears in nothing the API returned.
        self.autofill_fields: list[dict[str, Any]] = []
        self.filled: list[dict[str, str]] = []
        # Masking (protected_refs) and field identity (filled_kinds) are tracked separately, as
        # they are in the page: a username fill must not make a control look like a password field.
        self.protected_refs: set[str] = set()
        self.filled_kinds: dict[str, str] = {}
        self.mask_protected = mask_protected
        self._autofill_nonce: str | None = None
        self._autofill_targets: list[dict[str, Any]] = []
        self.payment_fields: list[dict[str, Any]] = []
        self.payment_filled: list[dict[str, Any]] = []
        self._payment_nonce: str | None = None
        self.on_payment_fill: Callable[[dict[str, Any]], None] | None = None
        # WebMCP test fixtures: ``webmcp_tools`` are sanitized and returned on snapshot;
        # ``webmcp_handler`` handles ``webmcp_call(tool_name, arguments)``.
        self.webmcp_tools: list[dict[str, Any]] = []
        self.webmcp_handler: Callable[[str, dict[str, Any]], Any] | None = None
        # Download fixtures and per-session download store.
        self._downloads = SessionDownloadStore(worker_id)
        self.click_downloads: list[dict[str, Any]] = []
        self.url_downloads: dict[str, dict[str, Any]] = {}

    def set_download_callback(self, callback: DownloadChangeCallback | None) -> None:
        self._downloads.set_on_change(callback)

    def list_downloads(self) -> list[DownloadInfo]:
        return self._downloads.list_downloads()

    def get_download(self, download_id: str) -> DownloadInfo:
        return self._downloads.get_download(download_id)

    def get_download_wait_handle(self, download_id: str) -> tuple[DownloadInfo, asyncio.Event]:
        return self._downloads.get_wait_handle(download_id)

    def open_download_content(self, download_id: str) -> tuple[DownloadInfo, BinaryIO]:
        return self._downloads.open_content(download_id)

    def delete_download(self, download_id: str) -> DownloadInfo:
        return self._downloads.delete(download_id)

    async def clear_downloads(self) -> None:
        await self._downloads.clear()

    def register_download(
        self,
        suggested_filename: str,
        content: bytes | str | None,
        *,
        url: str | None = None,
        mime_type: str | None = None,
        state: DownloadState = "completed",
        error: str | None = None,
    ) -> DownloadInfo:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        return self._downloads.register_bytes(
            suggested_filename,
            raw,
            url=url or self.url,
            mime_type=mime_type,
            state=state,
            error=error,
        )

    def complete_download(
        self,
        download_id: str,
        content: bytes | str | None = None,
        *,
        mime_type: str | None = None,
        error: str | None = None,
    ) -> DownloadInfo:
        raw = content.encode("utf-8") if isinstance(content, str) else content
        return self._downloads.complete_registered(download_id, raw, mime_type=mime_type, error=error)

    def _trigger_fake_download(self, spec: dict[str, Any], *, default_url: str | None = None) -> DownloadInfo:
        dl_url = spec.get("url") or default_url or self.url
        if self.confine_origins and self._confinement_active:
            dl_origin = download_source_origin(dl_url)
            if dl_origin is not None and dl_origin not in set(self.confine_origins):
                return self._downloads.register_bytes(
                    str(spec.get("filename", "download")),
                    None,
                    url=dl_url,
                    state="failed",
                    error="off-scope download blocked",
                )
        raw_content = spec.get("content", b"")
        content = raw_content.encode("utf-8") if isinstance(raw_content, str) else raw_content
        return self._downloads.register_bytes(
            str(spec.get("filename", "download")),
            content,
            url=dl_url,
            mime_type=spec.get("mime_type"),
            state=spec.get("state", "completed"),
            error=spec.get("error"),
        )

    async def _ucp_fetch(self, url: str) -> Any:
        return self.ucp_documents.get(url)

    async def start(self) -> None:
        return None

    async def export_storage_state(self, max_bytes: int, *, cookies_only: bool = False) -> dict[str, Any]:
        state = (
            {"cookies": self.storage_state.get("cookies", []), "origins": []} if cookies_only else self.storage_state
        )
        if len(json.dumps(state).encode("utf-8")) > max_bytes:
            raise StorageTooLarge(f"storage_state exceeds {max_bytes} bytes")
        return state

    async def selector_present(self, selector: str) -> bool | None:
        if selector in self.error_selectors:
            return None
        return selector in self.present_selectors

    def set_confinement_active(self, enabled: bool) -> None:
        self._confinement_active = enabled

    def set_confine_origins(self, origins: list[str]) -> None:
        self.confine_origins = [o for o in origins]

    async def evict_off_scope_page(self) -> None:
        if self._off_scope(self.url or ""):
            self.url = "about:blank"
            self.title = "Blank"

    def _off_scope(self, url: str) -> bool:
        if not self.confine_origins or not self._confinement_active:
            return False
        return origin_of(url) not in set(self.confine_origins)

    def _current_ref(self) -> str | None:
        """The ref the fake's current document carries, or None when it has not been snapshotted.

        Every successful navigation, a same-URL reload included, replaces the document and drops it."""
        return self._ref

    def _issue_ref(self, next_ref: int) -> str:
        """The ref for the fake's single node: reused while the document is unchanged, otherwise a
        fresh number at or above the caller's counter and above anything this worker has issued."""
        if self._ref is not None:
            return self._ref
        number = max(next_ref, self._highest_ref + 1)
        self._highest_ref = number
        self._ref = f"e{number}"
        return self._ref

    async def command(self, request: AgentCommandRequest) -> dict[str, Any]:
        if self.closed:
            raise RuntimeError("worker is closed")
        before_downloads = self._downloads.snapshot_states()
        result = await self._dispatch_fake_command(request)
        if request.type == "snapshot":
            downloads = self._downloads.list_downloads()
            if downloads:
                result["downloads"] = [d.model_dump(mode="json") for d in downloads]
        else:
            changed = await self._downloads.settle_in_progress(before_downloads, timeout_seconds=0.0)
            if changed:
                result["downloads"] = [d.model_dump(mode="json") for d in changed]
        return result

    async def _dispatch_fake_command(self, request: AgentCommandRequest) -> dict[str, Any]:
        if request.type == "navigate":
            url = str(request.args["url"])
            if url in self.nav_error_urls:
                # An in-scope network failure (transient outage), distinct from an off-scope block.
                return {
                    "error": True,
                    "reason": "navigation failed",
                    "url": redact_url(self.url)[0] if self.url else None,
                }
            # A configured redirect models an expired session bouncing to login/IdP.
            target = self.redirect_map.get(url, url)
            if self._off_scope(target):
                # Confinement aborts the off-scope document request pre-request; surface it as
                # a structured block rather than following it.
                self.last_blocked = {
                    "blocked": True,
                    "reason": "off-scope navigation blocked",
                    "target_origin": origin_of(target),
                }
                return {
                    "blocked": True,
                    "reason": "off-scope navigation blocked",
                    "url": redact_url(self.url)[0] if self.url else None,
                    "target_origin": origin_of(target),
                }
            if target in self.url_downloads:
                self._trigger_fake_download(self.url_downloads[target], default_url=target)
                return {
                    "accepted": True,
                    "download_started": True,
                    "url": redact_url(self.url)[0] if self.url else None,
                    "title": self.title,
                }
            self.url = target
            self.title = f"Fixture page at {redact_url(target)[1] or target}"
            self._ref = None
            # A new document takes the autofill/payment nonces with it, exactly as the real one does.
            self._autofill_nonce = None
            self._payment_nonce = None
            return {"url": redact_url(target)[0], "title": self.title}
        if request.type in {"click", "hover", "type_text", "select", "press_key"}:
            raw_ref = request.args.get("ref") if request.type != "press_key" else None
            if raw_ref is not None:
                url = redact_url(self.url)[0] if self.url else None
                ref = str(raw_ref)
                if not _REF_PATTERN.fullmatch(ref):
                    return invalid_ref_result(ref, url)
                if ref != self._current_ref():
                    return stale_ref_result(ref, "missing", url, self.title)
            self.actions.append({"type": request.type, "args": request.args})
            if request.type == "click" and self.click_downloads:
                self._trigger_fake_download(self.click_downloads.pop(0))
            return {"accepted": True, "url": redact_url(self.url)[0] if self.url else None, "title": self.title}
        if request.type == "snapshot":
            next_ref = coerce_next_ref(request.args.get("next_ref"))
            ref = self._issue_ref(next_ref)
            result: dict[str, Any] = {
                "url": redact_url(self.url)[0] if self.url else "about:blank",
                "title": self.title,
                "forms": 0,
                "elements": 1,
                "next_ref": max(next_ref, int(ref[1:]) + 1),
                "roots": [{"ref": ref, "role": "document", "name": self.title}, *self._snapshot_fields()],
            }
            hint = await self._ucp.snapshot_hint(self.url)
            if hint is not None:
                result["ucp"] = hint
            webmcp_tools = sanitize_webmcp_tools(self.webmcp_tools, origin_of(self.url))
            if webmcp_tools:
                result["webmcp_tools"] = webmcp_tools
            return result
        if request.type == "screenshot":
            # 1x1 transparent PNG so callers exercising the bytes path get valid image data.
            png = base64.b64decode(
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
            )
            return {
                "mime_type": "image/png",
                "image_base64": base64.b64encode(png).decode("ascii"),
                "url": redact_url(self.url)[0] if self.url else None,
                "viewport_width": float(self.width),
                "viewport_height": float(self.height),
                "device_pixel_ratio": float(self.device_pixel_ratio),
                "scroll_x": float(self.scroll_x),
                "scroll_y": float(self.scroll_y),
            }
        if request.type == "current_page":
            return {"url": redact_url(self.url)[0] if self.url else None, "title": self.title}
        if request.type == "extract":
            return {
                "url": redact_url(self.url)[0] if self.url else None,
                "html": f"<html><body><h1>{self.title}</h1></body></html>",
            }
        if request.type == "exec":
            return {"result": self.title, "url": redact_url(self.url)[0] if self.url else None}
        if request.type == "wait":
            return {"accepted": True, "url": redact_url(self.url)[0] if self.url else None, "title": self.title}
        if request.type in {
            "mouse_click",
            "mouse_move",
            "mouse_down",
            "mouse_up",
            "mouse_wheel",
            "keyboard_type",
            "keyboard_press",
        }:
            self.actions.append({"type": request.type, "args": request.args})
            if request.type == "mouse_click" and self.click_downloads:
                self._trigger_fake_download(self.click_downloads.pop(0))
            return {"accepted": True, "url": redact_url(self.url)[0] if self.url else None}
        if request.type == "navigate_back":
            return {"accepted": True, "url": redact_url(self.url)[0] if self.url else None}
        if request.type == "navigate_forward":
            return {"accepted": True, "url": redact_url(self.url)[0] if self.url else None}
        if request.type == "close_page":
            self.url = None
            self.title = "Blank"
            return {"closed": True, "url": None, "title": self.title}
        raise ValueError(f"unsupported command {request.type}")

    def _snapshot_fields(self) -> list[dict[str, Any]]:
        """The fake page's controls as the walker would list them: a protected control reports
        whether it holds a value, never the value."""
        nodes: list[dict[str, Any]] = []
        for field in self.autofill_fields:
            if field.get("iframe") or not field.get("visible", True):
                continue
            ref = str(field["ref"])
            node: dict[str, Any] = {
                "ref": ref,
                "role": "textbox",
                "name": field.get("name", ""),
                "tag": "input",
                "input_type": field.get("input_type", "text"),
            }
            value = next((entry["value"] for entry in self.filled if entry["ref"] == ref), None)
            if field.get("input_type") == "password" or ref in self.protected_refs:
                node["value_masked"] = True
                node["has_value"] = value is not None
            elif value is not None:
                node["value"] = value
            nodes.append(node)
        top_origin = origin_of(self.url)
        for field in self.payment_fields:
            frame_origin = origin_of(field.get("frame_origin")) if field.get("frame_origin") else top_origin
            if frame_origin != top_origin or not field.get("visible", True):
                continue
            raw_ref = field.get("ref")
            if not raw_ref:
                continue
            ref = str(raw_ref)
            tag = str(field.get("tag", "input")).lower()
            node = {
                "ref": ref,
                "role": "combobox" if tag == "select" else "textbox",
                "name": field.get("name", ""),
                "tag": tag,
            }
            if tag == "input":
                node["input_type"] = field.get("input_type", "text")
            value = next((entry["value"] for entry in self.filled if entry["ref"] == ref), None)
            if field.get("input_type") == "password" or ref in self.protected_refs:
                node["value_masked"] = True
                node["has_value"] = value is not None
            elif value is not None:
                node["value"] = value
            nodes.append(node)
        return nodes

    def _autofill_unfillable(self, field: dict[str, Any], kind: str) -> str | None:
        if not field.get("visible", True):
            return "no_eligible_field"
        ref = str(field["ref"])
        if kind == "password":
            if not self._is_password_field(field):
                return "no_eligible_field"
            if field.get("autocomplete") == "new-password":
                return "new_password_field"
            return None
        if self.filled_kinds.get(ref) == "password" or field.get("input_type") not in {"text", "email", "tel"}:
            return "no_eligible_field"
        return None

    def _is_password_field(self, field: dict[str, Any]) -> bool:
        return field.get("input_type") == "password" or self.filled_kinds.get(str(field["ref"])) == "password"

    async def autofill_prepare(self, fields: list[dict[str, Any]] | None, nonce: str) -> dict[str, Any]:
        origin = origin_of(self.url)
        by_ref = {str(f["ref"]): f for f in self.autofill_fields}
        fail = lambda reason: {"error": True, "reason": reason, "origin": origin, "url": self.url}  # noqa: E731
        chosen: list[tuple[dict[str, Any], str]] = []
        if fields and any(spec.get("ref") for spec in fields):
            for spec in fields:
                ref = spec.get("ref")
                if not ref:
                    return fail("no_eligible_field")
                field = by_ref.get(str(ref))
                if field is None:
                    return fail("stale_ref")
                if field.get("iframe"):
                    return fail("in_iframe")
                why = self._autofill_unfillable(field, str(spec["kind"]))
                if why:
                    return fail(why)
                chosen.append((field, str(spec["kind"])))
        else:
            main = [f for f in self.autofill_fields if not f.get("iframe") and f.get("visible", True)]
            passwords = [f for f in main if self._is_password_field(f) and f.get("autocomplete") != "new-password"]
            if len(passwords) > 1:
                return fail("ambiguous_fields")
            identifiers = [
                f
                for f in main
                if f.get("input_type") in {"text", "email", "tel"}
                and self.filled_kinds.get(str(f["ref"])) != "password"
            ]
            hinted = [f for f in identifiers if f.get("autocomplete") == "username"]
            identifier = hinted[0] if len(hinted) == 1 else (identifiers[0] if len(identifiers) == 1 else None)
            if len(passwords) == 1:
                if identifier is not None:
                    chosen.append((identifier, "username"))
                chosen.append((passwords[0], "password"))
            elif identifier is not None:
                chosen.append((identifier, "username"))
            else:
                framed = [f for f in self.autofill_fields if f.get("iframe") and f.get("input_type") == "password"]
                return fail("in_iframe" if framed else "no_eligible_field")
        if fields:
            wanted = {str(spec["kind"]) for spec in fields}
            chosen = [(field, kind) for field, kind in chosen if kind in wanted]
            if wanted - {kind for _, kind in chosen}:
                return fail("no_eligible_field")
        self._autofill_nonce = nonce
        self._autofill_targets = [
            {"slot": str(index), "ref": str(field["ref"]), "kind": kind} for index, (field, kind) in enumerate(chosen)
        ]
        return {"ok": True, "origin": origin, "url": self.url, "targets": list(self._autofill_targets)}

    async def autofill_fill(
        self, nonce: str, origin: str, targets: list[dict[str, Any]], values: dict[str, str]
    ) -> dict[str, Any]:
        if self._autofill_nonce != nonce or origin_of(self.url) != origin:
            return {"error": True, "reason": "target_invalidated"}
        filled: list[dict[str, Any]] = []
        for target in targets:
            value = values.get(str(target["kind"]))
            if value is None:
                continue
            ref = str(target["ref"])
            self.filled = [entry for entry in self.filled if entry["ref"] != ref]
            self.filled.append({"ref": ref, "kind": str(target["kind"]), "value": value})
            self.protected_refs.add(ref)
            self.filled_kinds[ref] = str(target["kind"])
            filled.append({"ref": ref, "kind": target["kind"]})
        return {"ok": True, "filled": filled}

    async def enable_readback_protection(self) -> None:
        self.mask_protected = True

    def _fake_payment_eligible(self, field: dict[str, Any], kind: str) -> bool:
        if not field.get("visible", True) or field.get("disabled", False) or field.get("readonly", False):
            return False
        tag = str(field.get("tag", "input")).lower()
        if tag == "select":
            return kind in _SELECT_ALLOWED_PAYMENT_KINDS
        if tag == "input":
            return str(field.get("input_type", "text")).lower() in {"text", "tel", "number", "password"}
        return False

    async def payment_prepare(
        self,
        expected_origin: str,
        fields: list[dict[str, Any]] | None,
        available_kinds: list[str],
        nonce: str,
    ) -> dict[str, Any]:
        actual_origin = origin_of(self.url)
        if actual_origin is None or not actual_origin.startswith("https://"):
            return {"error": True, "reason": "insecure_origin", "origin": actual_origin}
        if actual_origin != expected_origin:
            return {"error": True, "reason": "wrong_origin", "origin": actual_origin}

        trusted_entries: list[tuple[dict[str, Any], str]] = []
        untrusted_entries: list[tuple[dict[str, Any], str | None]] = []
        for field in self.payment_fields:
            raw_frame = field.get("frame_origin")
            frame_origin = origin_of(str(raw_frame)) if raw_frame is not None else actual_origin
            if is_trusted_payment_frame_origin(frame_origin, actual_origin):
                assert frame_origin is not None
                trusted_entries.append((field, frame_origin))
            else:
                untrusted_entries.append((field, frame_origin))

        chosen: list[dict[str, Any]] = []
        if fields is not None:
            for spec in fields:
                ref = str(spec["ref"])
                kind = str(spec["kind"])
                if not _REF_PATTERN.fullmatch(ref):
                    return {"error": True, "reason": "invalid_ref", "origin": actual_origin}
                matches = [(f, fo) for f, fo in trusted_entries if f.get("ref") == ref]
                if len(matches) > 1:
                    return {"error": True, "reason": "ambiguous_fields", "origin": actual_origin}
                if not matches:
                    if any(f.get("ref") == ref for f, _ in untrusted_entries):
                        return {"error": True, "reason": "untrusted_payment_frame", "origin": actual_origin}
                    return {"error": True, "reason": "invalid_ref", "origin": actual_origin}
                field, frame_origin = matches[0]
                if not self._fake_payment_eligible(field, kind):
                    return {"error": True, "reason": "no_eligible_field", "origin": actual_origin}
                chosen.append(
                    {
                        "ref": ref,
                        "kind": kind,
                        "frame_origin": frame_origin,
                        "tag": str(field.get("tag", "input")).lower(),
                        "placeholder": str(field.get("placeholder", "")),
                        "maxlength": field.get("maxlength"),
                        "options": field.get("options"),
                    }
                )
        else:
            trusted_candidates: list[dict[str, Any]] = []
            for field, frame_origin in trusted_entries:
                kind = field.get("kind")
                if not kind or not self._fake_payment_eligible(field, str(kind)):
                    continue
                trusted_candidates.append(
                    {
                        "ref": str(field["ref"]) if field.get("ref") is not None else None,
                        "kind": str(kind),
                        "tier": int(field.get("tier", 1 if field.get("autocomplete") else 2)),
                        "frame_origin": frame_origin,
                        "tag": str(field.get("tag", "input")).lower(),
                        "placeholder": str(field.get("placeholder", "")),
                        "maxlength": field.get("maxlength"),
                        "options": field.get("options"),
                    }
                )
            untrusted_kinds = {
                str(field["kind"])
                for field, _ in untrusted_entries
                if field.get("kind") and self._fake_payment_eligible(field, str(field["kind"]))
            }
            selected, reason = _resolve_payment_candidates(trusted_candidates, untrusted_kinds, available_kinds)
            if reason is not None or selected is None:
                return {"error": True, "reason": reason or "no_eligible_field", "origin": actual_origin}
            chosen = selected

        self._payment_nonce = nonce
        targets = [
            {
                "slot": str(idx),
                "ref": item["ref"],
                "kind": item["kind"],
                "frame_origin": item["frame_origin"],
                "tag": item["tag"],
                "placeholder": item["placeholder"],
                "maxlength": item["maxlength"],
                "options": item.get("options"),
            }
            for idx, item in enumerate(chosen)
        ]
        return {"ok": True, "origin": actual_origin, "targets": targets}

    async def payment_fill(
        self,
        nonce: str,
        expected_origin: str,
        targets: list[dict[str, Any]],
        values: dict[str, str],
        *,
        exp_month: int,
        exp_year: int,
    ) -> dict[str, Any]:
        if self._payment_nonce != nonce or origin_of(self.url) != expected_origin:
            return {"error": True, "reason": "target_invalidated"}
        filled: list[dict[str, Any]] = []
        for target in targets:
            if self.on_payment_fill is not None:
                self.on_payment_fill(target)
            if self._payment_nonce != nonce or origin_of(self.url) != expected_origin:
                return {"error": True, "reason": "target_invalidated", "filled": filled}
            kind = str(target["kind"])
            raw_value = values.get(kind)
            if raw_value is None:
                continue
            tag = str(target.get("tag", "input")).lower()
            if tag == "select":
                options = target.get("options")
                if isinstance(options, list) and options:
                    matched = _match_select_option(kind, options, raw_value, exp_month, exp_year)
                    if matched is None:
                        continue
                    final_value = matched
                else:
                    final_value = raw_value
            else:
                final_value = _format_payment_input_value(
                    kind,
                    raw_value,
                    str(target.get("placeholder", "")),
                    target.get("maxlength"),
                    exp_month,
                    exp_year,
                )
            ref = target.get("ref")
            if ref is not None:
                ref_str = str(ref)
                self.protected_refs.add(ref_str)
                self.filled = [entry for entry in self.filled if entry["ref"] != ref_str]
                self.filled.append({"ref": ref_str, "kind": kind, "value": final_value})
            entry = {
                "ref": str(ref) if ref is not None else None,
                "kind": kind,
                "frame_origin": str(target["frame_origin"]),
                "value": final_value,
            }
            self.payment_filled.append(entry)
            filled.append(
                {
                    "ref": entry["ref"],
                    "kind": kind,
                    "frame_origin": entry["frame_origin"],
                }
            )
        return {"ok": True, "filled": filled}

    async def webmcp_call(
        self, tool_name: str, arguments: dict[str, Any], *, expected_origin: str, timeout_seconds: float
    ) -> dict[str, Any]:
        from inspect import isawaitable

        if self.closed:
            raise RuntimeError("worker is closed")
        page_origin = origin_of(self.url)
        norm_expected = origin_of(expected_origin)
        if norm_expected is None or page_origin != norm_expected:
            return {
                "status": "refused",
                "tool_name": tool_name,
                "reason": "wrong_origin",
                "detail": f"current document origin ({page_origin}) does not match expected origin ({expected_origin})",
                "url": redact_url(self.url)[0] if self.url else None,
                "title": self.title,
            }
        tools = sanitize_webmcp_tools(self.webmcp_tools, page_origin)
        if not tools and self.webmcp_handler is None:
            return {
                "status": "error",
                "tool_name": tool_name,
                "reason": "unsupported",
                "detail": "document.modelContext is not available on this page",
                "url": redact_url(self.url)[0] if self.url else None,
                "title": self.title,
            }
        if not any(tool["name"] == tool_name for tool in tools):
            return {
                "status": "error",
                "tool_name": tool_name,
                "reason": "tool_not_found",
                "detail": "tool is not registered on the current document",
                "url": redact_url(self.url)[0] if self.url else None,
                "title": self.title,
            }
        url_before = self.url
        try:
            if self.webmcp_handler is not None:
                outcome = self.webmcp_handler(tool_name, arguments)
                if isawaitable(outcome):
                    outcome = await asyncio.wait_for(outcome, timeout=timeout_seconds)
            else:
                outcome = {"ok": True, "tool": tool_name, "arguments": arguments}
        except TimeoutError:
            return {
                "status": "timeout",
                "tool_name": tool_name,
                "reason": "timeout",
                "detail": f"WebMCP tool {tool_name!r} timed out after {timeout_seconds:.1f}s",
                "url": redact_url(self.url)[0] if self.url else None,
                "title": self.title,
            }
        except Exception as exc:
            return {
                "status": "error",
                "tool_name": tool_name,
                "reason": "tool_error",
                "detail": str(exc),
                "url": redact_url(self.url)[0] if self.url else None,
                "title": self.title,
            }
        if self.url and self.url != url_before and self._off_scope(self.url):
            blocked_origin = origin_of(self.url)
            self.url = url_before
            self.last_blocked = {
                "blocked": True,
                "reason": "off-scope navigation blocked",
                "target_origin": blocked_origin,
            }
            return {
                "status": "refused",
                "tool_name": tool_name,
                "reason": "off_scope_blocked",
                "detail": "tool navigation blocked by session origin confinement",
                "url": redact_url(self.url)[0] if self.url else None,
                "title": self.title,
                "target_origin": blocked_origin,
            }
        navigated = self.url != url_before
        if navigated:
            self._ref = None
            self._autofill_nonce = None
            self._payment_nonce = None
        bounded, truncated = bound_webmcp_result(outcome)
        return {
            "status": "ok",
            "tool_name": tool_name,
            "result": bounded,
            "truncated": truncated,
            "navigated": navigated,
            "url": redact_url(self.url)[0] if self.url else None,
            "title": self.title,
        }

    async def close(self) -> None:
        self.closed = True
        await self._downloads.cleanup()


# Persistent-profile deletion at session close: a just-exited Chromium (crashpad
# handler, SingletonLock) can still hold profile files for a moment on Linux, so
# removal is retried this many times with a short pause between attempts before
# the leftover dir is logged and left to the container's /tmp lifecycle.
_PROFILE_CLEANUP_ATTEMPTS = 3
_PROFILE_CLEANUP_RETRY_SECONDS = 1.0

# Headed window placement settle budget on macOS Aqua / X11 WMs before the first
# navigation runs, preventing initial-load window.outerWidth/outerHeight == 0.
_WINDOW_GEOMETRY_TIMEOUT_SECONDS = 2.0
_WINDOW_GEOMETRY_POLL_SECONDS = 0.02


class PlaywrightBrowserWorker:
    def __init__(
        self,
        worker_id: str,
        *,
        headed: bool = False,
        width: int = DEFAULT_DISPLAY_WIDTH,
        height: int = DEFAULT_DISPLAY_HEIGHT,
        storage_state: dict[str, Any] | None = None,
        confine_origins: list[str] | None = None,
        timezone_id: str | None = None,
        mask_protected: bool = False,
    ) -> None:
        self.worker_id = worker_id
        self.closed = False
        self._next_ref = 1
        self.action_timeout_ms: float = ACTION_TIMEOUT_MS
        self.launch_timeout_seconds: float = browser_launch_timeout_seconds()
        self.close_timeout_seconds: float = browser_close_timeout_seconds()
        self.command_timeout_seconds: float = browser_command_timeout_seconds()
        self.stealth = stealth_enabled()
        self.persistent = persistent_context_enabled()
        # A persistent context is a real profile on a real display: always headed.
        # (Without the noVNC stack the window opens on the host's own display.)
        self.headed = headed or self.persistent
        self._profile_dir: str | None = None
        self.width = width
        self.height = height
        self.timezone_id = timezone_id
        # Cookie-jar load/confinement. ``storage_state`` seeds the context at creation;
        # ``confine_origins`` (exact scheme+host+port) restricts every top-level document.
        self._storage_state = storage_state
        self.confine_origins = [o for o in (confine_origins or [])]
        # Confinement gates only *agent-driven* navigation; it is disabled while a human holds
        # the control token (a human re-login may bounce through an off-scope IdP/SSO origin).
        self._confinement_active = True
        # Authenticated-site read-back protection: screenshots mask every protected control.
        self.mask_protected = mask_protected
        self._payment_nonce: str | None = None
        self._payment_target_frames: dict[str, Any] = {}
        # Set by the route guard to the off-scope origin it aborted during the current navigation, so
        # a goto failure can tell an off-scope-redirect block from an in-scope network outage (both
        # can surface as net::ERR_FAILED). Reset before each navigate.
        self._nav_off_scope_block: str | None = None
        # Strong refs to fire-and-forget popup-close tasks so they are not GC'd mid-flight.
        self._popup_tasks: set[Any] = set()
        self._playwright = None
        self._browser = None
        self._context = None
        self._page = None
        self.remote_url: str | None = None
        self._display: LocalNovncDisplay | None = None
        self._ucp = UCPDetector(self._ucp_fetch)
        self._downloads = SessionDownloadStore(worker_id)
        self._download_listener_pages: set[int] = set()

    def set_download_callback(self, callback: DownloadChangeCallback | None) -> None:
        self._downloads.set_on_change(callback)

    def list_downloads(self) -> list[DownloadInfo]:
        return self._downloads.list_downloads()

    def get_download(self, download_id: str) -> DownloadInfo:
        return self._downloads.get_download(download_id)

    def get_download_wait_handle(self, download_id: str) -> tuple[DownloadInfo, asyncio.Event]:
        return self._downloads.get_wait_handle(download_id)

    def open_download_content(self, download_id: str) -> tuple[DownloadInfo, BinaryIO]:
        return self._downloads.open_content(download_id)

    def delete_download(self, download_id: str) -> DownloadInfo:
        return self._downloads.delete(download_id)

    async def clear_downloads(self) -> None:
        await self._downloads.clear()

    def _on_page_download(self, download: Any) -> None:
        blocked_reason: str | None = None
        if self.confine_origins and self._confinement_active:
            dl_origin = download_source_origin(getattr(download, "url", None))
            if dl_origin is not None and dl_origin not in set(self.confine_origins):
                blocked_reason = "off-scope download blocked"
        self._downloads.start_playwright_download(download, blocked_reason=blocked_reason)

    def _attach_download_listener(self, page: Any) -> None:
        if page is None:
            return
        page_key = id(page)
        if page_key in self._download_listener_pages:
            return
        on_fn = getattr(page, "on", None)
        if not callable(on_fn):
            return
        self._download_listener_pages.add(page_key)
        on_fn("download", self._on_page_download)
        on_fn("close", lambda *_args: self._download_listener_pages.discard(page_key))

    async def _ucp_fetch(self, url: str) -> Any:
        """Probe a UCP well-known document with a bounded, plain HTTPS GET.

        A read-only GET to the fixed ``/.well-known/ucp`` path using a throwaway
        ``httpx`` client, independent of the browser context: a merchant-controlled
        ``Set-Cookie`` on the response can never reach the live session/cart
        cookies. Redirects are disabled so an HTTPS profile cannot be downgraded to
        a plaintext ``http://`` response and still be parsed. The response is read
        under a total deadline and a body-size cap (so a huge or slow-trickle
        response cannot block the snapshot), parsed as JSON, and never rendered
        into the page; any failure yields ``None``.
        """

        async def probe() -> Any:
            async with (
                httpx.AsyncClient(timeout=_UCP_PROBE_TIMEOUT_S, follow_redirects=False) as client,
                client.stream("GET", url) as response,
            ):
                if response.status_code // 100 != 2:
                    return None
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > _UCP_PROBE_MAX_BYTES:
                        return None
            return json.loads(body)

        try:
            return await asyncio.wait_for(probe(), timeout=_UCP_PROBE_TIMEOUT_S)
        except Exception:
            return None

    async def start(self) -> None:
        if self.persistent and self._storage_state is not None:
            # A persistent context cannot be seeded with a jar's storage_state
            # (no storage_state kwarg on launch_persistent_context), and silently
            # dropping the IndexedDB half of a jar would under-report the load,
            # so a jar-loaded session fails closed instead.
            raise RuntimeUnavailable(
                "BROWSER_CONTEXT_PERSISTENT=1 cannot load a jar's storage_state into a "
                "persistent context; unset it for jar-loaded sessions"
            )
        try:
            from patchright.async_api import TimeoutError as PlaywrightTimeoutError
            from patchright.async_api import async_playwright

            env: dict[str, str | float | bool] = dict(os.environ)
            args = [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-blink-features=AutomationControlled",
                "--disable-infobars",
                "--enable-features=NetworkService,NetworkServiceInProcess",
                # Headed Linux on Xvfb in a GPU-less VM/container has no hardware
                # GPU: Chromium 137+ disables automatic SwiftShader fallback and
                # blocklists Mesa's software GL (llvmpipe), leaving WebGL
                # unavailable. --ignore-gpu-blocklist lets headed Xvfb sessions use
                # Mesa llvmpipe directly (avoiding the async GPU-channel teardown
                # and WebGL context loss that SwiftShader-only fallback triggers on
                # initial load), while --enable-unsafe-swiftshader backs headless
                # or Mesa-less hosts; neither overrides a real GPU when present.
                "--ignore-gpu-blocklist",
                "--enable-unsafe-swiftshader",
            ]
            # Stealth-only launch hardening: drop Playwright's --enable-automation
            # default (it drives the "controlled by automated software" infobar and a
            # distinct automation code path) and skip the first-run/default-browser
            # prompts a fresh profile would otherwise show.
            ignore_default_args = ["--enable-automation"] if self.stealth else None
            if self.stealth:
                args += ["--no-first-run", "--no-default-browser-check"]
            viewport_mode = remote_viewport_mode()
            if self.headed:
                display = LocalNovncDisplay(self.worker_id, width=self.width, height=self.height)
                # Assigned before start(): a start() failure after a subprocess was
                # spawned (Xvfb up, x11vnc/websockify failed) must still be reachable
                # by close() via self._display, or the started processes leak.
                # LocalNovncDisplay.close() is idempotent, so the fallback below can
                # close and discard it safely.
                self._display = display
                try:
                    if viewport_mode == "screencast":
                        display.start_xvfb_only()
                    else:
                        self.remote_url = display.start()
                except RuntimeUnavailable:
                    # A failed start can leave spawned processes behind; close()
                    # terminates them (a no-op when nothing was spawned).
                    display.close()
                    if viewport_mode == "novnc" or (not self.persistent and viewport_mode != "screencast"):
                        raise
                    # A host with its own display (e.g. a macOS machine) heads the
                    # browser on the local screen; CDP screencast streams the tab.
                    display = None
                self._display = display
                if display is not None:
                    env["DISPLAY"] = display.display
                # Size the window (Xvfb framebuffer or the local screen) so the
                # viewport follows the session form factor.
                args.append(f"--window-size={self.width},{self.height}")
                args.append("--window-position=0,0")
            async with asyncio.timeout(self.launch_timeout_seconds):
                self._playwright = await async_playwright().start()
                # BROWSER_CHROMIUM_PATH lets an operator pin a system/sidecar Chrome instead
                # of the revision bundled with patchright (also how tests can drive a
                # real browser when only a different revision is installed). Unset => bundled.
                executable_path = os.environ.get("BROWSER_CHROMIUM_PATH") or None
                # BROWSER_CHROMIUM_CHANNEL picks a branded channel ("chrome" for real
                # Google Chrome, installed via `patchright install chrome`; "chromium"
                # for the full bundled Chromium build with --headless=new). Unset => the
                # default build, which for headless is the (more detectable) headless shell.
                channel = os.environ.get("BROWSER_CHROMIUM_CHANNEL", "").strip() or None
                launch_timeout_ms = self.launch_timeout_seconds * 1000.0
                # The incognito browser is launched before the context kwargs are
                # assembled: the headless-UA demasking probe below reads the live
                # browser, so it must run once self._browser exists.
                incognito_browser: Any = None
                if not self.persistent:
                    incognito_browser = await self._playwright.chromium.launch(
                        headless=not self.headed,
                        channel=channel,
                        args=args,
                        ignore_default_args=ignore_default_args,
                        env=env,
                        executable_path=executable_path,
                        timeout=launch_timeout_ms,
                    )
                    self._browser = incognito_browser
                # Context kwargs shared by the persistent and incognito launch paths.
                # An explicit context (rather than browser.new_page) so a jar's storage_state
                # can be seeded at creation and exported back out with
                # context.storage_state(indexed_db=True).
                # (Built after the incognito launch above: the headless-UA demasking probe
                # reads the live browser, so it must run once self._browser exists.)
                context_kwargs: dict[str, Any] = {"accept_downloads": True}
                if self.persistent:
                    # The real-profile launch runs on a real display: the OS window IS the
                    # viewport (patchright's no-fingerprint-injection posture); the form
                    # factor is carried by --window-size above.
                    context_kwargs["no_viewport"] = True
                else:
                    context_kwargs["viewport"] = {"width": self.width, "height": self.height}
                if self.stealth and not self.headed:
                    # Match screen to the viewport so window.screen doesn't disagree with
                    # window.innerWidth/Height, a mismatch headless defaults can produce.
                    context_kwargs["screen"] = {"width": self.width, "height": self.height}
                    context_kwargs["device_scale_factor"] = 1
                # Leave the UA alone: the browser's own string always matches its real version
                # and its Client Hints, which a pinned override drifts away from. The one
                # exception is the headless build, whose native UA advertises "HeadlessChrome"
                # — a louder automation tell than any UA we could pin.
                demasked = await self._demasked_headless_user_agent()
                if demasked:
                    context_kwargs["user_agent"] = demasked
                # Apply the resolved IANA timezone so in-page new Date()/Intl report the
                # caller's local time. On the persistent real-profile path, pass timezone
                # and locale via process env (TZ) and CLI (--lang) rather than Playwright
                # context_kwargs: Playwright implements context timezone_id/locale via CDP
                # Emulation.setTimezoneOverride / setLocaleOverride on every attached
                # target (including cross-origin Turnstile OOPIFs), which Turnstile flags
                # as an automation signal (cf_chl_rc_ni / interactive escalation).
                locale = os.environ.get("BROWSER_LOCALE", "").strip() or "en-US"
                if self.persistent:
                    if self.timezone_id:
                        try:
                            ZoneInfo(self.timezone_id)
                        except (ZoneInfoNotFoundError, KeyError, ValueError) as exc:
                            raise RuntimeUnavailable(f"invalid timezone_id: {self.timezone_id}") from exc
                        env["TZ"] = self.timezone_id
                    if self.stealth:
                        args.append(f"--lang={locale}")
                else:
                    if self.timezone_id:
                        context_kwargs["timezone_id"] = self.timezone_id
                    if self.stealth:
                        # A stable, common locale beats Chromium's possibly-empty default
                        # (headless builds can report navigator.languages == []).
                        context_kwargs["locale"] = locale
                if self._storage_state is not None:
                    context_kwargs["storage_state"] = self._storage_state
                if self.confine_origins:
                    # A Service Worker can serve document/form requests that context.route() never
                    # sees, routing around the guard — so block SWs in confined contexts.
                    context_kwargs["service_workers"] = "block"
                if self.persistent:
                    # The real-profile launch: a per-session temp profile dir (removed in
                    # close(), with a bounded retry for the Linux teardown race where a
                    # just-exited Chromium still holds profile files) rather than an
                    # operator-configured durable one, so the mode changes no retention
                    # posture by itself.
                    self._profile_dir = tempfile.mkdtemp(prefix=f"{self.worker_id}_profile_")
                    self._context = await self._playwright.chromium.launch_persistent_context(
                        self._profile_dir,
                        channel=channel,
                        headless=False,
                        args=args,
                        ignore_default_args=ignore_default_args,
                        env=env,
                        executable_path=executable_path,
                        timeout=launch_timeout_ms,
                        **context_kwargs,
                    )
                    # The real-profile path injects no init script: a real profile on real
                    # Chrome already presents genuine plugins/chrome.webdriver surfaces, and
                    # patching correct surfaces is itself a fingerprint (patchright's
                    # "no fingerprint injection" best practice).
                    self._page = self._context.pages[0] if self._context.pages else await self._context.new_page()
                else:
                    self._context = await incognito_browser.new_context(**context_kwargs)
                    if self.stealth:
                        # The incognito build's plugin array is empty; synthesize the real
                        # Chrome plugin surfaces back on top of the base stealth patches.
                        await self._context.add_init_script(STEALTH_INIT_SCRIPT + "\n" + PLUGIN_SYNTHESIS_SCRIPT)
                    self._page = await self._context.new_page()
                if self.headed:
                    await self._await_headed_window_geometry(self._page)
                self._context.on("page", self._attach_download_listener)
                self._attach_download_listener(self._page)
                if self.confine_origins:
                    await self._install_confinement(self._context)
        except asyncio.CancelledError:
            try:
                await self.close()
            except Exception:
                pass
            raise
        except (TimeoutError, PlaywrightTimeoutError) as exc:
            await self.close()
            raise BrowserLaunchTimeoutError(
                f"browser launch timed out after {self.launch_timeout_seconds:.1f}s"
            ) from exc
        except Exception as exc:
            await self.close()
            raise RuntimeUnavailable(str(exc)) from exc

    async def _await_headed_window_geometry(self, page: Any) -> None:
        """Wait briefly for the OS window manager to commit non-zero outer window bounds.

        On macOS Aqua (``launch_persistent_context`` with ``no_viewport=True``), CDP
        attaches to the initial ``about:blank`` tab milliseconds before AppKit /
        WindowServer pushes the ``NSWindow`` frame to ``RenderWidgetHost``, so an
        immediate first navigation can observe ``window.outerWidth === 0`` or
        ``window.outerHeight === 0`` (a classic headless-browser signal). Polling on
        ``about:blank`` is bounded and best-effort so session startup never fails on
        unit-test page stubs or minimal window managers.
        """
        if not self.headed or page is None:
            return
        evaluate = getattr(page, "evaluate", None)
        if not callable(evaluate):
            return
        try:
            async with asyncio.timeout(_WINDOW_GEOMETRY_TIMEOUT_SECONDS):
                while True:
                    ready = await evaluate("window.outerWidth > 0 && window.outerHeight > 0")
                    if not isinstance(ready, bool) or ready:
                        return
                    await asyncio.sleep(_WINDOW_GEOMETRY_POLL_SECONDS)
        except Exception:
            return

    async def _demasked_headless_user_agent(self) -> str | None:
        """Return the browser's own UA with the ``HeadlessChrome`` token rewritten to ``Chrome``,
        or ``None`` when there is nothing to rewrite (headed builds, or a probe that failed).

        Read from the live browser rather than pinned to a literal, so the version and platform
        always track the Chromium actually running instead of drifting as the image is rebuilt.
        """
        if self.headed or self._browser is None:
            return None
        try:
            context = await self._browser.new_context()
            cancelled = False
            try:
                page = await context.new_page()
                user_agent = await page.evaluate("navigator.userAgent")
            except asyncio.CancelledError:
                cancelled = True
                raise
            finally:
                if not cancelled:
                    try:
                        async with asyncio.timeout(self.close_timeout_seconds):
                            await context.close()
                    except Exception:
                        pass
        except Exception:
            # A UA probe is a nicety; never fail session start over it.
            return None
        if not isinstance(user_agent, str) or _HEADLESS_UA_TOKEN not in user_agent:
            return None
        return user_agent.replace(_HEADLESS_UA_TOKEN, "Chrome")

    async def _install_confinement(self, context: Any) -> None:
        """Confine top-level *document* requests in every frame (main, child, popup) to the jar's
        exact origins via pre-request route interception, so an off-scope navigation/redirect is
        aborted before the document request is sent. Only document/navigation requests are
        blocked — page-JavaScript subresource egress (fetch/beacon/img to an off-scope host) is a
        deliberate, documented residual deferred to the egress-proxy/CSP layer (see the design's
        "does not do" section); it is bounded meanwhile by exec default-deny.

        The confinement set is read from ``self.confine_origins`` on every request (not snapshotted),
        so a jar-loaded session that refreshes its own jar to a NARROWER scope can tighten the live
        route guard via ``set_confine_origins`` — the running worker must not keep trusting origins
        the refreshed jar dropped."""

        async def route_handler(route: Any) -> None:
            if not self._confinement_active:
                await route.continue_()
                return
            request = route.request
            off_scope = origin_of(request.url) not in set(self.confine_origins)
            try:
                is_document = request.resource_type == "document"
                is_nav = request.is_navigation_request()
            except Exception:
                # Fail closed: if the request cannot be classified, block it when off-scope
                # rather than let a possibly-credentialed document navigation through.
                if off_scope:
                    self._nav_off_scope_block = origin_of(request.url)
                    await route.abort()
                    return
                await route.continue_()
                return
            if is_document and is_nav and off_scope:
                self._nav_off_scope_block = origin_of(request.url)
                await route.abort()
                return
            await route.continue_()

        await context.route("**/*", route_handler)

        def on_page(page: Any) -> None:
            # A popup / window.open / target=_blank new top-level document off-scope is closed,
            # not left as a hole around main-frame confinement.
            if not self._confinement_active:
                return
            try:
                if page.url and page.url != "about:blank" and origin_of(page.url) not in set(self.confine_origins):
                    task = asyncio.ensure_future(page.close())
                    self._popup_tasks.add(task)
                    task.add_done_callback(self._popup_tasks.discard)
            except Exception:
                pass

        context.on("page", on_page)

    def set_confinement_active(self, enabled: bool) -> None:
        self._confinement_active = enabled

    def set_confine_origins(self, origins: list[str]) -> None:
        # The installed route handler reads self.confine_origins per request, so updating it here
        # tightens (or updates) the live confinement without re-installing the route.
        self.confine_origins = [o for o in origins]

    async def evict_off_scope_page(self) -> None:
        """After a confinement narrowing, if the current top-level page is now off-scope, navigate it
        to about:blank — the route guard only gates future *navigations*, so a non-navigation command
        (snapshot/extract/click) could otherwise still observe and act on the dropped-scope document."""
        if not self._confinement_active or self._page is None or not self.confine_origins:
            return
        if origin_of(self._page.url) not in set(self.confine_origins):
            try:
                await self._page.goto("about:blank")
            except Exception:
                pass

    async def _apply_frame_protection(self, page: Any) -> None:
        from patchright.async_api import Error as PlaywrightError

        for frame in page.frames:
            try:
                await frame.evaluate(_PROTECTED_DRAG_JS, PROTECTED_SELECTOR)
                await frame.locator("input[type=password]").evaluate_all(
                    "elements => elements.forEach(el => el.setAttribute('data-fa-protected', 'true'))"
                )
            except PlaywrightError:
                if not frame.is_detached():
                    raise

    async def enable_readback_protection(self) -> None:
        self.mask_protected = True
        page = self._page
        if self.closed or page is None:
            return
        await self._apply_frame_protection(page)

    async def command(self, request: AgentCommandRequest) -> dict[str, Any]:
        if self.closed or self._page is None:
            raise RuntimeError("worker is closed")
        page = self._page
        from patchright.async_api import Error as PlaywrightError

        # Any action (a click on a link, Enter submitting a form, go_back to an off-scope page) can
        # trigger a navigation the route guard aborts. Reset the flag and, if such an abort escapes
        # a non-navigate action as a Playwright error, return a controlled block instead of a 500.
        self._nav_off_scope_block = None
        before_downloads = self._downloads.snapshot_states()
        try:
            async with asyncio.timeout(self.command_timeout_seconds):
                if self.mask_protected:
                    await self._apply_frame_protection(page)
                result = await self._dispatch_command(request, page)
        except TimeoutError as exc:
            logger.warning(
                "worker %s command %r exceeded %.1fs ceiling; treating browser as hung",
                self.worker_id,
                request.type,
                self.command_timeout_seconds,
            )
            raise WorkerHangError(
                f"browser command {request.type!r} timed out after {self.command_timeout_seconds:.1f}s"
            ) from exc
        except PlaywrightError:
            if self.confine_origins and self._nav_off_scope_block is not None:
                return {
                    "blocked": True,
                    "reason": "off-scope navigation blocked",
                    "url": redact_url(page.url)[0],
                    "target_origin": self._nav_off_scope_block,
                }
            raise
        if request.type == "snapshot":
            downloads = self._downloads.list_downloads()
            if downloads:
                result["downloads"] = [d.model_dump(mode="json") for d in downloads]
        else:
            changed = await self._downloads.settle_in_progress(before_downloads)
            if changed:
                result["downloads"] = [d.model_dump(mode="json") for d in changed]
        return result

    async def _resolve_action_target(self, request: AgentCommandRequest, page: Any) -> str | dict[str, Any]:
        """The selector a click/type_text/select should act on, or the error result to return instead.

        A ``ref`` is checked against the live page before Playwright is asked for anything, so a ref
        whose node a snapshot would no longer list fails immediately with a specific error rather
        than waiting out the actionability timeout. Without a ``ref`` the caller's raw ``selector``
        is used unchanged.
        """
        raw_ref = request.args.get("ref")
        if raw_ref is None:
            return str(request.args["selector"])
        ref = str(raw_ref)
        if not _REF_PATTERN.fullmatch(ref):
            return invalid_ref_result(ref, redact_url(page.url)[0])
        cause = await self._ref_ineligibility(page, ref)
        if cause is not None:
            return stale_ref_result(ref, cause, redact_url(page.url)[0], await self._safe_title(page))
        return f'[data-fa-ref="{ref}"]'

    async def _ref_ineligibility(self, page: Any, ref: str) -> str | None:
        """Why a snapshot taken now would not list ``ref``'s node, or None when it would.

        The predicate runs in the page and is the walker's own, so the two cannot drift. A document
        replaced under the check leaves nothing to act on, so an unrecoverable check reads as stale.
        """

        async def _check() -> dict[str, Any]:
            return cast(dict[str, Any], await page.evaluate(CHECK_REF_JS, ref))

        result = await self._with_navigation_recovery(page, _check, fallback=lambda: {"ok": False, "cause": "missing"})
        if result.get("ok"):
            return None
        return str(result.get("cause") or "missing")

    async def _perform_action(self, request: AgentCommandRequest, page: Any, target: str) -> dict[str, Any]:
        from patchright.async_api import TimeoutError as PlaywrightTimeoutError

        timeout = self.action_timeout_ms
        if request.type == "click":
            await self._human_pause(0.05, 0.2)
            if self.stealth:
                # A randomized mousedown->mouseup hold instead of the instant
                # synthetic click default.
                await page.locator(target).click(delay=random.uniform(30, 90), timeout=timeout)
            else:
                await page.locator(target).click(timeout=timeout)
            return await self._current_page_result({"accepted": True})
        if request.type == "hover":
            await self._human_pause(0.05, 0.2)
            await page.locator(target).hover(timeout=timeout)
            return await self._current_page_result({"accepted": True})
        if request.type == "type_text":
            locator = page.locator(target)
            text = str(request.args["text"])
            human_typing = self.stealth and len(text) <= 200
            if human_typing:
                # Only text-like controls take per-key delivery. Specialized
                # inputs (date/color/range/checkbox...) have value semantics that
                # literal keystrokes either mangle or miss entirely — keep fill()'s
                # serialized-value behavior for those.
                try:
                    human_typing = bool(
                        await locator.evaluate(
                            "(el) => el.isContentEditable || el.tagName === 'TEXTAREA' || "
                            "(el.tagName === 'INPUT' && ['text', 'search', 'url', 'tel', 'password', 'email', 'number']"
                            ".includes((el.type || '').toLowerCase()))",
                            timeout=timeout,
                        )
                    )
                except PlaywrightTimeoutError:
                    # Nothing matched the target: fill() would wait out the same timeout again.
                    raise
                except Exception:
                    # Target not resolvable to an element: fall back to fill().
                    human_typing = False
            if human_typing:
                # Human-ish entry for short fields: per-key delivery with a FRESH
                # jittered pause before every keystroke — a single constant delay
                # passed to press_sequentially would produce a perfectly regular
                # machine cadence. No synthetic mouse click — fill("")/
                # press_sequentially focus the control themselves, and a click
                # could fire onclick handlers (submit, navigate, clear dependent
                # fields) that plain typing never did. fill("") first so the
                # command keeps type_text's REPLACEMENT semantics —
                # press_sequentially alone inserts at the caret and would splice
                # new text into an autofilled/pre-filled value.
                await self._human_pause(0.05, 0.2)
                await locator.fill("", timeout=timeout)
                for char in text:
                    await locator.press_sequentially(char, timeout=timeout)
                    await asyncio.sleep(random.uniform(0.045, 0.11))
            else:
                await locator.fill(text, timeout=timeout)
            return await self._current_page_result({"accepted": True})
        if request.type == "select":
            await page.locator(target).select_option(str(request.args["value"]), timeout=timeout)
            return await self._current_page_result({"accepted": True})
        raise ValueError(f"not an element action: {request.type}")

    async def _human_pause(self, low: float, high: float) -> None:
        """Small randomized settle delay so consecutive agent commands don't land
        with machine-regular (or zero) spacing. No-op when stealth is off."""
        if self.stealth:
            await asyncio.sleep(random.uniform(low, high))

    async def _dispatch_command(self, request: AgentCommandRequest, page: Any) -> dict[str, Any]:
        if request.type == "navigate":
            from patchright.async_api import Error as PlaywrightError

            url = str(request.args["url"])
            if self.confine_origins and self._confinement_active and origin_of(url) not in set(self.confine_origins):
                # Fail fast before issuing a request the route guard would abort anyway.
                return {
                    "blocked": True,
                    "reason": "off-scope navigation blocked",
                    "url": redact_url(page.url)[0],
                    "target_origin": origin_of(url),
                }
            self._nav_off_scope_block = None
            before_download_count = len(self._downloads.list_downloads())
            try:
                await page.goto(url, wait_until="domcontentloaded")
            except PlaywrightError as exc:
                msg = str(exc).lower()
                if "download is starting" in msg:
                    await self._downloads.wait_for_new_download(before_download_count, timeout_seconds=1.0)
                    return {
                        "accepted": True,
                        "download_started": True,
                        "url": redact_url(page.url)[0],
                        "title": await self._safe_title(page),
                    }
                # Classify by what the ROUTE GUARD actually did, not by the (generic) net:: code: an
                # aborted off-scope redirect (an expired session bouncing to an IdP/login origin) sets
                # _nav_off_scope_block, and only then is it a block. A bare net::ERR_FAILED to an
                # in-scope target with no off-scope abort is an ordinary outage.
                if self.confine_origins and self._nav_off_scope_block is not None:
                    return {
                        "blocked": True,
                        "reason": "off-scope navigation blocked",
                        "url": redact_url(page.url)[0],
                        "target_origin": self._nav_off_scope_block,
                    }
                # A net:: error to an in-scope target (DNS/TLS/connection/timeout/ERR_FAILED) is an
                # ordinary outage, NOT an off-scope block or a login-state signal — surface it as a
                # navigation error so a probe classifies it "error", not "stale".
                if "net::err_" in msg:
                    return {"error": True, "reason": "navigation failed", "url": redact_url(page.url)[0]}
                raise
            await self._human_pause(0.2, 0.7)
            # The settling interval is exactly when a confined page schedules an
            # off-scope redirect (expired sessions bounce after DOMContentLoaded):
            # goto() may have returned first, the route guard aborts the redirect
            # during the pause and sets the flag, and no exception crosses the try
            # above. Recheck, or a freshness probe could read retained authenticated-
            # looking DOM and classify a stale jar as fresh.
            if self.confine_origins and self._nav_off_scope_block is not None:
                return {
                    "blocked": True,
                    "reason": "off-scope navigation blocked",
                    "url": redact_url(page.url)[0],
                    "target_origin": self._nav_off_scope_block,
                }
            title = await self._safe_title(page)
            return {"url": redact_url(page.url)[0], "title": title}
        if request.type in {"click", "hover", "type_text", "select"}:
            from patchright.async_api import TimeoutError as PlaywrightTimeoutError

            target = await self._resolve_action_target(request, page)
            if isinstance(target, dict):
                return target
            try:
                return await self._perform_action(request, page, target)
            except PlaywrightTimeoutError as exc:
                # An off-scope navigation the route guard aborted is reported by command() itself.
                if self.confine_origins and self._nav_off_scope_block is not None:
                    raise
                return action_timeout_result(
                    request.type, exc, self.action_timeout_ms, redact_url(page.url)[0], await self._safe_title(page)
                )
        if request.type == "press_key":
            await page.keyboard.press(str(request.args["key"]))
            return await self._current_page_result({"accepted": True})
        if request.type == "snapshot":
            next_ref = coerce_next_ref(request.args.get("next_ref"))

            async def _walk() -> dict[str, Any]:
                return await self._snapshot_document(page, next_ref)

            async def _degraded_snapshot() -> dict[str, Any]:
                # The walker could not complete because the document it was
                # reading was replaced mid-evaluate. Return a well-formed but
                # empty snapshot (marked "partial") instead of raising: the
                # agent-command endpoint would otherwise 500 while holding the
                # session lock, and clients would keep acting on refs captured
                # before the navigation.
                return {
                    "url": redact_url(page.url)[0],
                    "title": await self._safe_title(page),
                    "forms": 0,
                    "elements": 0,
                    "next_ref": next_ref,
                    "roots": [],
                    "partial": True,
                }

            result = await self._with_navigation_recovery(page, _walk, fallback=_degraded_snapshot)
            raw_url = result.get("url", "") or page.url
            result["url"] = redact_url(raw_url)[0]
            hint = await self._ucp.snapshot_hint(raw_url)
            if hint is not None:
                result["ucp"] = hint
            if not result.get("partial"):
                webmcp_tools = await self._list_webmcp_tools(page, raw_url)
                if webmcp_tools:
                    result["webmcp_tools"] = webmcp_tools
            return result
        if request.type == "screenshot":
            url_before = page.url
            geom_before = await self._safe_viewport_geometry(page)
            if self.mask_protected:
                # A revealed ("show password") field is a picture of the secret, so the pixels
                # are masked at the capture itself rather than after the fact.
                png = await page.screenshot(
                    type="png", full_page=False, mask=[frame.locator(PROTECTED_SELECTOR) for frame in page.frames]
                )
            else:
                png = await page.screenshot(type="png", full_page=False)
            url_after = page.url
            geom_after = await self._safe_viewport_geometry(page)
            # Only attach viewport geometry when the page URL, viewport size, DPR, and scroll
            # stayed stable across the screenshot capture; omit it on mid-capture drift rather
            # than pairing the PNG with a later viewport's coordinates.
            geometry = geom_after if url_before == url_after and geom_before == geom_after else {}
            return {
                "mime_type": "image/png",
                "image_base64": base64.b64encode(png).decode("ascii"),
                "url": redact_url(url_after)[0],
                **geometry,
            }
        if request.type == "extract":
            selector = request.args.get("selector")
            if selector:
                html = await page.locator(str(selector)).inner_html()
            else:
                html = await page.content()
            return {"url": redact_url(page.url)[0], "html": html, "selector": selector}
        if request.type == "exec":
            from patchright.async_api import Error as PlaywrightError

            try:
                result = await page.evaluate(_wrap_exec_code(str(request.args.get("code", ""))))
            except PlaywrightError as exc:
                return {"error": str(exc), "url": redact_url(page.url)[0]}
            return {"result": result, "url": redact_url(page.url)[0]}
        if request.type == "wait":
            from patchright.async_api import TimeoutError as PlaywrightTimeoutError

            selector = request.args.get("selector")
            timeout_ms = float(request.args.get("timeout_ms", 5000))
            raw_state = str(request.args.get("state", "domcontentloaded"))
            state: Literal["domcontentloaded", "load", "networkidle"]
            if raw_state == "load":
                state = "load"
            elif raw_state == "networkidle":
                state = "networkidle"
            else:
                state = "domcontentloaded"
            try:
                if selector:
                    await page.wait_for_selector(str(selector), timeout=timeout_ms)
                else:
                    await page.wait_for_load_state(state, timeout=timeout_ms)
            except PlaywrightTimeoutError as exc:
                return {"error": str(exc), "url": redact_url(page.url)[0], "title": await self._safe_title(page)}
            return {"accepted": True, "url": redact_url(page.url)[0], "title": await self._safe_title(page)}
        if request.type == "current_page":
            return {"url": redact_url(page.url)[0], "title": await self._safe_title(page)}
        if request.type == "mouse_click":
            await self._human_pause(0.05, 0.2)
            if self.stealth:
                await page.mouse.click(float(request.args["x"]), float(request.args["y"]), delay=random.uniform(30, 90))
            else:
                await page.mouse.click(float(request.args["x"]), float(request.args["y"]))
            return await self._current_page_result({"accepted": True})
        if request.type == "mouse_move":
            await page.mouse.move(float(request.args["x"]), float(request.args["y"]))
            return {"accepted": True, "url": redact_url(page.url)[0]}
        if request.type == "mouse_down":
            await page.mouse.down()
            return {"accepted": True, "url": redact_url(page.url)[0]}
        if request.type == "mouse_up":
            await page.mouse.up()
            return {"accepted": True, "url": redact_url(page.url)[0]}
        if request.type == "mouse_wheel":
            await page.mouse.wheel(float(request.args["delta_x"]), float(request.args["delta_y"]))
            return {"accepted": True, "url": redact_url(page.url)[0]}
        if request.type == "keyboard_type":
            text = str(request.args["text"])
            if self.stealth and len(text) <= 200:
                # Fresh jittered pause per key; a single constant delay would be a
                # perfectly regular (machine-recognizable) cadence.
                for char in text:
                    await page.keyboard.type(char)
                    await asyncio.sleep(random.uniform(0.045, 0.11))
            else:
                await page.keyboard.type(text)
            return {"accepted": True, "url": redact_url(page.url)[0]}
        if request.type == "keyboard_press":
            keys = request.args.get("keys", request.args.get("key"))
            await page.keyboard.press(str(keys))
            return await self._current_page_result({"accepted": True})
        if request.type == "navigate_back":
            await page.go_back()
            return await self._current_page_result({"accepted": True})
        if request.type == "navigate_forward":
            await page.go_forward()
            return await self._current_page_result({"accepted": True})
        if request.type == "close_page":
            assert self._context is not None
            replacement = await self._context.new_page()
            self._attach_download_listener(replacement)
            await page.close()
            self._page = replacement
            return {"closed": True, "url": None, "title": "Blank"}
        raise ValueError(f"unsupported command {request.type}")

    async def _snapshot_document(self, page: Any, next_ref: int = 1) -> dict[str, Any]:
        result = cast(dict[str, Any], await page.evaluate(SNAPSHOT_JS, max(next_ref, self._next_ref)))
        self._next_ref = max(self._next_ref, coerce_next_ref(result["next_ref"]))
        return result

    async def _list_webmcp_tools(self, page: Any, raw_url: str) -> list[dict[str, Any]]:
        """Read and sanitize same-origin WebMCP tools from ``document.modelContext``.

        Best-effort: returns ``[]`` if the browser or page does not expose WebMCP,
        or if navigation/timeout interrupts the probe, so ``snapshot`` never fails.
        """
        page_origin = origin_of(raw_url)
        if not is_webmcp_eligible_origin(page_origin):
            return []

        from patchright.async_api import Error as PlaywrightError

        try:
            async with asyncio.timeout(WEBMCP_LIST_TIMEOUT_SECONDS):
                raw = await page.evaluate(WEBMCP_LIST_JS)
        except (PlaywrightError, TimeoutError):
            return []
        return sanitize_webmcp_tools(raw, page_origin)

    async def webmcp_call(
        self, tool_name: str, arguments: dict[str, Any], *, expected_origin: str, timeout_seconds: float
    ) -> dict[str, Any]:
        """Invoke a same-origin WebMCP tool via ``document.modelContext.executeTool``."""
        from patchright.async_api import Error as PlaywrightError
        from patchright.async_api import TimeoutError as PlaywrightTimeoutError

        page = self._page
        if self.closed or page is None:
            raise RuntimeError("worker is closed")

        norm_expected = origin_of(expected_origin)
        current_origin = origin_of(page.url)
        if norm_expected is None or current_origin != norm_expected:
            return {
                "status": "refused",
                "tool_name": tool_name,
                "reason": "wrong_origin",
                "detail": f"current document origin ({current_origin}) does not match expected origin ({expected_origin})",
                "url": redact_url(page.url)[0],
                "title": await self._safe_title(page),
            }

        url_before = page.url
        self._nav_off_scope_block = None
        nav_seen = False
        nav_event = asyncio.Event()
        main_frame = getattr(page, "main_frame", None)

        def _on_frame_navigated(frame: Any) -> None:
            nonlocal nav_seen
            if main_frame is None or frame == main_frame:
                nav_seen = True
                nav_event.set()

        on_fn = getattr(page, "on", None)
        remove_fn = getattr(page, "remove_listener", None)
        listener_attached = False
        if callable(on_fn):
            on_fn("framenavigated", _on_frame_navigated)
            listener_attached = True

        try:
            try:
                raw_res = cast(
                    dict[str, Any],
                    await asyncio.wait_for(
                        page.evaluate(
                            WEBMCP_CALL_JS,
                            {
                                "toolName": tool_name,
                                "arguments": arguments,
                                "expectedOrigin": norm_expected,
                                "timeoutMs": int(timeout_seconds * 1000),
                            },
                        ),
                        # Retain a server-side backstop slightly past the in-page AbortSignal deadline
                        # so a wedged page or frozen renderer cannot hold the session lock forever.
                        timeout=timeout_seconds + 1.0,
                    ),
                )
            except TimeoutError:
                if self.confine_origins and self._nav_off_scope_block is not None:
                    return {
                        "status": "refused",
                        "tool_name": tool_name,
                        "reason": "off_scope_blocked",
                        "detail": "tool navigation blocked by session origin confinement",
                        "url": redact_url(page.url)[0],
                        "title": "",
                        "target_origin": self._nav_off_scope_block,
                    }
                return {
                    "status": "timeout",
                    "tool_name": tool_name,
                    "reason": "timeout",
                    "detail": f"WebMCP tool {tool_name!r} timed out after {timeout_seconds:.1f}s",
                    "url": redact_url(page.url)[0],
                    "title": "",
                    "navigated": nav_seen or page.url != url_before,
                }
            except PlaywrightError as exc:
                if self.confine_origins and self._nav_off_scope_block is not None:
                    return {
                        "status": "refused",
                        "tool_name": tool_name,
                        "reason": "off_scope_blocked",
                        "detail": "tool navigation blocked by session origin confinement",
                        "url": redact_url(page.url)[0],
                        "title": await self._safe_title(page),
                        "target_origin": self._nav_off_scope_block,
                    }
                msg = str(exc).lower()
                if "context was destroyed" in msg or "cannot find context" in msg or "frame was detached" in msg:
                    if not nav_seen and page.url == url_before and listener_attached:
                        try:
                            await asyncio.wait_for(nav_event.wait(), timeout=2.0)
                        except TimeoutError:
                            pass
                    wait_load = getattr(page, "wait_for_load_state", None)
                    if callable(wait_load):
                        try:
                            await wait_load("domcontentloaded", timeout=2000)
                        except (PlaywrightTimeoutError, PlaywrightError):
                            pass
                    if self.confine_origins and self._nav_off_scope_block is not None:
                        return {
                            "status": "refused",
                            "tool_name": tool_name,
                            "reason": "off_scope_blocked",
                            "detail": "tool navigation blocked by session origin confinement",
                            "url": redact_url(page.url)[0],
                            "title": await self._safe_title(page),
                            "target_origin": self._nav_off_scope_block,
                        }
                    return {
                        "status": "navigated",
                        "tool_name": tool_name,
                        "navigated": True,
                        "url": redact_url(page.url)[0],
                        "title": await self._safe_title(page),
                        "detail": "tool execution triggered a page navigation",
                    }
                exc_text = str(exc)
                return {
                    "status": "error",
                    "tool_name": tool_name,
                    "reason": "tool_error",
                    "detail": (
                        exc_text
                        if len(exc_text) <= WEBMCP_MAX_DETAIL_CHARS
                        else exc_text[: WEBMCP_MAX_DETAIL_CHARS - 1] + "…"
                    ),
                    "url": redact_url(page.url)[0],
                    "title": await self._safe_title(page),
                }

            if not isinstance(raw_res, dict) or not raw_res.get("ok"):
                if self.confine_origins and self._nav_off_scope_block is not None:
                    return {
                        "status": "refused",
                        "tool_name": tool_name,
                        "reason": "off_scope_blocked",
                        "detail": "tool navigation blocked by session origin confinement",
                        "url": redact_url(page.url)[0],
                        "title": await self._safe_title(page),
                        "target_origin": self._nav_off_scope_block,
                    }
                reason = str(raw_res.get("reason") or "tool_error") if isinstance(raw_res, dict) else "tool_error"
                if reason not in {"unsupported", "tool_not_found", "tool_error", "timeout", "wrong_origin"}:
                    reason = "tool_error"
                detail_raw = (
                    str(raw_res.get("detail") or "WebMCP tool call failed")
                    if isinstance(raw_res, dict)
                    else "WebMCP tool call failed"
                )
                detail = (
                    detail_raw
                    if len(detail_raw) <= WEBMCP_MAX_DETAIL_CHARS
                    else detail_raw[: WEBMCP_MAX_DETAIL_CHARS - 1] + "…"
                )
                return {
                    "status": "timeout" if reason == "timeout" else "refused" if reason == "wrong_origin" else "error",
                    "tool_name": tool_name,
                    "reason": reason,
                    "detail": detail,
                    "url": redact_url(page.url)[0],
                    "title": await self._safe_title(page),
                    "navigated": nav_seen or page.url != url_before,
                }

            # Tools such as Shopify's browse_store(navigate=true) resolve their Promise and
            # schedule navigation asynchronously right after returning; wait briefly while the
            # navigation listener is still attached so a post-return navigation or confined-origin
            # abort is observed before returning.
            if not nav_seen and page.url == url_before:
                try:
                    await asyncio.wait_for(nav_event.wait(), timeout=0.35)
                except TimeoutError:
                    pass
            if nav_seen or page.url != url_before:
                wait_load = getattr(page, "wait_for_load_state", None)
                if callable(wait_load):
                    try:
                        await wait_load("domcontentloaded", timeout=2000)
                    except (PlaywrightTimeoutError, PlaywrightError):
                        pass

            if self.confine_origins and self._nav_off_scope_block is not None:
                return {
                    "status": "refused",
                    "tool_name": tool_name,
                    "reason": "off_scope_blocked",
                    "detail": "tool navigation blocked by session origin confinement",
                    "url": redact_url(page.url)[0],
                    "title": await self._safe_title(page),
                    "target_origin": self._nav_off_scope_block,
                }

            bounded, py_truncated = bound_webmcp_result(raw_res.get("result"))
            return {
                "status": "ok",
                "tool_name": tool_name,
                "result": bounded,
                "truncated": bool(raw_res.get("truncated")) or py_truncated,
                "navigated": nav_seen or page.url != url_before,
                "url": redact_url(page.url)[0],
                "title": await self._safe_title(page),
            }
        finally:
            if listener_attached and callable(remove_fn):
                try:
                    remove_fn("framenavigated", _on_frame_navigated)
                except Exception:
                    pass

    async def autofill_prepare(self, fields: list[dict[str, Any]] | None, nonce: str) -> dict[str, Any]:
        """Choose the fill targets on the current main-frame document and pin it with ``nonce``.

        Main frame only: a target that exists solely in a child frame is reported ``in_iframe``
        rather than silently missed, because "not here" and "here but out of scope" are different
        answers to the agent."""
        from patchright.async_api import Error as PlaywrightError

        page = self._page
        if self.closed or page is None:
            raise RuntimeError("worker is closed")
        try:
            if not fields or not any(spec.get("ref") for spec in fields):
                await self._snapshot_document(page)
            result = cast(dict[str, Any], await page.evaluate(AUTOFILL_PREPARE_JS, {"fields": fields, "nonce": nonce}))
        except PlaywrightError:
            # The document went away under the check; there is nothing left to bind to.
            return {"error": True, "reason": "target_invalidated"}
        if result.get("error") and str(result.get("reason")) in {"no_eligible_field", "stale_ref"}:
            ref = next((spec.get("ref") for spec in (fields or []) if spec.get("ref")), None)
            kinds = [str(spec["kind"]) for spec in fields] if fields else ["username", "password"]
            if await self._autofill_in_child_frame(page, ref, kinds):
                return {"error": True, "reason": "in_iframe", "origin": result.get("origin")}
        return result

    async def _autofill_in_child_frame(self, page: Any, ref: str | None, kinds: list[str]) -> bool:
        """Whether a child frame holds what the main frame did not. Read-only."""
        from patchright.async_api import Error as PlaywrightError

        for frame in page.frames:
            if frame == page.main_frame:
                continue
            try:
                if bool(await frame.evaluate(AUTOFILL_PROBE_JS, {"ref": ref, "kinds": kinds})):
                    return True
            except PlaywrightError:
                continue
        return False

    async def autofill_fill(
        self, nonce: str, origin: str, targets: list[dict[str, Any]], values: dict[str, str]
    ) -> dict[str, Any]:
        """Re-verify the pinned document and fill. Anything that moved is ``target_invalidated``.

        The values never pass through page script: ``locator.fill`` sets them, and each filled
        control is stamped protected before this returns, so the very next observation masks it."""
        from patchright.async_api import Error as PlaywrightError

        page = self._page
        if self.closed or page is None:
            raise RuntimeError("worker is closed")
        slots = [
            {"slot": str(target["slot"]), "kind": str(target["kind"]), "ref": target.get("ref")} for target in targets
        ]
        try:
            verified = cast(
                dict[str, Any],
                await page.evaluate(AUTOFILL_VERIFY_JS, {"nonce": nonce, "origin": origin, "slots": slots}),
            )
        except PlaywrightError:
            return {"error": True, "reason": "target_invalidated"}
        if not verified.get("ok"):
            return {"error": True, "reason": str(verified.get("reason") or "target_invalidated")}
        filled: list[dict[str, Any]] = []
        for target in targets:
            value = values.get(str(target["kind"]))
            if value is None:
                continue
            slot = str(target["slot"])
            locator = page.locator(f'[data-fa-autofill-target="{slot}"]')
            try:
                verified = cast(
                    dict[str, Any],
                    await page.evaluate(
                        AUTOFILL_VERIFY_JS,
                        {
                            "nonce": nonce,
                            "origin": origin,
                            "slots": [{"slot": slot, "kind": str(target["kind"]), "ref": target.get("ref")}],
                        },
                    ),
                )
                if not verified.get("ok"):
                    return {"error": True, "reason": "target_invalidated", "filled": filled}
                await page.evaluate(AUTOFILL_STAMP_JS, {"slot": slot, "kind": str(target["kind"])})
                await locator.fill(value)
            except PlaywrightError:
                # Stamp anyway where we can: a partially applied fill must still be masked.
                try:
                    await page.evaluate(AUTOFILL_STAMP_JS, {"slot": slot, "kind": str(target["kind"])})
                except PlaywrightError:
                    pass
                return {"error": True, "reason": "target_invalidated", "filled": filled}
            filled.append({"ref": target.get("ref"), "kind": target["kind"]})
        return {"ok": True, "filled": filled}

    @staticmethod
    def _frame_chain_trusted(frame: Any, main_frame: Any, top_origin: str) -> bool:
        """Verify ``frame`` and every ancestor up to ``main_frame`` carry trusted payment origins."""
        cur = frame
        while cur is not None and cur != main_frame:
            if cur.is_detached():
                return False
            if not is_trusted_payment_frame_origin(origin_of(cur.url), top_origin):
                return False
            cur = cur.parent_frame
        return cur == main_frame

    async def payment_prepare(
        self,
        expected_origin: str,
        fields: list[dict[str, Any]] | None,
        available_kinds: list[str],
        nonce: str,
    ) -> dict[str, Any]:
        """Resolve and pin payment targets across the main frame and allowlisted payment iframes."""
        from patchright.async_api import Error as PlaywrightError

        page = self._page
        if self.closed or page is None:
            raise RuntimeError("worker is closed")
        self._payment_nonce = None
        self._payment_target_frames.clear()

        main_frame = page.main_frame
        try:
            main_info = cast(
                dict[str, Any],
                await main_frame.evaluate("() => ({ origin: location.origin, href: location.href })"),
            )
        except PlaywrightError:
            return {"error": True, "reason": "target_invalidated"}

        actual_origin = origin_of(str(main_info.get("href") or "")) or origin_of(str(main_info.get("origin") or ""))
        if actual_origin is None or not actual_origin.startswith("https://"):
            return {"error": True, "reason": "insecure_origin", "origin": actual_origin}
        if actual_origin != expected_origin:
            return {"error": True, "reason": "wrong_origin", "origin": actual_origin}

        if fields is None:
            try:
                await self._snapshot_document(page)
            except PlaywrightError:
                return {"error": True, "reason": "target_invalidated", "origin": actual_origin}

        trusted_frames: list[tuple[Any, str]] = [(main_frame, actual_origin)]
        untrusted_frames: list[Any] = []
        for frame in page.frames:
            if frame == main_frame or frame.is_detached():
                continue
            url_origin = origin_of(frame.url)
            if url_origin is None or not self._frame_chain_trusted(frame, main_frame, actual_origin):
                untrusted_frames.append(frame)
                continue
            try:
                live_raw = await frame.evaluate("() => location.origin")
            except PlaywrightError:
                continue
            live_origin = origin_of(str(live_raw or ""))
            if (
                live_origin is not None
                and live_origin == url_origin
                and is_trusted_payment_frame_origin(live_origin, actual_origin)
            ):
                trusted_frames.append((frame, live_origin))
            else:
                untrusted_frames.append(frame)

        selected: list[dict[str, Any]] = []
        if fields is not None:
            for spec in fields:
                ref = str(spec["ref"])
                if not _REF_PATTERN.fullmatch(ref):
                    return {"error": True, "reason": "invalid_ref", "origin": actual_origin}
            per_ref: dict[str, list[dict[str, Any]]] = {str(spec["ref"]): [] for spec in fields}
            for frame, frame_origin in trusted_frames:
                try:
                    res = cast(
                        dict[str, Any],
                        await frame.evaluate(PAYMENT_RESOLVE_REFS_JS, {"fields": fields}),
                    )
                except PlaywrightError:
                    if frame == main_frame:
                        return {"error": True, "reason": "target_invalidated", "origin": actual_origin}
                    continue
                if origin_of(str(res.get("origin") or "")) != frame_origin:
                    return {"error": True, "reason": "target_invalidated", "origin": actual_origin}
                for item in cast(list[dict[str, Any]], res.get("resolved") or []):
                    item["frame"] = frame
                    item["frame_origin"] = frame_origin
                    per_ref[str(item["ref"])].append(item)

            missing_refs: list[str] = []
            for spec in fields:
                ref = str(spec["ref"])
                matches = per_ref.get(ref) or []
                if not matches:
                    missing_refs.append(ref)
                    continue
                if len(matches) > 1 or any(m.get("status") == "ambiguous" for m in matches):
                    return {"error": True, "reason": "ambiguous_fields", "origin": actual_origin}
                match = matches[0]
                status = str(match.get("status") or "")
                if status == "invalid_ref":
                    return {"error": True, "reason": "invalid_ref", "origin": actual_origin}
                if status != "ok":
                    return {"error": True, "reason": "no_eligible_field", "origin": actual_origin}
                selected.append(match)

            if missing_refs:
                for uframe in untrusted_frames:
                    if uframe.is_detached():
                        continue
                    try:
                        probe = cast(
                            dict[str, Any],
                            await uframe.evaluate(PAYMENT_PROBE_UNTRUSTED_JS, {"refs": missing_refs}),
                        )
                    except PlaywrightError:
                        continue
                    if probe.get("has_ref"):
                        return {"error": True, "reason": "untrusted_payment_frame", "origin": actual_origin}
                return {"error": True, "reason": "invalid_ref", "origin": actual_origin}
        else:
            trusted_candidates: list[dict[str, Any]] = []
            for frame, frame_origin in trusted_frames:
                try:
                    collected = cast(dict[str, Any], await frame.evaluate(PAYMENT_COLLECT_JS))
                except PlaywrightError:
                    if frame == main_frame:
                        return {"error": True, "reason": "target_invalidated", "origin": actual_origin}
                    continue
                if origin_of(str(collected.get("origin") or "")) != frame_origin:
                    return {"error": True, "reason": "target_invalidated", "origin": actual_origin}
                for cand in cast(list[dict[str, Any]], collected.get("candidates") or []):
                    cand["frame"] = frame
                    cand["frame_origin"] = frame_origin
                    trusted_candidates.append(cand)

            untrusted_kinds: set[str] = set()
            for uframe in untrusted_frames:
                if uframe.is_detached():
                    continue
                try:
                    probe = cast(
                        dict[str, Any],
                        await uframe.evaluate(PAYMENT_PROBE_UNTRUSTED_JS, {"refs": []}),
                    )
                except PlaywrightError:
                    continue
                for kind in cast(list[str], probe.get("kinds") or []):
                    untrusted_kinds.add(str(kind))

            resolved_candidates, refusal = _resolve_payment_candidates(
                trusted_candidates, untrusted_kinds, available_kinds
            )
            if refusal is not None or resolved_candidates is None:
                return {"error": True, "reason": refusal or "no_eligible_field", "origin": actual_origin}
            selected = resolved_candidates

        # Pin main frame (always) and every child frame carrying a selected target.
        pins_by_frame: dict[Any, list[dict[str, str]]] = {main_frame: []}
        frame_origin_by_frame: dict[Any, str] = {main_frame: actual_origin}
        targets: list[dict[str, Any]] = []
        target_frames: dict[str, Any] = {}
        for idx, item in enumerate(selected):
            slot = str(idx)
            frame = item["frame"]
            frame_origin = str(item["frame_origin"])
            pins_by_frame.setdefault(frame, []).append(
                {"cand": str(item["cand"]), "slot": slot, "kind": str(item["kind"])}
            )
            frame_origin_by_frame[frame] = frame_origin
            target_frames[slot] = frame
            targets.append(
                {
                    "slot": slot,
                    "ref": item.get("ref"),
                    "kind": str(item["kind"]),
                    "frame_origin": frame_origin,
                    "tag": str(item.get("tag") or "input"),
                    "placeholder": str(item.get("placeholder") or ""),
                    "maxlength": item.get("maxlength"),
                    "explicit": fields is not None,
                }
            )

        for frame, pins in pins_by_frame.items():
            try:
                pinned = cast(
                    dict[str, Any],
                    await frame.evaluate(
                        PAYMENT_PIN_FRAME_JS,
                        {
                            "nonce": nonce,
                            "expected_frame_origin": frame_origin_by_frame[frame],
                            "pins": pins,
                        },
                    ),
                )
            except PlaywrightError:
                return {"error": True, "reason": "target_invalidated", "origin": actual_origin}
            if not pinned.get("ok"):
                return {"error": True, "reason": "target_invalidated", "origin": actual_origin}

        # Clear any leftover candidate markers on trusted frames that had no selected targets.
        for frame, _ in trusted_frames:
            if frame not in pins_by_frame and not frame.is_detached():
                try:
                    await frame.evaluate(PAYMENT_CLEAR_TARGETS_JS)
                except PlaywrightError:
                    pass

        self._payment_nonce = nonce
        self._payment_target_frames = target_frames
        return {"ok": True, "origin": actual_origin, "targets": targets}

    async def payment_fill(
        self,
        nonce: str,
        expected_origin: str,
        targets: list[dict[str, Any]],
        values: dict[str, str],
        *,
        exp_month: int,
        exp_year: int,
    ) -> dict[str, Any]:
        """Re-verify top-level and frame nonces before stamping protected and filling each target."""
        from patchright.async_api import Error as PlaywrightError

        page = self._page
        if self.closed or page is None:
            raise RuntimeError("worker is closed")
        if self._payment_nonce != nonce:
            return {"error": True, "reason": "target_invalidated"}

        main_frame = page.main_frame
        touched_frames: set[Any] = {main_frame}
        filled: list[dict[str, Any]] = []
        try:
            main_check = cast(
                dict[str, Any],
                await main_frame.evaluate(PAYMENT_VERIFY_MAIN_JS, {"nonce": nonce, "expected_origin": expected_origin}),
            )
            if not main_check.get("ok"):
                return {"error": True, "reason": "target_invalidated"}

            for target in targets:
                slot = str(target["slot"])
                kind = str(target["kind"])
                frame_origin = str(target["frame_origin"])
                raw_value = values.get(kind)
                if raw_value is None:
                    continue
                frame = self._payment_target_frames.get(slot)
                if frame is None or frame.is_detached():
                    return {"error": True, "reason": "target_invalidated", "filled": filled}
                touched_frames.add(frame)

                try:
                    main_check = cast(
                        dict[str, Any],
                        await main_frame.evaluate(
                            PAYMENT_VERIFY_MAIN_JS, {"nonce": nonce, "expected_origin": expected_origin}
                        ),
                    )
                    if not main_check.get("ok"):
                        return {"error": True, "reason": "target_invalidated", "filled": filled}

                    target_check = cast(
                        dict[str, Any],
                        await frame.evaluate(
                            PAYMENT_VERIFY_TARGET_JS,
                            {
                                "nonce": nonce,
                                "frame_origin": frame_origin,
                                "slot": slot,
                                "kind": kind,
                                "ref": target.get("ref"),
                            },
                        ),
                    )
                    if not target_check.get("ok"):
                        return {"error": True, "reason": "target_invalidated", "filled": filled}

                    # Stamp data-fa-protected="true" BEFORE filling so even a partial fill or
                    # in-page input listener cannot observe an unprotected control.
                    await frame.evaluate(PAYMENT_STAMP_JS, {"slot": slot})
                    locator = frame.locator(f'[data-fa-payment-target="{slot}"]')

                    if str(target.get("tag") or "input").lower() == "select":
                        options = cast(
                            list[dict[str, str]],
                            await frame.evaluate(PAYMENT_SELECT_OPTIONS_JS, {"slot": slot}),
                        )
                        matched = _match_select_option(kind, options, raw_value, exp_month, exp_year)
                        if matched is None:
                            if target.get("explicit") or kind in _CORE_PAYMENT_CARD_KINDS:
                                return {"error": True, "reason": "no_eligible_field", "filled": filled}
                            continue
                        await locator.select_option(value=matched, timeout=self.action_timeout_ms)
                    else:
                        final_value = _format_payment_input_value(
                            kind,
                            raw_value,
                            str(target.get("placeholder") or ""),
                            target.get("maxlength"),
                            exp_month,
                            exp_year,
                        )
                        await locator.fill(final_value, timeout=self.action_timeout_ms)
                except PlaywrightError:
                    try:
                        await frame.evaluate(PAYMENT_STAMP_JS, {"slot": slot})
                    except PlaywrightError:
                        pass
                    return {"error": True, "reason": "target_invalidated", "filled": filled}

                filled.append({"ref": target.get("ref"), "kind": kind, "frame_origin": frame_origin})
            return {"ok": True, "filled": filled}
        except PlaywrightError:
            return {"error": True, "reason": "target_invalidated", "filled": filled}
        finally:
            self._payment_target_frames.clear()
            for frame in touched_frames:
                if not frame.is_detached():
                    try:
                        await frame.evaluate(PAYMENT_CLEAR_TARGETS_JS)
                    except PlaywrightError:
                        pass

    async def export_storage_state(self, max_bytes: int, *, cookies_only: bool = False) -> dict[str, Any]:
        """Export the context's storage_state (cookies + localStorage + IndexedDB).

        ``indexed_db=True`` is required — a bare storage_state() drops IndexedDB, silently
        producing jars that reload logged-out for the growing set of sites that keep their
        auth token there.

        ``cookies_only`` short-circuits to ``context.cookies()``: localStorage/IndexedDB are never
        read or materialized and no origins are returned. Cookies are not counted by
        ``navigator.storage.estimate()`` and a cookies_only jar discards client storage anyway, so a
        site with large client storage but small cookies must still be saveable without allocating it.

        Otherwise size is bounded twice: a **source-side** pre-check via ``navigator.storage.estimate()``
        rejects an origin whose client storage already exceeds the cap *before* the full state is
        materialized in the service (so a compromised in-scope page cannot force the oversized
        allocation), backed by a post-materialization check. A fully incremental export is the
        documented follow-up; the estimate covers the realistic IndexedDB-inflation DoS."""
        if self._context is None:
            raise RuntimeError("worker is closed")
        if cookies_only:
            # context.cookies() returns ONLY cookies — it never materializes localStorage/IndexedDB,
            # so a page with huge client storage cannot force an unbounded allocation on a save whose
            # result discards that storage anyway (storage_state() would read localStorage first).
            cookies = await self._context.cookies()
            state = {"cookies": list(cookies), "origins": []}
            if len(json.dumps(state).encode("utf-8")) > max_bytes:
                raise StorageTooLarge(f"storage_state exceeds {max_bytes} bytes")
            return state
        # Source-side bound: abort if ANY open page's origin already reports client-storage usage
        # over the cap, before the full (all-origin) state is materialized — storage_state below
        # serializes every origin in the context, not just the active page, so a single-page check
        # would miss an oversized IdP/other tab. Residual: an origin with persisted IndexedDB but no
        # open page is not measurable via navigator.storage.estimate() and is only caught by the
        # post-materialization check below; a per-origin/incremental export is the documented follow-up.
        for page in list(self._context.pages):
            try:
                usage = await page.evaluate(
                    "async () => { try { return (await navigator.storage.estimate()).usage || 0; }"
                    " catch (e) { return 0; } }"
                )
            except Exception:
                usage = 0
            if isinstance(usage, (int, float)) and usage > max_bytes:
                raise StorageTooLarge(f"origin client storage (~{int(usage)} bytes) exceeds {max_bytes} bytes")
        try:
            state = await self._context.storage_state(indexed_db=True)
        except TypeError:
            # Older Playwright without the indexed_db kwarg: fall back to cookies + localStorage.
            state = await self._context.storage_state()
        if len(json.dumps(state).encode("utf-8")) > max_bytes:
            raise StorageTooLarge(f"storage_state exceeds {max_bytes} bytes")
        # storage_state()'s return is typed as a Playwright-specific mapping across versions;
        # normalize to the plain dict the jar layer expects (copy, not alias).
        return dict(state)

    async def selector_present(self, selector: str) -> bool | None:
        """True/False if the selector is present/absent; None if it could not be evaluated (a
        malformed selector or a transient error after navigation). None must NOT be read as a real
        absence — that would let a malformed selector be accepted as a discriminating signal and then
        mark a valid login stale on every probe."""
        if self._page is None:
            raise RuntimeError("worker is closed")
        try:
            return await self._page.evaluate("(sel) => document.querySelector(sel) !== null", selector)
        except Exception:
            return None

    async def _current_page_result(self, result: dict[str, Any]) -> dict[str, Any]:
        if self._page is None:
            raise RuntimeError("worker is closed")
        from patchright.async_api import TimeoutError as PlaywrightTimeoutError

        try:
            await self._page.wait_for_load_state("domcontentloaded", timeout=1000)
        except PlaywrightTimeoutError:
            pass
        result["url"] = redact_url(self._page.url)[0]
        result["title"] = await self._safe_title(self._page)
        return result

    async def _with_navigation_recovery(
        self,
        page: Any,
        operation: Callable[[], Awaitable[Any]],
        *,
        fallback: Callable[[], Any] | None = None,
    ) -> Any:
        """Await an in-page ``operation`` without letting a navigation race fail the command.

        Several commands evaluate inside the page's JS execution context
        (``page.title()``, ``page.evaluate`` of the accessibility walker, …).
        A client-side redirect (meta refresh, ``location =`` in an inline
        script) that fires while the command runs destroys that context, so the
        call raises "Execution context was destroyed, most likely because of a
        navigation" — which otherwise bubbles up as an opaque HTTP 500 from the
        agent-command endpoint while the command holds the session lock. This
        is the shared recovery used by every such read: wait for the
        replacement document to settle and retry a bounded number of times,
        then fall back rather than failing the whole command.

        Only a navigation-induced context teardown is retried; any other
        Playwright failure is a real error worth surfacing.
        """
        from inspect import isawaitable

        from patchright.async_api import Error as PlaywrightError

        attempts = 3
        last_exc: Exception | None = None
        for attempt in range(attempts):
            try:
                return await operation()
            except PlaywrightError as exc:
                # Only a navigation-induced context teardown is retryable; any
                # other Playwright failure is a real error worth surfacing.
                if "context was destroyed" not in str(exc):
                    raise
                last_exc = exc
                if attempt == attempts - 1:
                    break
                try:
                    await page.wait_for_load_state("domcontentloaded", timeout=5000)
                except PlaywrightError:
                    pass
        if fallback is None:
            assert last_exc is not None
            raise last_exc
        outcome = fallback()
        if isawaitable(outcome):
            return await outcome
        return outcome

    async def _safe_title(self, page: Any) -> str:
        """Read ``document.title`` without letting a navigation race fail the command.

        Thin wrapper over :meth:`_with_navigation_recovery`; see its docstring for
        the failure mechanism. Falls back to an empty title rather than failing
        the whole command.
        """
        return await self._with_navigation_recovery(page, page.title, fallback=lambda: "")

    async def _safe_viewport_geometry(self, page: Any) -> dict[str, float]:
        """Read CSS viewport dimensions, DPR, and scroll offset best-effort.

        Runs inside the trusted worker runtime so credential-protected sessions
        (where agent ``exec`` is denied) still report the exact coordinate space
        of the captured screenshot. Falls back to an empty dict on any error so
        a navigation race never fails a screenshot.
        """
        try:
            async with asyncio.timeout(2.0):
                raw = await page.evaluate(
                    "() => ({"
                    "viewport_width: window.innerWidth, "
                    "viewport_height: window.innerHeight, "
                    "device_pixel_ratio: window.devicePixelRatio || 1, "
                    "scroll_x: window.scrollX, "
                    "scroll_y: window.scrollY"
                    "})"
                )
        except Exception:
            return {}
        if not isinstance(raw, dict):
            return {}
        out: dict[str, float] = {}
        positive_keys = {"viewport_width", "viewport_height", "device_pixel_ratio"}
        for key in ("viewport_width", "viewport_height", "device_pixel_ratio", "scroll_x", "scroll_y"):
            val = raw.get(key)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                fval = float(val)
                if math.isfinite(fval) and (key not in positive_keys or fval > 0):
                    out[key] = fval
        return out

    def _playwright_driver_proc(self) -> Any:
        impl = getattr(self._playwright, "_impl_obj", None)
        conn = getattr(impl, "_connection", None)
        transport = getattr(conn, "_transport", None)
        return getattr(transport, "_proc", None)

    def _force_cleanup_sync(self, driver_proc: Any) -> None:
        """Synchronous last-resort teardown used when async close is cancelled."""
        _force_kill_driver_process(driver_proc)
        self._context = None
        self._browser = None
        self._playwright = None
        self._page = None
        self._download_listener_pages.clear()
        download_dir = getattr(self._downloads, "_dir", None)
        if download_dir is not None:
            self._downloads._dir = None
            shutil.rmtree(download_dir, ignore_errors=True)
        if self._profile_dir is not None:
            profile_dir = self._profile_dir
            self._profile_dir = None
            shutil.rmtree(profile_dir, ignore_errors=True)
        if self._display is not None:
            display = self._display
            self._display = None
            try:
                display.close()
            except Exception:
                pass

    async def close(self) -> None:
        self.closed = True
        driver_proc = self._playwright_driver_proc()
        force_kill_needed = False
        try:
            if self._context is not None:
                context = self._context
                self._context = None
                try:
                    async with asyncio.timeout(self.close_timeout_seconds):
                        await context.close()
                except TimeoutError:
                    force_kill_needed = True
                    logger.warning(
                        "worker %s context.close() timed out after %.1fs; force-killing driver",
                        self.worker_id,
                        self.close_timeout_seconds,
                    )
                except Exception:
                    pass
            if self._browser is not None:
                browser = self._browser
                self._browser = None
                if not force_kill_needed:
                    try:
                        async with asyncio.timeout(self.close_timeout_seconds):
                            await browser.close()
                    except TimeoutError:
                        force_kill_needed = True
                        logger.warning(
                            "worker %s browser.close() timed out after %.1fs; force-killing driver",
                            self.worker_id,
                            self.close_timeout_seconds,
                        )
                    except Exception:
                        pass
            if force_kill_needed:
                _force_kill_driver_process(driver_proc)
            if self._playwright is not None:
                playwright = self._playwright
                self._playwright = None
                try:
                    async with asyncio.timeout(self.close_timeout_seconds):
                        await playwright.stop()
                except TimeoutError:
                    logger.warning(
                        "worker %s playwright.stop() timed out after %.1fs; force-killing driver",
                        self.worker_id,
                        self.close_timeout_seconds,
                    )
                    _force_kill_driver_process(driver_proc)
                except Exception:
                    pass
            self._page = None
            self._download_listener_pages.clear()
            await self._downloads.cleanup()
            # For a persistent context the browser dies with the context/driver teardown above;
            # the profile dir is removed after the close releases it. A just-exited Chromium
            # can still hold profile files (crashpad handler, SingletonLock) for a moment, so
            # removal is retried briefly rather than failing teardown; a dir that still cannot
            # be removed is logged and left to temp cleanup — an explicitly bounded residual
            # rather than a silently abandoned deletion.
            if self._profile_dir is not None:
                profile_dir = self._profile_dir
                self._profile_dir = None
                for attempt in range(_PROFILE_CLEANUP_ATTEMPTS):
                    try:
                        shutil.rmtree(profile_dir)
                        break
                    except OSError:
                        if attempt == _PROFILE_CLEANUP_ATTEMPTS - 1:
                            logger.warning(
                                "persistent profile %s could not be removed after the browser "
                                "exited; leaving it to the container's /tmp lifecycle",
                                profile_dir,
                            )
                        else:
                            await asyncio.sleep(_PROFILE_CLEANUP_RETRY_SECONDS)
            if self._display is not None:
                display = self._display
                self._display = None
                try:
                    display.close()
                except Exception:
                    pass
        except asyncio.CancelledError:
            self._force_cleanup_sync(driver_proc)
            raise

    @property
    def supports_cdp_screencast(self) -> bool:
        return not self.closed and self._context is not None and self._page is not None

    def _active_open_page(self) -> Any:
        if self._context is not None:
            open_pages = [
                page for page in getattr(self._context, "pages", []) if not getattr(page, "is_closed", lambda: False)()
            ]
            if open_pages:
                latest = open_pages[-1]
                self._page = latest
                return latest
        if self._page is not None and not getattr(self._page, "is_closed", lambda: False)():
            return self._page
        raise RuntimeError("worker has no open page")

    async def open_screencast(self) -> CDPScreencastSession:
        if not self.supports_cdp_screencast or self._context is None:
            raise RuntimeUnavailable("worker is closed or does not support CDP screencast")
        session = CDPScreencastSession(self)
        await session.start()
        return session


_SCREENCAST_ALLOWED_KEYS = frozenset(
    {
        "Enter",
        "Tab",
        "Backspace",
        "Delete",
        "Escape",
        "ArrowLeft",
        "ArrowRight",
        "ArrowUp",
        "ArrowDown",
        "Home",
        "End",
        "PageUp",
        "PageDown",
        " ",
        "Space",
    }
)
_SCREENCAST_MAX_TEXT_CHARS = 16384
_SCREENCAST_NAV_TIMEOUT_MS = 15_000


def _clamp_coord(value: Any, *, low: float = 0.0, high: float = 16384.0) -> float | None:
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(num):
        return None
    return max(low, min(high, num))


class CDPScreencastSession:
    """Per-tab interactive viewport stream backed by Chromium's Page.startScreencast.

    Used on hosts without Xvfb/x11vnc/noVNC (such as macOS Aqua/Metal VMs), streaming
    only the session's active tab rather than the host desktop and detaching when the
    human disconnects. Deliberately never calls ``Runtime.enable``.
    """

    def __init__(self, worker: PlaywrightBrowserWorker) -> None:
        self._worker = worker
        self._page: Any = None
        self._cdp: Any = None
        self._closed = False
        self._frame_received = False
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=2)
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._watch_task: asyncio.Task[None] | None = None
        self._rebind_lock = asyncio.Lock()

    async def start(self) -> None:
        await self._bind_page(self._worker._active_open_page())
        self._watch_task = asyncio.create_task(self._watch_loop())

    async def _bind_page(self, page: Any) -> None:
        context = self._worker._context
        if context is None or self._worker.closed:
            raise RuntimeUnavailable("worker is closed")
        await self._detach_cdp()
        cdp = await context.new_cdp_session(page)
        self._page = page
        self._cdp = cdp
        self._frame_received = False

        def on_frame(params: dict[str, Any]) -> None:
            if self._closed or self._cdp is not cdp:
                return
            self._frame_received = True
            if self._queue.full():
                try:
                    dropped = self._queue.get_nowait()
                except asyncio.QueueEmpty:
                    dropped = None
                if dropped is not None and dropped.get("_ack_id") is not None:
                    self._spawn_bg(self._ack(dropped["_cdp"], dropped["_ack_id"]))
            raw_metadata = params.get("metadata")
            metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
            width = int(metadata.get("deviceWidth") or self._worker.width)
            height = int(metadata.get("deviceHeight") or self._worker.height)
            item = {
                "type": "frame",
                "data": str(params.get("data") or ""),
                "width": width,
                "height": height,
                "url": redact_url(getattr(page, "url", "") or "")[0],
                "_cdp": cdp,
                "_ack_id": params.get("sessionId"),
            }
            try:
                self._queue.put_nowait(item)
            except asyncio.QueueFull:
                pass

        cdp.on("Page.screencastFrame", on_frame)
        await cdp.send(
            "Page.startScreencast",
            {
                "format": "jpeg",
                "quality": 80,
                "maxWidth": max(self._worker.width, 1280),
                "maxHeight": max(self._worker.height, 960),
                "everyNthFrame": 1,
            },
        )
        self._spawn_bg(self._seed_initial_frame(cdp, page))

    def _spawn_bg(self, coro: Awaitable[Any]) -> None:
        task = asyncio.create_task(self._run_bg(coro))
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    async def _run_bg(self, coro: Awaitable[Any]) -> None:
        try:
            await coro
        except Exception:
            return

    async def _seed_initial_frame(self, cdp: Any, page: Any) -> None:
        await asyncio.sleep(0.25)
        if self._closed or self._cdp is not cdp or self._frame_received:
            return
        shot = await cdp.send("Page.captureScreenshot", {"format": "jpeg", "quality": 80})
        data = shot.get("data") if isinstance(shot, dict) else None
        if not isinstance(data, str) or not data or self._frame_received or self._closed:
            return
        item = {
            "type": "frame",
            "data": data,
            "width": self._worker.width,
            "height": self._worker.height,
            "url": redact_url(getattr(page, "url", "") or "")[0],
            "_cdp": None,
            "_ack_id": None,
        }
        if not self._queue.full():
            self._queue.put_nowait(item)

    async def _ack(self, cdp: Any, ack_id: Any) -> None:
        if cdp is None or ack_id is None:
            return
        try:
            await cdp.send("Page.screencastFrameAck", {"sessionId": ack_id})
        except Exception:
            pass

    async def _watch_loop(self) -> None:
        while not self._closed and not self._worker.closed:
            await asyncio.sleep(0.5)
            try:
                await self._sync_active_page()
            except Exception:
                pass

    async def _sync_active_page(self) -> Any:
        async with self._rebind_lock:
            page = self._worker._active_open_page()
            if page is not self._page:
                await self._bind_page(page)
            return page

    async def next_event(self) -> dict[str, Any]:
        item = await self._queue.get()
        await self._ack(item.get("_cdp"), item.get("_ack_id"))
        return {
            "type": item["type"],
            "data": item["data"],
            "width": item["width"],
            "height": item["height"],
            "url": item["url"],
        }

    async def dispatch_input(self, message: dict[str, Any]) -> None:
        if self._closed or self._worker.closed:
            return
        try:
            page = await self._sync_active_page()
        except RuntimeUnavailable:
            raise
        except Exception:
            if self._worker.closed:
                raise RuntimeUnavailable("worker is closed") from None
            logger.debug("Screencast failed to bind active page for input", exc_info=True)
            return
        msg_type = message.get("type")
        try:
            if msg_type == "mouse":
                await self._dispatch_mouse(page, message)
            elif msg_type == "wheel":
                dx = _clamp_coord(message.get("deltaX", 0.0), low=-16384.0, high=16384.0)
                dy = _clamp_coord(message.get("deltaY", 0.0), low=-16384.0, high=16384.0)
                if dx is not None and dy is not None:
                    await page.mouse.wheel(dx, dy)
            elif msg_type == "text":
                text = str(message.get("text") or "")[:_SCREENCAST_MAX_TEXT_CHARS]
                if len(text) == 1:
                    await page.keyboard.type(text)
                elif text:
                    await page.keyboard.insert_text(text)
            elif msg_type == "key":
                raw_key = str(message.get("key") or "")
                shift_prefix = "Shift+" if raw_key.startswith("Shift+") else ""
                base_key = raw_key.removeprefix("Shift+")
                if base_key in _SCREENCAST_ALLOWED_KEYS:
                    normalized_base = "Space" if base_key == " " else base_key
                    await page.keyboard.press(f"{shift_prefix}{normalized_base}")
            elif msg_type == "shortcut":
                action = message.get("action")
                if action == "select_all":
                    await page.keyboard.press("ControlOrMeta+KeyA")
                elif action == "backspace_word":
                    await page.keyboard.press("Alt+Backspace" if sys.platform == "darwin" else "Control+Backspace")
            elif msg_type == "navigate":
                await self._dispatch_navigate(page, message)
        except Exception:
            if self._worker.closed:
                raise RuntimeUnavailable("worker is closed") from None
            logger.debug("Screencast ignored recoverable %s dispatch error", msg_type, exc_info=True)

    async def _dispatch_mouse(self, page: Any, message: dict[str, Any]) -> None:
        x = _clamp_coord(message.get("x"))
        y = _clamp_coord(message.get("y"))
        if x is None or y is None:
            return
        raw_button = message.get("button", "left")
        button: Literal["left", "middle", "right"] = "left"
        if raw_button == "middle":
            button = "middle"
        elif raw_button == "right":
            button = "right"
        try:
            click_count = max(1, min(int(message.get("clickCount", 1)), 3))
        except (TypeError, ValueError):
            click_count = 1
        action = message.get("action")
        if action == "move":
            await page.mouse.move(x, y)
        elif action == "down":
            await page.mouse.move(x, y)
            await page.mouse.down(button=button, click_count=click_count)
        elif action == "up":
            await page.mouse.move(x, y)
            await page.mouse.up(button=button, click_count=click_count)
        elif action == "click":
            await page.mouse.click(x, y, button=button, click_count=click_count)

    async def _dispatch_navigate(self, page: Any, message: dict[str, Any]) -> None:
        action = message.get("action")
        if action == "back":
            await page.go_back(wait_until="domcontentloaded", timeout=_SCREENCAST_NAV_TIMEOUT_MS)
            return
        if action == "forward":
            await page.go_forward(wait_until="domcontentloaded", timeout=_SCREENCAST_NAV_TIMEOUT_MS)
            return
        if action == "reload":
            await page.reload(wait_until="domcontentloaded", timeout=_SCREENCAST_NAV_TIMEOUT_MS)
            return
        if action == "goto":
            url = str(message.get("url") or "").strip()
            parts = urlsplit(url)
            if parts.scheme not in {"http", "https"} or not parts.netloc:
                return
            if (
                self._worker.confine_origins
                and self._worker._confinement_active
                and origin_of(url) not in set(self._worker.confine_origins)
            ):
                return
            await page.goto(url, wait_until="domcontentloaded", timeout=_SCREENCAST_NAV_TIMEOUT_MS)

    async def _detach_cdp(self) -> None:
        cdp = self._cdp
        self._cdp = None
        if cdp is None:
            return
        try:
            await cdp.send("Page.stopScreencast")
        except Exception:
            pass
        try:
            await cdp.detach()
        except Exception:
            pass

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        with anyio.CancelScope(shield=True):
            if self._watch_task is not None:
                self._watch_task.cancel()
                try:
                    await self._watch_task
                except asyncio.CancelledError:
                    pass
                self._watch_task = None
            for task in list(self._bg_tasks):
                task.cancel()
            self._bg_tasks.clear()
            await self._detach_cdp()


@dataclass(frozen=True)
class RemoteDisplayStatus:
    available: bool
    reason: str | None = None
    novnc_path: str | None = None
    novnc_web_path: str | None = None
    websockify_path: str | None = None
    xvfb_path: str | None = None
    x11vnc_path: str | None = None


class LocalNovncDisplay:
    def __init__(
        self,
        worker_id: str,
        *,
        width: int = DEFAULT_DISPLAY_WIDTH,
        height: int = DEFAULT_DISPLAY_HEIGHT,
    ) -> None:
        self.worker_id = worker_id
        self.width = width
        self.height = height
        self.display = ""
        self.novnc_url: str | None = None
        self._tmpdir: tempfile.TemporaryDirectory[str] | None = None
        self._procs: list[subprocess.Popen] = []

    def start(self) -> str:
        status = remote_display_status()
        if not status.available:
            raise RuntimeUnavailable(status.reason or "remote display stack unavailable")
        self._tmpdir = tempfile.TemporaryDirectory(prefix=f"{self.worker_id}_")
        display_number = _free_display_number()
        vnc_port = _free_tcp_port()
        novnc_port = _free_tcp_port()
        self.display = f":{display_number}"
        xvfb = subprocess.Popen(
            [
                status.xvfb_path or "Xvfb",
                self.display,
                "-screen",
                "0",
                f"{self.width}x{self.height}x24",
                "+extension",
                "GLX",
                "-nolisten",
                "tcp",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._procs.append(xvfb)
        x11vnc = subprocess.Popen(
            [
                status.x11vnc_path or "x11vnc",
                "-display",
                self.display,
                "-localhost",
                "-nopw",
                "-forever",
                "-shared",
                "-rfbport",
                str(vnc_port),
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._procs.append(x11vnc)
        if not status.novnc_web_path or not status.websockify_path:
            raise RuntimeUnavailable("noVNC web assets or websockify are unavailable")
        novnc_cmd = [
            status.websockify_path,
            "--web",
            status.novnc_web_path,
            f"127.0.0.1:{novnc_port}",
            f"127.0.0.1:{vnc_port}",
        ]
        novnc = subprocess.Popen(novnc_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self._procs.append(novnc)
        # resize=scale keeps the fixed form-factor framebuffer and scales it to fit the
        # viewport container, which the UI sizes to match the session aspect ratio.
        self.novnc_url = f"http://127.0.0.1:{novnc_port}/vnc.html?autoconnect=1&resize=scale"
        return self.novnc_url

    def start_xvfb_only(self) -> None:
        xvfb_path = shutil.which("Xvfb")
        if not xvfb_path:
            raise RuntimeUnavailable("missing Xvfb binary")
        display_number = _free_display_number()
        self.display = f":{display_number}"
        xvfb = subprocess.Popen(
            [
                xvfb_path,
                self.display,
                "-screen",
                "0",
                f"{self.width}x{self.height}x24",
                "+extension",
                "GLX",
                "-nolisten",
                "tcp",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self._procs.append(xvfb)

    def close(self) -> None:
        for proc in reversed(self._procs):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
        self._procs.clear()
        if self._tmpdir is not None:
            self._tmpdir.cleanup()
            self._tmpdir = None


@lru_cache(maxsize=1)
def remote_display_status() -> RemoteDisplayStatus:
    """Probe the host for the headed-session noVNC stack.

    The result is memoized: when the binaries are absent, the fallback scan in
    ``_find_file`` walks ``/usr/share``, ``/usr/local/share``, ``/opt`` and
    ``/workspace`` with a 2s timeout per root, which can cost several seconds on
    hosts with large filesystem trees (e.g. a macOS VM's /opt). That made every
    ``/health`` request take multiple seconds and broke clients polling health
    with short timeouts. Binary availability cannot change within a running
    process, so one probe per process is sufficient; tests that need to re-detect
    can call ``remote_display_status.cache_clear()`` first.
    """
    novnc_path = shutil.which("novnc_proxy") or _find_file("novnc_proxy")
    novnc_web_path = _find_novnc_web_path(novnc_path)
    websockify_path = shutil.which("websockify")
    xvfb_path = shutil.which("Xvfb")
    x11vnc_path = shutil.which("x11vnc")
    missing = [
        name
        for name, path in {
            "novnc_proxy": novnc_path,
            "noVNC web assets": novnc_web_path,
            "websockify": websockify_path,
            "Xvfb": xvfb_path,
            "x11vnc": x11vnc_path,
        }.items()
        if not path
    ]
    if missing:
        return RemoteDisplayStatus(
            available=False,
            reason=f"missing remote display binaries: {', '.join(missing)}",
            novnc_path=novnc_path,
            novnc_web_path=novnc_web_path,
            websockify_path=websockify_path,
            xvfb_path=xvfb_path,
            x11vnc_path=x11vnc_path,
        )
    return RemoteDisplayStatus(
        available=True,
        novnc_path=novnc_path,
        novnc_web_path=novnc_web_path,
        websockify_path=websockify_path,
        xvfb_path=xvfb_path,
        x11vnc_path=x11vnc_path,
    )


def make_worker(
    worker_id: str,
    *,
    width: int = DEFAULT_DISPLAY_WIDTH,
    height: int = DEFAULT_DISPLAY_HEIGHT,
    storage_state: dict[str, Any] | None = None,
    confine_origins: list[str] | None = None,
    timezone_id: str | None = None,
    mask_protected: bool = False,
) -> BrowserRuntime:
    runtime = os.environ.get("BROWSER_RUNTIME", "playwright").lower()
    # Fall back to the operator-level default timezone when the caller did not request
    # one, so sessions created without an explicit timezone still report local time.
    resolved_timezone_id = timezone_id or os.environ.get("BROWSER_TIMEZONE") or None
    if runtime == "fake":
        return FakeBrowserWorker(
            worker_id,
            width=width,
            height=height,
            storage_state=storage_state,
            confine_origins=confine_origins,
            timezone_id=resolved_timezone_id,
            mask_protected=mask_protected,
        )
    return PlaywrightBrowserWorker(
        worker_id,
        headed=os.environ.get("BROWSER_HEADED") == "1",
        width=width,
        height=height,
        storage_state=storage_state,
        confine_origins=confine_origins,
        timezone_id=resolved_timezone_id,
        mask_protected=mask_protected,
    )


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _free_display_number() -> int:
    for number in range(90, 200):
        if not os.path.exists(f"/tmp/.X11-unix/X{number}"):
            return number
    raise RuntimeUnavailable("no free X display number found")


def _find_file(name: str) -> str | None:
    for root in ("/usr/share", "/usr/local/share", "/opt", "/workspace"):
        try:
            result = subprocess.run(
                ["find", root, "-name", name, "-type", "f", "-print", "-quit"],
                text=True,
                capture_output=True,
                timeout=2,
                check=False,
            )
        except Exception:
            continue
        candidate = result.stdout.strip()
        if candidate:
            return candidate
    return None


def _find_novnc_web_path(novnc_path: str | None) -> str | None:
    if novnc_path is None:
        return None
    from pathlib import Path

    script = Path(novnc_path).resolve()
    candidates = [
        script.parent,
        script.parent.parent,
        script.parent.parent / "share" / "novnc",
        Path("/usr/share/novnc"),
        Path("/usr/local/share/novnc"),
    ]
    for candidate in candidates:
        if (candidate / "vnc.html").exists():
            return str(candidate)
    return None
