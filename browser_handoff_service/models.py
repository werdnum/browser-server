from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, HttpUrl, SecretStr, StringConstraints, field_validator

# A single origin/allowlist string, length-bounded so a save cannot inflate the cleartext jar
# metadata (which is not covered by the storage/probe byte caps) with megabyte-long entries.
BoundedOriginStr = Annotated[str, StringConstraints(max_length=2048)]
# Max distinct origins / nav_allowlist entries a jar may declare — generous for real multi-origin
# logins, but a hard bound so a caller cannot submit thousands and write an oversized jar file.
MAX_ORIGINS = 64


def now_utc() -> datetime:
    return datetime.now(UTC)


FormFactorName = Literal["mobile", "desktop"]

# Requested form factor: a concrete profile, or "auto" to detect from the client.
RequestedFormFactor = Literal["mobile", "desktop", "auto"]

# Fallback when the form factor is "auto" and no client aspect ratio is available
# (e.g. agent-created sessions with no browser to measure).
DEFAULT_FORM_FACTOR: FormFactorName = "mobile"


@dataclass(frozen=True)
class FormFactor:
    """Display profile for a session: framebuffer (and viewport) size.

    The form factor chooses only the pane/window shape. No form factor overrides the
    user agent: a pinned device UA has to be corroborated by every other observable
    layer (platform, Client Hints, DPR, plugins, GPU), and each compensating patch is
    itself a tell, so sessions keep the browser's own genuine identity.
    """

    width: int
    height: int


FORM_FACTORS: dict[str, FormFactor] = {
    # Portrait phone viewport (a 412x915 window, the Pixel 7 logical size).
    "mobile": FormFactor(width=412, height=915),
    # Landscape desktop.
    "desktop": FormFactor(width=1280, height=720),
}


def form_factor_profile(name: str) -> FormFactor:
    """Resolve a form factor name to its display profile, falling back to the default."""
    return FORM_FACTORS.get(name, FORM_FACTORS[DEFAULT_FORM_FACTOR])


class ClientViewport(BaseModel):
    """The aspect ratio of the client device, as measured in the browser."""

    width: int = Field(gt=0)
    height: int = Field(gt=0)


def form_factor_for_aspect_ratio(width: int, height: int) -> FormFactorName:
    """Pick a form factor from a client's aspect ratio: portrait -> mobile, landscape -> desktop."""
    return "mobile" if height >= width else "desktop"


class SessionState(StrEnum):
    AGENT_ACTIVE = "agent_active"
    HANDOFF_REQUESTED = "handoff_requested"
    HANDOVER_REQUESTED = "handover_requested"
    HUMAN_ACTIVE = "human_active"
    HUMAN_SENSITIVE = "human_sensitive"
    SANITIZE_PENDING = "sanitize_pending"
    AGENT_RESUMABLE = "agent_resumable"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"
    FAILED = "failed"


class LeaseOwner(StrEnum):
    AGENT = "agent"
    HUMAN = "human"
    SERVICE = "service"
    NONE = "none"


TERMINAL_STATES = {
    SessionState.COMPLETED,
    SessionState.CANCELLED,
    SessionState.EXPIRED,
    SessionState.FAILED,
}

AGENT_COMMAND_STATES = {SessionState.AGENT_ACTIVE, SessionState.AGENT_RESUMABLE}
# Commands that read page content/state. Denied outside agent-owned states so a
# human-controlled session can never be observed by the agent.
OBSERVATION_COMMANDS = {"snapshot", "screenshot", "current_page", "extract", "exec"}


class CreateSessionRequest(BaseModel):
    conversation_id: str = Field(min_length=1)
    interface_type: str = "research"
    initial_owner: Literal["agent", "human"] = "agent"
    # "auto" detects the form factor from client_viewport (the browser UI sends this);
    # an explicit "mobile"/"desktop" always wins.
    form_factor: RequestedFormFactor = "auto"
    client_viewport: ClientViewport | None = None
    # Cookie-jar load (service-token-only; rejected for direct OIDC humans). When set,
    # the worker context is seeded from the jar at creation, exec is default-denied, and
    # navigation is confined to the jar's origins unless the caller opts out.
    jar_id: str | None = None
    allow_exec: bool = False
    # None => default (confine when a jar is loaded); an explicit bool always wins.
    confine_navigation: bool | None = None
    # IANA timezone (e.g. "Australia/Sydney") applied to the browser context so in-page
    # JS (new Date(), Intl) reports the caller's local time. None => the server default
    # (BROWSER_TIMEZONE env, else the host/Chromium default).
    timezone_id: str | None = None
    # Authenticated-site session (service-token-only, like jar_id). Deterministic effects,
    # enforced regardless of what else the caller asked for: exec/extract denied, clipboard
    # chords denied, navigation confinement always on, read-back protections active.
    authenticated_site: bool = False
    # Credential protection from creation, with per-request Keychute secret selection.
    autofill_enabled: bool = False
    # Explicit confinement set (exact origins). Required for a JARLESS authenticated-site
    # session; when a jar is also loaded it must equal the jar's effective set.
    confine_origins: list[BoundedOriginStr] | None = Field(default=None, max_length=MAX_ORIGINS)
    # The Keychute secret name this session's autofill may request. Routing, not release
    # authority: a session without one has no autofill at all.
    credential_alias: str | None = Field(default=None, max_length=256)

    def resolved_form_factor(self) -> FormFactorName:
        if self.form_factor != "auto":
            return self.form_factor
        if self.client_viewport is not None:
            return form_factor_for_aspect_ratio(self.client_viewport.width, self.client_viewport.height)
        return DEFAULT_FORM_FACTOR


class HandoffRequest(BaseModel):
    reason: Literal["payment", "credentials", "otp", "legal_consent", "captcha", "cookie_consent", "other"]
    handoff_note: str = Field(default="", max_length=1000)
    expected_origin: str | None = None
    allowed_resume: Literal["never", "after_sanitize"] = "never"


class AgentCommandRequest(BaseModel):
    command_id: str = Field(default_factory=lambda: f"cmd_{uuid4().hex}")
    type: Literal[
        "navigate",
        "click",
        "hover",
        "type_text",
        "select",
        "press_key",
        "snapshot",
        "screenshot",
        "current_page",
        "close_page",
        "extract",
        "exec",
        "wait",
        "mouse_click",
        "mouse_move",
        "mouse_down",
        "mouse_up",
        "mouse_wheel",
        "keyboard_type",
        "keyboard_press",
        "navigate_back",
        "navigate_forward",
    ]
    args: dict[str, Any] = Field(default_factory=dict)


class ClaimRequest(BaseModel):
    token: str


class AgentClaimRequest(BaseModel):
    """Agent handback. ``token`` is the human's one-time handover token where one can be relayed;
    an authenticated-site session claims without it, on the service token's authority."""

    token: str | None = None


class HandoverRequest(BaseModel):
    token: str
    handoff_note: str = Field(default="", max_length=1000)


class HumanActionRequest(BaseModel):
    token: str
    outcome: str | None = None


class ExtendRequest(BaseModel):
    token: str
    minutes: int = Field(default=5, ge=1, le=10)


class PendingAutofill(BaseModel):
    secret_name: str
    request_id: str | None = None
    context: dict[str, Any] = Field(default_factory=dict)
    nonce: str
    origin: str
    targets: list[dict[str, Any]]


class BrowserSession(BaseModel):
    session_id: str
    conversation_id: str
    interface_type: str
    form_factor: str = DEFAULT_FORM_FACTOR
    state: SessionState
    lease_owner: LeaseOwner
    worker_id: str | None = None
    current_origin: str | None = None
    current_url_redacted: str | None = None
    current_title_redacted: str | None = None
    handoff_reason: str | None = None
    allowed_resume: str = "never"
    handoff_note: str = ""
    sensitive_since: datetime | None = None
    # OIDC subject that owns a human-controlled session. Set when a human-owned session
    # is created and captured on the handoff-claim path so a later human save-jar can
    # record a non-null owner_subject (there is no OIDC bearer on the control-token call).
    owner_subject: str | None = None
    # Cookie-jar provenance and authenticated scope. jar_* fields are set only for a
    # jar-*loaded* session (its authentication scope is immutable for its whole lifetime);
    # produced_jar_ids tracks jars this session *saved* (a source session holds the full,
    # unfiltered login state and is deliberately NOT tagged with the jar's narrow scope).
    jar_id: str | None = None
    # The authenticated generation seeded into a jar-loaded session, captured at load. Live-session
    # kill-switch checks compare THIS immutable generation to the tombstone, so a later re-login
    # publishing a higher generation cannot keep an old, revoked context running.
    jar_generation: int | None = None
    jar_origins: list[str] | None = None
    jar_nav_allowlist: list[str] | None = None
    jar_registrable_domains: list[str] | None = None
    # IANA timezone requested for this session's browser context (None => server default).
    timezone_id: str | None = None
    # Effective safety flags persisted at create time so later commands and policy readers
    # (which only see the session record) can tell an opt-in apart from the default.
    allow_exec: bool = False
    confine_navigation: bool = False
    # Authenticated-site marker and the confinement set actually enforced (jar-derived or
    # explicit), so the creating service can verify what it got. Never holds secret material.
    authenticated_site: bool = False
    # Credential protection from creation, with per-request Keychute secret selection.
    autofill_enabled: bool = False
    # Monotonic read-back protection latch: initialized from autofill_enabled at creation and
    # latched True on blind payment fill, denying exec/extract/transfer chords and masking
    # screenshots without enabling Keychute password autofill.
    readback_protected: bool = False
    confine_origins: list[str] = Field(default_factory=list)
    credential_alias: str | None = None
    # Autofill bookkeeping: the deterministic backstop cap, the bad-password latch, and the
    # step_key -> Keychute request_id map an approval_pending retry resumes from.
    autofill_fill_count: int = 0
    autofill_bad_password: bool = False
    autofill_pending: dict[str, PendingAutofill] = Field(default_factory=dict, exclude=True)
    produced_jar_ids: set[str] = Field(default_factory=set)
    # jar_id -> authenticated generation this session produced, for the same generation-scoped
    # kill-switch check on a producing (source) session as on a jar-loaded one.
    produced_jar_generations: dict[str, int] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime
    idle_expires_at: datetime
    expires_at: datetime
    cleanup_started_at: datetime | None = None
    cleanup_completed_at: datetime | None = None
    closed_at: datetime | None = None


# --- autofill -------------------------------------------------------------

AutofillKind = Literal["username", "password"]

# Everything the autofill endpoint can answer with other than "filled"/"approval_pending".
# A policy outcome is a 200 with one of these, so the caller never parses HTTP codes for it.
AutofillRefusal = Literal[
    "autofill_disabled",
    "alias_mismatch",
    "no_alias",
    "wrong_origin",
    "no_eligible_field",
    "ambiguous_fields",
    "new_password_field",
    "in_iframe",
    "target_invalidated",
    "policy_denied",
    "request_expired",
    "grant_invalid",
    "bad_password_recorded",
    "fill_cap_reached",
    "keychute_unavailable",
    "stale_ref",
    "invalid_ref",
]

# Hard cap on fills per session: the deterministic backstop behind the agent-reported
# bad-password latch, so a looping agent cannot burn releases indefinitely.
AUTOFILL_FILL_CAP = 6
# Longest the endpoint will long-poll Keychute before answering approval_pending.
AUTOFILL_MAX_WAIT_SECONDS = 60
# Bound on the caller-supplied context blob forwarded to Keychute's approval page.
AUTOFILL_MAX_CONTEXT_BYTES = 2048


class AutofillField(BaseModel):
    """A field the caller addressed explicitly. ``ref`` is a walker ref (``e12``)."""

    ref: str | None = Field(default=None, max_length=64)
    kind: AutofillKind


class AutofillRequest(BaseModel):
    # A request, not authorization: Keychute decides release for the actual page origin.
    secret_name: str | None = Field(default=None, min_length=1, max_length=256)
    # Opaque per-step key; reused across approval_pending retries of the SAME step, because
    # it is what makes the Keychute access request idempotent.
    step_key: str = Field(min_length=1, max_length=64)
    # Omitted => auto-detect on the current main-frame document.
    fields: list[AutofillField] | None = Field(default=None, min_length=1, max_length=4)
    wait_seconds: int = Field(default=25, ge=0, le=AUTOFILL_MAX_WAIT_SECONDS)
    context: dict[str, Any] | None = None


class AutofillOutcomeRequest(BaseModel):
    outcome: Literal["bad_password"]


class FilledField(BaseModel):
    """What was filled. ``ref`` is null for a field the walker has never stamped."""

    ref: str | None = None
    kind: AutofillKind


class AutofillResponse(BaseModel):
    status: Literal["filled", "approval_pending", "refused"]
    filled: list[FilledField] = Field(default_factory=list)
    request_id: str | None = None
    origin: str | None = None
    reason: AutofillRefusal | None = None
    # Human-readable and secret-free by construction: it is only ever built from codes,
    # origins and Keychute's own non-secret error envelope.
    detail: str | None = None


def autofill_refused(reason: AutofillRefusal, detail: str, origin: str | None = None) -> AutofillResponse:
    return AutofillResponse(status="refused", reason=reason, detail=detail, origin=origin)


# --- blind payment fill ---------------------------------------------------

PaymentFieldKind = Literal[
    "card_number",
    "card_exp",
    "card_exp_month",
    "card_exp_year",
    "card_cvc",
    "card_name",
    "billing_name",
    "billing_line1",
    "billing_line2",
    "billing_city",
    "billing_state",
    "billing_postal_code",
    "billing_country",
]

PaymentFillRefusal = Literal[
    "insecure_origin",
    "wrong_origin",
    "target_invalidated",
    "untrusted_payment_frame",
    "ambiguous_fields",
    "no_eligible_field",
    "invalid_ref",
]


class PaymentCard(BaseModel):
    """Payment card credentials held in SecretStr fields so repr/serialization never leaks them."""

    number: SecretStr = Field(min_length=1, max_length=64)
    exp_month: int = Field(ge=1, le=12)
    exp_year: int = Field(ge=2000, le=2199)
    cvc: SecretStr = Field(min_length=1, max_length=16)
    cardholder_name: str | None = Field(default=None, max_length=256)

    @field_validator("number", "cvc")
    @classmethod
    def _reject_blank_secret(cls, value: SecretStr) -> SecretStr:
        if not value.get_secret_value().strip():
            raise ValueError("must not be blank")
        return value


class PaymentBillingAddress(BaseModel):
    name: str | None = Field(default=None, max_length=256)
    line1: str | None = Field(default=None, max_length=256)
    line2: str | None = Field(default=None, max_length=256)
    city: str | None = Field(default=None, max_length=128)
    state: str | None = Field(default=None, max_length=128)
    postal_code: str | None = Field(default=None, max_length=64)
    country: str | None = Field(default=None, max_length=128)


class PaymentFieldTarget(BaseModel):
    """A payment control addressed explicitly. ``ref`` is a walker ref (``e12``)."""

    ref: str = Field(min_length=1, max_length=64)
    kind: PaymentFieldKind


class FillPaymentRequest(BaseModel):
    expected_origin: BoundedOriginStr
    card: PaymentCard
    billing_address: PaymentBillingAddress | None = None
    fields: list[PaymentFieldTarget] | None = Field(default=None, min_length=1, max_length=16)


class PaymentFilledField(BaseModel):
    """What was filled. ``ref`` is null for a field the walker has never stamped."""

    ref: str | None = None
    kind: PaymentFieldKind
    frame_origin: str


class FillPaymentResponse(BaseModel):
    status: Literal["filled", "refused"]
    filled: list[PaymentFilledField] = Field(default_factory=list)
    origin: str | None = None
    reason: PaymentFillRefusal | None = None
    # Human-readable and secret-free by construction: built only from refusal codes and origins.
    detail: str | None = None


def payment_fill_refused(reason: PaymentFillRefusal, detail: str, origin: str | None = None) -> FillPaymentResponse:
    return FillPaymentResponse(status="refused", reason=reason, detail=detail, origin=origin)


# --- WebMCP ---------------------------------------------------------------

WebMCPCallStatus = Literal["ok", "navigated", "refused", "error", "timeout"]
WebMCPCallReason = Literal[
    "unsupported",
    "tool_not_found",
    "tool_error",
    "timeout",
    "off_scope_blocked",
    "arguments_too_large",
    "wrong_origin",
]


class WebMCPCallRequest(BaseModel):
    tool_name: str = Field(min_length=1, max_length=128)
    expected_origin: BoundedOriginStr
    arguments: dict[str, Any] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=15.0, ge=1.0, le=30.0)


class WebMCPCallResponse(BaseModel):
    status: WebMCPCallStatus
    tool_name: str
    result: Any = None
    truncated: bool = False
    url: str | None = None
    title: str | None = None
    navigated: bool = False
    reason: WebMCPCallReason | None = None
    detail: str | None = None
    target_origin: str | None = None


# --- downloads ------------------------------------------------------------

DownloadState = Literal["in_progress", "completed", "failed"]


class DownloadInfo(BaseModel):
    download_id: str
    suggested_filename: str
    url_redacted: str | None = None
    state: DownloadState
    size_bytes: int | None = None
    mime_type: str | None = None
    sha256: str | None = None
    created_at: datetime
    completed_at: datetime | None = None
    error: str | None = None


class DownloadListResponse(BaseModel):
    session_id: str
    downloads: list[DownloadInfo] = Field(default_factory=list)


class SessionEvent(BaseModel):
    event_id: str
    session_id: str
    event_type: str
    actor_type: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class HandoffResponse(BaseModel):
    session_id: str
    state: SessionState
    handoff_url: HttpUrl
    expires_at: datetime


class AgentCommandResponse(BaseModel):
    command_id: str
    ok: bool
    result: dict[str, Any] = Field(default_factory=dict)


StorageMode = Literal["all", "cookies_only"]
ProbeResultName = Literal["fresh", "stale", "uncertain", "error"]


class JarProbeConfig(BaseModel):
    """Freshness-probe config. Stored *inside* the encrypted blob, never in listable metadata:
    the selector can carry user-/page-influenced text and the urls are sensitive."""

    # scheme+host+port+path only (query/fragment/userinfo stripped on save).
    url: str = Field(max_length=2048)
    # A signal-less probe (both None) is allowed and always resolves to "uncertain".
    logged_in_selector: str | None = Field(default=None, max_length=2048)
    logged_out_url_prefix: str | None = Field(default=None, max_length=2048)


class CookieJarMeta(BaseModel):
    """Cleartext, listable jar metadata: counts and aggregates only — no cookie/storage
    names or values, and no probe internals."""

    jar_id: str
    label: str
    origins: list[str]
    nav_allowlist: list[str] = Field(default_factory=list)
    registrable_domains: list[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
    last_loaded_at: datetime | None = None
    version: int = 1
    # Monotonic; bound in the authenticated envelope. A revocation tombstone rejects any
    # load/probe whose generation is <= the tombstoned generation (rollback-proof kill-switch).
    generation: int = 1
    saved_by: Literal["agent", "human"]
    owner_subject: str | None = None
    form_factor: str = DEFAULT_FORM_FACTOR
    storage_mode: StorageMode = "all"
    created_session_id: str
    conversation_id: str
    cookie_count: int = 0
    origin_storage_count: int = 0
    earliest_cookie_expiry: datetime | None = None
    session_cookies_only: bool = False
    contains_session_cookies: bool = False
    # Anchor for the session-cookie bounded-retention window: set to now on a NEW save or a HUMAN
    # re-login (a fresh session cookie resets the deadline), but PRESERVED across an agent self-
    # refresh so an agent cannot keep a browser-close credential replayable indefinitely by
    # periodically re-capturing the same session cookie. Falls back to updated_at when unset.
    session_ttl_anchor: datetime | None = None
    has_probe: bool = True
    last_probe_at: datetime | None = None
    last_probe_result: ProbeResultName | None = None
    invalidated_at: datetime | None = None


class ProbeSpec(BaseModel):
    """Caller-supplied probe on a save request. ``url`` is optional: for an agent save the
    server derives a stable landing page (the agent may only supply the selector)."""

    # Bounded so a control-token save cannot inflate the sealed jar payload past the byte cap.
    url: str | None = Field(default=None, max_length=2048)
    logged_in_selector: str | None = Field(default=None, max_length=2048)
    logged_out_url_prefix: str | None = Field(default=None, max_length=2048)


class SaveJarRequest(BaseModel):
    label: str = Field(min_length=1, max_length=500)
    # None => create a new jar; a jar_id refreshes that jar in place (version/generation bump).
    jar_id: str | None = None
    origins: list[BoundedOriginStr] | None = Field(default=None, max_length=MAX_ORIGINS)
    nav_allowlist: list[BoundedOriginStr] | None = Field(default=None, max_length=MAX_ORIGINS)
    storage: StorageMode | None = None
    # A probe is required on every save (create and refresh); the server can always derive a
    # default (selector on a stable page), so this is "server default is producible", not
    # "caller must know CSS".
    probe: ProbeSpec
    # Human control token (human-save path); absent for an agent (service-auth) save.
    token: str | None = None
    # Optional FA-issued save-authorization, required only when the operator enables the gate.
    save_authorization: str | None = None


class ProbeResult(BaseModel):
    result: ProbeResultName
    final_origin: str | None = None


def new_session(req: CreateSessionRequest) -> BrowserSession:
    created = now_utc()
    human_first = req.initial_owner == "human"
    return BrowserSession(
        session_id=f"bs_{uuid4().hex}",
        conversation_id=req.conversation_id,
        interface_type=req.interface_type,
        form_factor=req.resolved_form_factor(),
        state=SessionState.HUMAN_ACTIVE if human_first else SessionState.AGENT_ACTIVE,
        lease_owner=LeaseOwner.HUMAN if human_first else LeaseOwner.AGENT,
        worker_id=f"worker_{uuid4().hex}",
        timezone_id=req.timezone_id,
        created_at=created,
        updated_at=created,
        idle_expires_at=created + timedelta(minutes=15),
        expires_at=created + timedelta(minutes=60),
    )
