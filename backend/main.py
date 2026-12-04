"""
PromptSafe - Main FastAPI Service
Provides REST API endpoints, request guards (Host allowlist + client header), Pydantic schemas,
DLP analyzer orchestration, SQLite audit logging, and Jinja2 incident dashboard.
"""

import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Annotated, List, Literal, Optional
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, HTTPException, Query, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import AfterValidator, BaseModel, BeforeValidator, Field, StringConstraints, model_validator

# Subsystem modules
import analyzer
import database
import encryption
from version import __version__

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s"
)
logger = logging.getLogger("promptsafe.api")

# Directory setup for Jinja2 templates
BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


# -----------------------------------------------------------------------------
# Lifespan Management
# -----------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application startup and shutdown lifespan handler.
    Initializes encryption keys and SQLite audit table before serving requests.
    """
    logger.info("Initializing PromptSafe subsystems...")
    try:
        encryption.get_or_create_key()
        database.init_db()
        logger.info("Subsystems initialized: Fernet encryption active, SQLite audit store ready.")
    except Exception as e:
        logger.critical(f"Failed to initialize backend subsystems: {e}", exc_info=True)
        raise e

    yield

    logger.info("PromptSafe service shutdown complete.")


# -----------------------------------------------------------------------------
# FastAPI App & Access Control
# -----------------------------------------------------------------------------
# Interactive docs are disabled: they only enlarge the attack surface of a local service.
app = FastAPI(
    title="PromptSafe API",
    description="Enterprise Shadow AI DLP Detection, Audit & Incident Response Backend",
    version=__version__,
    lifespan=lifespan,
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

# No CORS on purpose: the extension's service worker has host_permissions for localhost.
# Without CORS a web page can still *send* simple requests, so two guards are applied:
#  1. Host allowlist: blocks DNS rebinding (attacker.com resolving to 127.0.0.1).
#  2. Custom header on /api/*: it forces a cross-origin preflight, which fails without
#     CORS, so web pages cannot call the API. The extension adds this header itself.
PORT = int(os.getenv("PROMPTSAFE_PORT", "8000"))
CLIENT_HEADER = "X-PromptSafe-Client"
CLIENT_HEADER_VALUE = "extension"


def allowed_hosts() -> set:
    """Loopback hosts; PROMPTSAFE_ALLOWED_HOSTS (comma-separated) adds more (tests use 'testserver')."""
    extra = {h.strip() for h in os.getenv("PROMPTSAFE_ALLOWED_HOSTS", "").split(",") if h.strip()}
    return {f"127.0.0.1:{PORT}", f"localhost:{PORT}"} | extra


MAX_BODY_BYTES = 1_000_000


def _no_store(request: Request, response):
    """API responses (incl. decrypted incidents) must not be cached or sniffed; also applied to early rejections."""
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.middleware("http")
async def request_guard(request: Request, call_next):
    if request.headers.get("host", "") not in allowed_hosts():
        return _no_store(request, JSONResponse({"detail": "Invalid host"}, status_code=status.HTTP_400_BAD_REQUEST))
    if request.url.path.startswith("/api/") and request.headers.get(CLIENT_HEADER) != CLIENT_HEADER_VALUE:
        return _no_store(request, JSONResponse({"detail": "Forbidden"}, status_code=status.HTTP_403_FORBIDDEN))
    # Only Content-Length is checked; chunked bodies are not capped, which is acceptable on loopback.
    try:
        too_large = int(request.headers.get("content-length", "0")) > MAX_BODY_BYTES
    except ValueError:
        too_large = False
    if too_large:
        # Literal 413: the status.HTTP_413_* constant name differs between Starlette versions.
        return _no_store(request, JSONResponse({"detail": "Request too large"}, status_code=413))
    return _no_store(request, await call_next(request))


# -----------------------------------------------------------------------------
# Pydantic Schemas
# -----------------------------------------------------------------------------
def _clean(value):
    """Replace lone UTF-16 surrogates (JSON "\\ud83d") before str validation; they would crash UTF-8 encoding (500)."""
    return value.encode("utf-8", "replace").decode("utf-8") if isinstance(value, str) else value


def Text(max_length: int):
    """str with a length cap, sanitized against lone surrogates."""
    return Annotated[str, BeforeValidator(_clean), StringConstraints(max_length=max_length)]


def _check_timestamp(value: Optional[str]) -> Optional[str]:
    """Client timestamp is informational only: it must parse as ISO-8601 (else 422)."""
    if value is not None:
        datetime.fromisoformat(value)
    return value


Timestamp = Annotated[Optional[str], BeforeValidator(_clean), AfterValidator(_check_timestamp)]


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError):
    """422 without echoing the input (it may contain lone surrogates, which would crash rendering)."""
    return JSONResponse(
        {"detail": [{"loc": e["loc"], "msg": e["msg"]} for e in exc.errors()]},
        status_code=422,
    )


class ViolationItem(BaseModel):
    type: Text(64) = Field(..., description="Violation category: TCKN, CREDIT_CARD, API_KEY, IBAN, JWT, PRIVATE_KEY")
    value_masked: Text(255) = Field(..., description="Masked snippet preview")
    confidence: Text(16) = Field(default="HIGH", description="Confidence level: HIGH, MEDIUM, LOW")
    context_keywords: List[Text(100)] = Field(default_factory=list, max_length=50, description="Matched contextual keyword triggers")


class AnalyzeRequest(BaseModel):
    prompt: Text(100_000) = Field(..., description="Raw prompt text entered by user")
    site: Text(255) = Field(default="unknown", description="Originating domain, e.g. chatgpt.com")
    timestamp: Timestamp = Field(default=None, description="ISO-8601 timestamp (informational)")


class AnalyzeResponse(BaseModel):
    blocked: bool = Field(..., description="Whether sensitive data was detected requiring action")
    risk_score: float = Field(..., ge=0.0, le=1.0, description="DLP Risk Score between 0.0 and 1.0")
    violations: List[ViolationItem] = Field(default_factory=list, description="List of detected DLP violations")
    redacted_prompt: Optional[str] = Field(default=None, description="Sanitized prompt containing placeholders")


class IncidentLogRequest(BaseModel):
    # Unknown fields (e.g. original_prompt from older extension builds) are silently dropped.
    model_config = {"extra": "ignore"}

    site: Text(255) = Field(..., description="Target site domain")
    violations: List[ViolationItem] = Field(default_factory=list, max_length=100, description="Violation metadata array")
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Calculated risk score")
    action: Literal["BLOCKED", "REDACTED", "JUSTIFIED", "CANCELLED"] = Field(..., description="Action taken")
    justification: Optional[Text(2000)] = Field(default=None, description="User explanation if JUSTIFIED")
    redacted_prompt: Optional[Text(100_000)] = Field(default=None, description="Sanitized prompt if REDACTED")
    timestamp: Timestamp = Field(default=None, description="ISO-8601 timestamp (informational)")

    @model_validator(mode="after")
    def justified_needs_reason(self):
        if self.action == "JUSTIFIED" and len((self.justification or "").strip()) < 10:
            raise ValueError("JUSTIFIED requires a justification of at least 10 characters")
        return self


class IncidentLogResponse(BaseModel):
    status: str = Field(default="ok")
    incident_id: int = Field(..., description="Database record ID")


class HealthResponse(BaseModel):
    status: str = Field(default="ok")
    version: str = Field(default=__version__)


class PolicyRule(BaseModel):
    id: str
    name: str
    type: str
    severity: str
    action: str
    description: str


class PoliciesResponse(BaseModel):
    rules: List[PolicyRule]
    fail_closed: bool = True


# -----------------------------------------------------------------------------
# Endpoints
# -----------------------------------------------------------------------------
@app.get("/", include_in_schema=False)
async def root_redirect():
    """Redirect root access to incident dashboard."""
    return RedirectResponse(url="/dashboard", status_code=status.HTTP_302_FOUND)


@app.get("/api/health", response_model=HealthResponse, tags=["Health"])
async def get_health():
    """
    Health check endpoint for Chrome Extension service worker and monitoring.
    """
    return HealthResponse(status="ok", version=__version__)


@app.get("/api/policies", response_model=PoliciesResponse, tags=["Policies"])
async def get_policies():
    """
    Returns active DLP policies and the fail_closed operational directive.
    """
    rules = [
        PolicyRule(
            id="TCKN_RULE",
            name="T.C. Kimlik Numarası Koruması",
            type="ALGORITHMIC_CHECKSUM",
            severity="HIGH",
            action="BLOCK",
            description="11 haneli TCKN tespiti, ilk hane sıfır kontrolü ve mod10/mod11 doğrulama algoritması."
        ),
        PolicyRule(
            id="CREDIT_CARD_RULE",
            name="Kredi Kartı Veri Sızıntısı Koruması",
            type="LUHN_CHECKSUM_AND_CONTEXT",
            severity="HIGH",
            action="BLOCK",
            description="13-19 haneli Luhn algoritması doğrulaması ve ±50 karakter bağlamsal anahtar kelime puanlaması."
        ),
        PolicyRule(
            id="API_KEY_RULE",
            name="API Anahtarı Koruması",
            type="PATTERN_MATCHING",
            severity="CRITICAL",
            action="BLOCK",
            description=("AWS (AKIA/ASIA, bağlamlı aws_secret_access_key), OpenAI (sk-proj/sk-svcacct/sk-admin), "
                         "Anthropic (sk-ant-), GitHub (ghp_/gho_/ghu_/ghs_/ghr_/github_pat_), Google (AIza), "
                         "Slack (xox*) ve Stripe (sk_live_/rk_live_) API anahtarı tespiti.")
        ),
        PolicyRule(
            id="IBAN_RULE",
            name="IBAN Koruması",
            type="ALGORITHMIC_CHECKSUM",
            severity="HIGH",
            action="BLOCK",
            description="TR IBAN tespiti ve mod-97 doğrulaması."
        ),
        PolicyRule(
            id="JWT_RULE",
            name="JWT Token Koruması",
            type="PATTERN_MATCHING",
            severity="HIGH",
            action="BLOCK",
            description="Üç parçalı (header.payload.signature) JSON Web Token tespiti."
        ),
        PolicyRule(
            id="PRIVATE_KEY_RULE",
            name="Özel Anahtar (PEM) Koruması",
            type="PATTERN_MATCHING",
            severity="CRITICAL",
            action="BLOCK",
            description="PEM biçimli özel anahtar bloklarının (BEGIN ... PRIVATE KEY) tespiti."
        ),
        PolicyRule(
            id="UNICODE_NORMALIZATION",
            name="Unicode Normalizasyonu",
            type="PREPROCESSING",
            severity="INFO",
            action="NORMALIZE",
            description="Tam genişlik rakamlar ve sıfır genişlikli karakterler analizden önce normalize edilir (kaçınma önleme)."
        ),
    ]
    return PoliciesResponse(rules=rules, fail_closed=True)


@app.post("/api/analyze", response_model=AnalyzeResponse, tags=["DLP Analysis"])
def analyze_prompt_endpoint(payload: AnalyzeRequest):
    """
    Analyzes prompt text for sensitive data (TCKN, credit cards, API keys, IBAN, JWT, PEM private keys),
    after Unicode normalization (full-width digits, zero-width characters).
    Returns violation list, risk score, and redacted prompt.
    """
    try:
        result = analyzer.analyze_prompt(payload.prompt, payload.site)
        return AnalyzeResponse(
            blocked=result.get("blocked", False),
            risk_score=result.get("risk_score", 0.0),
            violations=result.get("violations", []),
            redacted_prompt=result.get("redacted_prompt", None),
        )
    except Exception:
        logger.error("Error during prompt analysis", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Internal error")


def _scrub(text):
    """Re-mask client-supplied text: if the analyzer flags it, store its redacted form instead."""
    if text is None:
        return None
    result = analyzer.analyze_prompt(text)
    return result["redacted_prompt"] if result["blocked"] else text


@app.post("/api/log", response_model=IncidentLogResponse, tags=["Audit Logging"])
def log_incident_endpoint(payload: IncidentLogRequest):
    """
    Persists incident audit log with Fernet field-level encryption for sensitive fields.
    The server records its own timestamp; the client's one is only validated.
    The raw prompt is never stored (nor hashed); an original_prompt field is ignored.
    """
    try:
        incident_id = database.log_incident(
            site=payload.site,
            violations=[
                {**v.model_dump(exclude={"context_keywords"}), "value_masked": _scrub(v.value_masked)}
                for v in payload.violations
            ],
            risk_score=payload.risk_score,
            action=payload.action,
            justification=_scrub(payload.justification),
            redacted_prompt=_scrub(payload.redacted_prompt),
        )
        return IncidentLogResponse(status="ok", incident_id=incident_id)
    except Exception:
        logger.error("Failed to log incident", exc_info=True)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Internal error")


# Dashboard uses inline <script>/<style>, so 'unsafe-inline' is needed; everything else is locked down.
DASHBOARD_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",  # the page holds decrypted incidents: keep it out of the browser cache
}


@app.get("/dashboard", response_class=HTMLResponse, tags=["Dashboard"])
async def serve_dashboard(request: Request):
    """
    Renders the Jinja2 Incident Dashboard: stats and the latest 100 decrypted records, rendered once per request.
    """
    try:
        stats = database.get_stats()
        incidents = database.get_incidents(limit=100)
        return templates.TemplateResponse(
            request=request,
            name="dashboard.html",
            context={
                "stats": stats,
                "incidents": incidents,
                "version": __version__,
            },
            headers=DASHBOARD_HEADERS,
        )
    except Exception:
        logger.error("Error rendering dashboard", exc_info=True)
        return HTMLResponse(
            content="""
            <!DOCTYPE html>
            <html>
            <head><title>Dashboard Error - PromptSafe</title></head>
            <body style="font-family:sans-serif;padding:40px;background:#f8fafc;color:#1e293b;">
                <h1 style="color:#dc2626;">Dashboard Service Error</h1>
                <p>Failed to load incident audit dashboard. See server log for details.</p>
            </body>
            </html>
            """,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            headers=DASHBOARD_HEADERS,
        )


@app.get("/api/stats", tags=["Dashboard"])
async def get_dashboard_stats():
    """
    Returns aggregated audit metrics in JSON format.
    """
    return database.get_stats()


@app.get("/api/incidents", tags=["Dashboard"])
async def get_dashboard_incidents(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0, le=10**9),
):
    """
    Returns decrypted audit incident logs in JSON format.
    """
    return database.get_incidents(limit=limit, offset=offset)
