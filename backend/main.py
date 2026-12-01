"""
PromptSafe - Main FastAPI Service
Provides REST API endpoints, CORS handling, Pydantic data schemas,
DLP analyzer orchestration, SQLite audit logging, and Jinja2 incident dashboard.
"""

import logging
from pathlib import Path
from typing import List, Optional, Any
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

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
        logger.info("Subsystems initialized: AES-256 Encryption active, SQLite audit store ready.")
    except Exception as e:
        logger.critical(f"Failed to initialize backend subsystems: {e}", exc_info=True)
        raise e

    yield

    logger.info("PromptSafe service shutdown complete.")


# -----------------------------------------------------------------------------
# FastAPI App & Middleware
# -----------------------------------------------------------------------------
app = FastAPI(
    title="PromptSafe API",
    description="Enterprise Shadow AI DLP Detection, Audit & Incident Response Backend",
    version=__version__,
    lifespan=lifespan,
)

# CORS configuration supporting Chrome Extensions and standard GenAI platforms
ALLOWED_ORIGINS = [
    "https://chatgpt.com",
    "https://chat.openai.com",
    "https://claude.ai",
    "https://gemini.google.com",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
    "http://localhost",
    "http://127.0.0.1",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_origin_regex=r"^chrome-extension://.*",
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# -----------------------------------------------------------------------------
# Pydantic Schemas
# -----------------------------------------------------------------------------
class ViolationItem(BaseModel):
    type: str = Field(..., description="Violation category: TCKN, CREDIT_CARD, API_KEY")
    value_masked: str = Field(..., description="Masked snippet preview")
    confidence: str = Field(default="HIGH", description="Confidence level: HIGH, MEDIUM, LOW")
    context_keywords: List[str] = Field(default_factory=list, description="Matched contextual keyword triggers")


class AnalyzeRequest(BaseModel):
    prompt: str = Field(..., description="Raw prompt text entered by user")
    site: str = Field(default="unknown", description="Originating domain, e.g. chatgpt.com")
    timestamp: Optional[str] = Field(default=None, description="ISO-8601 UTC timestamp")


class AnalyzeResponse(BaseModel):
    blocked: bool = Field(..., description="Whether sensitive data was detected requiring action")
    risk_score: float = Field(..., ge=0.0, le=1.0, description="DLP Risk Score between 0.0 and 1.0")
    violations: List[ViolationItem] = Field(default_factory=list, description="List of detected DLP violations")
    redacted_prompt: Optional[str] = Field(default=None, description="Sanitized prompt containing placeholders")


class IncidentLogRequest(BaseModel):
    site: str = Field(..., description="Target site domain")
    original_prompt: Optional[str] = Field(default="", description="Original user prompt before action")
    violations: List[Any] = Field(default_factory=list, description="Violation metadata array")
    risk_score: float = Field(default=0.0, ge=0.0, le=1.0, description="Calculated risk score")
    action: str = Field(..., description="Action taken: BLOCKED, REDACTED, JUSTIFIED, CANCELLED")
    justification: Optional[str] = Field(default=None, description="User explanation if JUSTIFIED")
    redacted_prompt: Optional[str] = Field(default=None, description="Sanitized prompt if REDACTED")
    timestamp: Optional[str] = Field(default=None, description="ISO-8601 UTC timestamp")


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
            name="API Anahtarı ve Secret Token Koruması",
            type="PATTERN_MATCHING",
            severity="CRITICAL",
            action="BLOCK",
            description="OpenAI (sk-proj), AWS (AKIA/Secret), GitHub (ghp_), ve Google (AIza) API anahtarı tespiti."
        ),
    ]
    return PoliciesResponse(rules=rules, fail_closed=True)


@app.post("/api/analyze", response_model=AnalyzeResponse, tags=["DLP Analysis"])
async def analyze_prompt_endpoint(payload: AnalyzeRequest):
    """
    Analyzes prompt text for sensitive data (TCKN, Credit Cards, API Keys).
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
    except Exception as e:
        logger.error(f"Error during prompt analysis: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"DLP analysis engine failure: {str(e)}"
        )


@app.post("/api/log", response_model=IncidentLogResponse, tags=["Audit Logging"])
async def log_incident_endpoint(payload: IncidentLogRequest):
    """
    Persists incident audit log with AES-256 Fernet field-level encryption for sensitive fields.
    """
    try:
        incident_id = database.log_incident(
            site=payload.site,
            original_prompt=payload.original_prompt,
            violations=payload.violations,
            risk_score=payload.risk_score,
            action=payload.action,
            justification=payload.justification,
            redacted_prompt=payload.redacted_prompt,
            timestamp=payload.timestamp,
        )
        return IncidentLogResponse(status="ok", incident_id=incident_id)
    except Exception as e:
        logger.error(f"Failed to log incident: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to persist audit log: {str(e)}"
        )


@app.get("/dashboard", response_class=HTMLResponse, tags=["Dashboard"])
async def serve_dashboard(request: Request):
    """
    Renders the Jinja2 Incident Dashboard with live stats and decrypted audit records.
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
            }
        )
    except Exception as e:
        logger.error(f"Error rendering dashboard: {e}", exc_info=True)
        return HTMLResponse(
            content=f"""
            <!DOCTYPE html>
            <html>
            <head><title>Dashboard Error - PromptSafe</title></head>
            <body style="font-family:sans-serif;padding:40px;background:#f8fafc;color:#1e293b;">
                <h1 style="color:#dc2626;">⚠️ Dashboard Service Error</h1>
                <p>Failed to load incident audit dashboard: <code>{str(e)}</code></p>
                <button onclick="location.reload()" style="padding:8px 16px;cursor:pointer;">Retry</button>
            </body>
            </html>
            """,
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR
        )


@app.get("/api/stats", tags=["Dashboard"])
async def get_dashboard_stats():
    """
    Returns aggregated audit metrics in JSON format for client-side refresh.
    """
    return database.get_stats()


@app.get("/api/incidents", tags=["Dashboard"])
async def get_dashboard_incidents(limit: int = 100, offset: int = 0):
    """
    Returns decrypted audit incident logs in JSON format.
    """
    return database.get_incidents(limit=limit, offset=offset)
