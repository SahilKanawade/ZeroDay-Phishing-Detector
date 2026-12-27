from collections import deque
import logging
import os
import threading
import time

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.app.services.domain_analyzer import analyze_domain
from backend.app.services.explainability import explain_prediction
from backend.app.services.feature_fusion import (
    build_model_feature_coverage,
    build_model_features,
)
from backend.app.services.html_analyzer import analyze_html
from backend.app.services.ml_predictor import predict_phishing
from backend.app.services.risk_engine import calculate_risk
from backend.app.services.threat_intelligence import (
    analyze_threat_intelligence,
)
from backend.app.services.url_analyzer import analyze_url
from backend.app.services.url_utils import sanitize_url


# ---------------------------------------------------------
# Logging Configuration
# ---------------------------------------------------------

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------
# Rate Limiting & Concurrency Limits
# ---------------------------------------------------------

def _positive_int_env(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
        return value if value > 0 else default
    except ValueError:
        return default


RATE_LIMIT_REQUESTS = _positive_int_env("RATE_LIMIT_REQUESTS", 30)
RATE_LIMIT_WINDOW_SECONDS = _positive_int_env("RATE_LIMIT_WINDOW_SECONDS", 60)
MAX_RATE_LIMIT_CLIENTS = 10000
MAX_CONCURRENT_SCANS = _positive_int_env("MAX_CONCURRENT_SCANS", 8)

_rate_limit_lock = threading.Lock()
_rate_limit_buckets: dict[str, deque[float]] = {}
_scan_semaphore = threading.BoundedSemaphore(MAX_CONCURRENT_SCANS)


def _check_rate_limit(client_key: str) -> int | None:
    """Return Retry-After seconds if rate-limited, else None."""
    now = time.monotonic()
    cutoff = now - RATE_LIMIT_WINDOW_SECONDS

    with _rate_limit_lock:
        if (
            client_key not in _rate_limit_buckets
            and len(_rate_limit_buckets) >= MAX_RATE_LIMIT_CLIENTS
        ):
            stale_keys = [
                key
                for key, timestamps in _rate_limit_buckets.items()
                if not timestamps or timestamps[-1] <= cutoff
            ]
            for key in stale_keys:
                _rate_limit_buckets.pop(key, None)
            if len(_rate_limit_buckets) >= MAX_RATE_LIMIT_CLIENTS:
                _rate_limit_buckets.pop(next(iter(_rate_limit_buckets)), None)

        bucket = _rate_limit_buckets.setdefault(client_key, deque())
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

        if len(bucket) >= RATE_LIMIT_REQUESTS:
            return max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - bucket[0])) + 1)

        bucket.append(now)
        return None


# ---------------------------------------------------------
# FastAPI Application
# ---------------------------------------------------------

app = FastAPI(
    title="Zero-Day Phishing Detector",
    description="AI-powered phishing website detection API",
    version="1.0.0",
)


# ---------------------------------------------------------
# CORS Configuration
# ---------------------------------------------------------

FRONTEND_URL = os.getenv("FRONTEND_URL", "").strip()

ALLOWED_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
]

if FRONTEND_URL:
    for origin in FRONTEND_URL.split(","):
        cleaned_origin = origin.strip().rstrip("/")
        if cleaned_origin and cleaned_origin not in ALLOWED_ORIGINS:
            ALLOWED_ORIGINS.append(cleaned_origin)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Accept"],
)


# ---------------------------------------------------------
# Request Model
# ---------------------------------------------------------

class URLRequest(BaseModel):
    url: str = Field(
        min_length=1,
        max_length=4096,
        description="HTTP or HTTPS URL to analyze",
    )


# ---------------------------------------------------------
# Root Endpoint
# ---------------------------------------------------------

@app.get("/")
def root():
    return {
        "project": "Zero-Day Phishing Detector",
        "status": "running",
    }


# ---------------------------------------------------------
# Health Check
# ---------------------------------------------------------

@app.get("/health")
def health():
    return {
        "status": "healthy",
    }


# ---------------------------------------------------------
# Main URL Analysis Endpoint
# ---------------------------------------------------------

@app.post("/analyze-url")
def analyze_website(request: URLRequest, http_request: Request):

    url = request.url.strip()

    if not url:
        raise HTTPException(
            status_code=422,
            detail="URL cannot be empty or contain only whitespace.",
        )

    client_host = (
        http_request.client.host
        if http_request.client and http_request.client.host
        else "unknown"
    )
    retry_after = _check_rate_limit(client_host)
    if retry_after is not None:
        raise HTTPException(
            status_code=429,
            detail="Too many analysis requests. Please wait and try again.",
            headers={"Retry-After": str(retry_after)},
        )

    if not _scan_semaphore.acquire(blocking=False):
        raise HTTPException(
            status_code=503,
            detail="Analysis capacity reached. Please retry shortly.",
        )

    try:

        # -------------------------------------------------
        # 1. URL ANALYSIS (validate before outbound I/O)
        # -------------------------------------------------

        try:
            url_features = analyze_url(url)
        except ValueError as exc:
            raise HTTPException(
                status_code=422,
                detail=str(exc),
            ) from exc

        # -------------------------------------------------
        # 2. DOMAIN / DNS ANALYSIS
        # -------------------------------------------------

        domain_features = analyze_domain(url)

        # -------------------------------------------------
        # 3. HTML / WEBPAGE ANALYSIS
        # -------------------------------------------------

        html_features = analyze_html(url)

        # -------------------------------------------------
        # 4. FEATURE FUSION & COVERAGE
        # -------------------------------------------------

        model_features = build_model_features(
            url_features,
            domain_features,
            html_features,
        )
        feature_coverage = build_model_feature_coverage(
            url_features,
            domain_features,
            html_features,
        )

        # -------------------------------------------------
        # 5. MACHINE LEARNING PREDICTION
        # -------------------------------------------------

        prediction = predict_phishing(
            model_features,
            unmeasured_features=feature_coverage.get("unavailable_features"),
            raw_url=url,
        )

        # -------------------------------------------------
        # 6. THREAT INTELLIGENCE
        # -------------------------------------------------

        threat_intelligence = analyze_threat_intelligence(url)

        # -------------------------------------------------
        # 7. HYBRID RISK ANALYSIS
        # -------------------------------------------------

        risk_assessment = calculate_risk(
            url_features,
            domain_features,
            html_features,
            prediction,
            threat_intelligence,
        )

        # -------------------------------------------------
        # 8. EXPLAINABLE AI
        # -------------------------------------------------

        explanation = explain_prediction(
            url_features,
            domain_features,
            html_features,
            prediction,
            threat_intelligence,
            model_features,
            unmeasured_features=feature_coverage.get("unavailable_features"),
            raw_url=url,
        )

        # -------------------------------------------------
        # 9. FINAL API RESPONSE
        # -------------------------------------------------

        # Never return URL credentials, query values, or
        # fragments to the frontend.
        safe_url = sanitize_url(url)

        return {
            "url": safe_url,
            "url_analysis": url_features,
            "domain_analysis": domain_features,
            "html_analysis": html_features,
            "model_features": model_features,
            "feature_coverage": feature_coverage,
            "prediction": prediction,
            "threat_intelligence": threat_intelligence,
            "risk_assessment": risk_assessment,
            "explanation": explanation,
        }

    except HTTPException:
        raise

    except Exception:
        logger.exception(
            "Unexpected error during URL analysis"
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Analysis could not be completed. "
                "Please try again later."
            ),
        )

    finally:
        _scan_semaphore.release()
