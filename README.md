# Zero-Day Phishing Detector

An explainable hybrid phishing detection framework combining URL lexical/brand analysis, DNS inspection, SSRF-hardened webpage analysis, multi-provider opt-in threat intelligence + zero-day heuristics, a missing-aware **HistGradientBoosting ensemble** with per-URL local attribution, and an explainable hybrid risk engine.

## Architecture

```text
React + Vite Frontend (frontend/)
        |
        |  POST /analyze-url
        v
FastAPI Backend (backend/app/main.py)
  1. url_analyzer.py         — URL structure, port, encoding, brand/typosquatting
  2. domain_analyzer.py      — DNS resolution with non-public IP filtering
  3. html_analyzer.py        — DNS-pinned fetch (pinned_transport.py) + HTML parsing
  4. feature_fusion.py       — 30-feature UCI vector + live feature coverage stats
  5. ml_predictor.py         — 3-model HistGradientBoosting soft-voting ensemble
                               + leave-one-out local feature contributions
  6. threat_intelligence.py  — Zero-day local heuristics (entropy, homograph,
                               abused hosting, lures) + opt-in PhishTank,
                               URLhaus, OpenPhish local feed, Google Safe
                               Browsing v4, and RDAP domain age
  7. risk_engine.py          — Hybrid 0–100 score & 4-state verdict
  8. explainability.py       — Observed evidence, per-URL ML impact, warnings,
                               and out-of-fold permutation importances
```

## Key Security & Privacy Controls

- **SSRF protection** (`pinned_transport.py` & `html_analyzer.py`): DNS-pinned connections prevent DNS rebinding TOCTOU; only globally routable IPs (`is_global`) and ports `80`/`443` are permitted; manual redirect validation (`MAX_REDIRECTS = 5`) with canonicalized loop detection; `trust_env = False`; credentialed URLs and non-HTTP(S) schemes rejected; `Accept-Encoding: identity` with 2 MB streamed response limit and best-effort 20 s total budget; TLS hostname/SNI verification preserved.
- **URL privacy**: `url_utils.sanitize_url()` strips credentials, query values, and fragments before returning URLs from the API.
- **Opt-in threat intelligence**: All external providers (`PhishTank`, `URLhaus`, `OpenPhish`, `Google Safe Browsing`, `RDAP`) default to `false`. When enabled:
  - credentials and fragments are always stripped (query strings stripped unless `PHISHTANK_INCLUDE_QUERY=true`),
  - OpenPhish downloads the feed into memory and matches strictly locally (submitted URLs never leave the server),
  - RDAP transmits only the registrable domain,
  - provider responses are capped (1 MB API JSON / 4 MB OpenPhish feed) and cached with bounded TTLs.
- **API protections**: strict CORS (`allow_credentials=False`, explicit methods/headers), per-IP sliding-window rate limiting (`RATE_LIMIT_REQUESTS` / `RATE_LIMIT_WINDOW_SECONDS`), and bounded scan concurrency (`MAX_CONCURRENT_SCANS`).

## Machine Learning

The production artifact (`ml/models/phishing_model.pkl`, **1.30 MB**) is a single bundle loaded once and shared between `ml_predictor.py` and `explainability.py`, containing:
- a 3-model soft-voting **`HistGradientBoostingClassifier` ensemble** (`hgb_balanced`, `hgb_deep`, `hgb_regularized`, weights `[3, 2, 1]`),
- **23 measurable features** from the deduplicated, contradiction-free UCI Phishing Websites dataset (#327), trained with `NaN` missingness augmentation so unreachable pages or unverified TLS connections use native missing-value splits instead of biased zero-imputation,
- **out-of-fold permutation global feature importances**,
- an **OOF F1-tuned decision threshold** (`0.510`),
- and **leave-one-out per-URL local feature contributions** (`delta = P(phishing | x) - P(phishing | x_i = NaN)`) computed via a single vectorized batch call.

The 7 permanently unmeasured legacy UCI features (`domain_registration_length`, `age_of_domain`, `web_traffic`, `page_rank`, `google_index`, `links_pointing_to_page`, `statistical_report`) are excluded from the estimator while still disclosed in `KNOWN_UNAVAILABLE_FEATURES` and `feature_coverage`.

### 5-Fold Deduplicated Out-of-Fold CV (`ml/training/train_model.py`)

| Scenario | Accuracy | Precision | Recall | F1 | ROC-AUC | Brier | Log-Loss | Threshold |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Full (23 measurable) | 0.9676 | 0.9704 | 0.9614 | 0.9659 | 0.9951 | 0.0257 | 0.0891 | 0.510 |
| No TLS (`sslfinal_state = NaN`) | 0.9196 | 0.9337 | 0.8950 | 0.9139 | 0.9813 | 0.0538 | 0.1731 | 0.500 |
| URL + DNS only (HTML & TLS = `NaN`) | 0.7431 | 0.7071 | 0.7879 | 0.7453 | 0.8254 | 0.1666 | 0.4856 | 0.500 |

*Note: UCI #327 lacks domain/URL identifiers for domain-grouped CV and reflects historical feature distributions. Treat scores and probabilities as informational indicators, not absolute guarantees.*

## Threat Intelligence

- **Local zero-day heuristics (always enabled):** Shannon entropy & digit-ratio DGA detection, mixed-script Unicode homograph & punycode detection, 40+ high-abuse TLDs, commonly abused free-hosting/tunnel suffixes, categorized lure keywords (`credential`, `urgency`, `finance`, `account_recovery`), embedded open-redirect URL lures, and executable/archive download extensions.
- **Opt-in external feeds:** PhishTank, URLhaus (abuse.ch), OpenPhish community feed (local in-memory match), Google Safe Browsing v4, and RDAP domain age (`<30` / `<90` day detection).

## Local Setup

### Backend

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend/requirements-dev.txt
python -m uvicorn backend.app.main:app --reload
```

### Frontend

```powershell
cd frontend
npm install
npm run dev
```

Copy `frontend/.env.example` to `frontend/.env` and set `VITE_API_URL` to your backend URL.

## Environment Variables

| Variable | Default | Purpose |
|---|---|---|
| `FRONTEND_URL` | `""` | Additional allowed CORS origin |
| `LOG_LEVEL` | `INFO` | Python logging level |
| `PHISHTANK_ENABLED` | `false` | Opt-in PhishTank API lookup |
| `PHISHTANK_APP_KEY` | `""` | Optional PhishTank API key |
| `PHISHTANK_INCLUDE_QUERY` | `false` | Include query string in external URL lookups |
| `URLHAUS_ENABLED` | `false` | Opt-in abuse.ch URLhaus lookup |
| `URLHAUS_AUTH_KEY` | `""` | Optional URLhaus `Auth-Key` header |
| `OPENPHISH_ENABLED` | `false` | Opt-in OpenPhish feed (local matching) |
| `SAFE_BROWSING_ENABLED` | `false` | Opt-in Google Safe Browsing v4 lookup |
| `GOOGLE_SAFE_BROWSING_API_KEY` | `""` | API key for Google Safe Browsing v4 |
| `RDAP_ENABLED` | `false` | Opt-in RDAP domain age check (domain only) |
| `RATE_LIMIT_REQUESTS` | `30` | Max `/analyze-url` requests per window per client IP |
| `RATE_LIMIT_WINDOW_SECONDS` | `60` | Rate-limit sliding window duration |
| `MAX_CONCURRENT_SCANS` | `8` | Max concurrent `/analyze-url` executions |
| `VITE_API_URL` | `http://127.0.0.1:8000` | Backend API base URL for the frontend |

## Verification

```powershell
# Backend tests
python -m pytest -q

# Frontend lint & build
cd frontend
npm run lint
npm run build

# Retrain upgraded ensemble bundle
python ml/training/train_model.py

# Smoke-check saved model artifact
python ml/evaluation/evaluate_saved_model.py
```

## Author & License

Copyright © 2026 Sahil Kanawade. All Rights Reserved. See [LICENSE](LICENSE).
