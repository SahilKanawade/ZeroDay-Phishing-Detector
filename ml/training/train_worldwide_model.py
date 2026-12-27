import hashlib
from pathlib import Path
import random
import re
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    f1_score,
    log_loss,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler

from backend.app.services.url_analyzer import get_registrable_domain
from backend.app.services.url_ml_features import (
    URL_NUMERIC_FEATURES,
    extract_url_representation,
)


BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "dataset" / "raw"
MODEL_DIR = BASE_DIR / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.pkl"
FEED_INDEX_PATH = MODEL_DIR / "active_phish_index.pkl"

RANDOM_STATE = 42
MAX_PHISHING_SAMPLES = 90000
MAX_LEGIT_SAMPLES = 90000
MAX_URLS_PER_REG_DOMAIN = 3

# Shared hosting/platform suffixes — never add bare parent domains to the
# local phishing blocklist index; only exact attacker subdomains/URLs match.
SHARED_PLATFORM_SUFFIXES = {
    "pages.dev",
    "workers.dev",
    "weebly.com",
    "weeblysite.com",
    "000webhostapp.com",
    "github.io",
    "gitlab.io",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "firebaseapp.com",
    "web.app",
    "blogspot.com",
    "wordpress.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "googleapis.com",
    "googleusercontent.com",
    "google.com",
    "sites.google.com",
    "docs.google.com",
    "drive.google.com",
    "forms.gle",
    "trycloudflare.com",
    "ngrok-free.app",
    "ngrok.io",
    "duckdns.org",
    "ddns.net",
    "no-ip.org",
    "repl.co",
    "glitch.me",
    "byethost7.com",
    "c1.biz",
    "wixsite.com",
    "sharepoint.com",
    "office.com",
    "live.com",
    "discord.com",
    "t.me",
    "bit.ly",
    "tinyurl.com",
    "u.gy",
}

_VALID_HOST_RE = re.compile(r"^[a-z0-9.-]+\.[a-z]{2,24}$")

_REALISTIC_BENIGN_SUBDOMAINS = [
    "", "", "", "", "", "www.", "www.", "www.",
    "accounts.", "login.", "support.", "docs.", "blog.", "help.", "app.", "portal.", "mail.", "shop.",
]

_BENIGN_SECTIONS = [
    "about", "contact", "pricing", "products", "features", "help", "support",
    "docs", "documentation", "blog", "news", "articles", "careers", "login",
    "signin", "account", "settings", "profile", "dashboard", "search", "api",
    "v1", "v2", "v3", "en", "en-us", "en-gb", "de", "fr", "gp", "css", "wiki",
    "questions", "courses", "category", "shop", "store", "item", "page", "guide",
    "reference", "library", "releases", "status", "privacy", "terms", "download",
    "community", "forum", "resources", "solutions", "customers", "partners",
    "press", "events", "webinars", "tutorials", "learn", "getting-started",
    "index", "home", "homepage", "overview", "summary", "details", "view",
    "archive", "2024", "2025", "2026", "01", "05", "12", "3", "4",
]
_BENIGN_EXTENSIONS = ["", "", "", "", "", "", ".html", ".htm", ".php", ".aspx"]
_BENIGN_QUERY_KEYS = [
    "q", "page", "id", "lang", "ref", "sort", "tab", "category", "p", "v", "s",
]


def _random_benign_path(rng: random.Random) -> str:
    roll = rng.random()
    if roll < 0.45:
        return "/"
    depth = rng.choices([1, 2, 3, 4], weights=[40, 32, 18, 10])[0]
    parts = []
    for _ in range(depth):
        if rng.random() < 0.22:
            parts.append(str(rng.randint(1, 999999)))
        elif rng.random() < 0.18:
            # realistic slug like "how-to-install" or "world-123456"
            a = rng.choice(_BENIGN_SECTIONS)
            b = rng.choice(_BENIGN_SECTIONS)
            parts.append(f"{a}-{b}")
        else:
            parts.append(rng.choice(_BENIGN_SECTIONS))
    ext = rng.choice(_BENIGN_EXTENSIONS)
    path = "/" + "/".join(parts) + (ext if parts else "")
    if rng.random() < 0.22:
        n_params = rng.randint(1, 3)
        pairs = [
            f"{rng.choice(_BENIGN_QUERY_KEYS)}={rng.choice(_BENIGN_SECTIONS + [str(rng.randint(1, 999))])}"
            for _ in range(n_params)
        ]
        path += "?" + "&".join(pairs)
    return path


def _hash64(value: str) -> np.uint64:
    digest = hashlib.blake2b(value.encode("utf-8", errors="ignore"), digest_size=8).digest()
    return np.uint64(int.from_bytes(digest, "big"))


def _clean_domain(raw: str) -> str:
    host = raw.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if not host or " " in host or "/" in host or ":" in host:
        return ""
    if not _VALID_HOST_RE.match(host):
        return ""
    return host


def _load_tranco() -> list[str]:
    path = RAW_DIR / "tranco_top1m.csv"
    domains = []
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        parts = line.split(",", 1)
        if len(parts) == 2:
            dom = _clean_domain(parts[1])
            if dom:
                domains.append(dom)
    return domains


def build_local_phish_index(tranco_top_roots: set[str]):
    """Build compact exact-host + exact-URL hash index from worldwide active feeds."""
    host_hashes = set()
    url_hashes = set()
    sources = {}

    def add_host(host: str):
        host = host.strip().lower().rstrip(".")
        if host.startswith("www."):
            host = host[4:]
        if not host or host in SHARED_PLATFORM_SUFFIXES or host in tranco_top_roots:
            return
        if not _VALID_HOST_RE.match(host):
            return
        host_hashes.add(_hash64(host))

    def add_url(url: str):
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            return
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").rstrip(".").lower()
            if host.startswith("www."):
                host = host[4:]
            path = (parsed.path or "").rstrip("/")
            if not host:
                return
            if path:
                url_hashes.add(_hash64(f"{host}{path.lower()}"))
            elif host not in SHARED_PLATFORM_SUFFIXES and host not in tranco_top_roots:
                host_hashes.add(_hash64(host))
        except ValueError:
            pass

    for fn in ("openphish.txt", "openphish_github.txt"):
        p = RAW_DIR / fn
        if p.exists():
            lines = [l.strip() for l in p.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
            for line in lines:
                add_url(line)
            sources[fn] = len(lines)

    p_links = RAW_DIR / "phishing_db_links_coza.txt"
    if p_links.exists():
        lines = [l.strip() for l in p_links.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip()]
        for line in lines:
            add_url(line)
        sources[p_links.name] = len(lines)

    for fn in ("phishing_db_domains_coza.txt", "phishing_army.txt"):
        p = RAW_DIR / fn
        if p.exists():
            lines = [
                l.strip()
                for l in p.read_text(encoding="utf-8", errors="ignore").splitlines()
                if l.strip() and not l.startswith("#")
            ]
            for line in lines:
                add_host(line)
            sources[fn] = len(lines)

    host_arr = np.sort(np.fromiter(host_hashes, dtype=np.uint64, count=len(host_hashes)))
    url_arr = np.sort(np.fromiter(url_hashes, dtype=np.uint64, count=len(url_hashes)))

    index = {
        "schema_version": 1,
        "hash_algo": "blake2b_8",
        "host_hashes": host_arr,
        "url_hashes": url_arr,
        "host_count": int(len(host_arr)),
        "url_count": int(len(url_arr)),
        "sources": sources,
    }
    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(index, FEED_INDEX_PATH, compress=3)
    size_mb = FEED_INDEX_PATH.stat().st_size / (1024 * 1024)
    print(
        f"Saved local worldwide phishing hash index to {FEED_INDEX_PATH} "
        f"({size_mb:.2f} MB; {len(host_arr):,} hosts, {len(url_arr):,} URLs)"
    )


def build_training_corpus(rng: random.Random, tranco: list[str], tranco_top_roots: set[str]):
    """Construct a balanced, shortcut-free, worldwide phishing + legitimate corpus."""
    phish_urls = []
    phish_seen = set()
    phish_domain_counts: dict[str, int] = {}

    def consider_phish(url: str):
        if not url or len(url) > 2048:
            return
        try:
            parsed = urlsplit(url)
            host = (parsed.hostname or "").rstrip(".").lower()
        except ValueError:
            return
        if not host or host in tranco_top_roots:
            return
        key = (host[4:] if host.startswith("www.") else host) + (parsed.path or "").rstrip("/").lower()
        if key in phish_seen:
            return
        reg = get_registrable_domain(host)
        if not reg:
            return
        if reg not in SHARED_PLATFORM_SUFFIXES and phish_domain_counts.get(reg, 0) >= MAX_URLS_PER_REG_DOMAIN:
            return
        if reg in SHARED_PLATFORM_SUFFIXES and phish_domain_counts.get(host, 0) >= 2:
            return
        phish_seen.add(key)
        phish_domain_counts[reg if reg not in SHARED_PLATFORM_SUFFIXES else host] = (
            phish_domain_counts.get(reg if reg not in SHARED_PLATFORM_SUFFIXES else host, 0) + 1
        )
        phish_urls.append(url)

    # Priority 1: real full phishing URLs (OpenPhish + Phishing.Database active links)
    for fn in ("openphish.txt", "openphish_github.txt", "phishing_db_links_coza.txt"):
        p = RAW_DIR / fn
        if p.exists():
            lines = [l.strip() for l in p.read_text(encoding="utf-8", errors="ignore").splitlines() if l.strip().startswith(("http://", "https://"))]
            for u in lines:
                consider_phish(u)

    # Priority 2: active worldwide phishing domains (Phishing.Database + Phishing Army)
    domain_pool = []
    for fn in ("phishing_db_domains_coza.txt", "phishing_army.txt"):
        p = RAW_DIR / fn
        if p.exists():
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                if not line or line.startswith("#"):
                    continue
                dom = _clean_domain(line)
                if dom:
                    domain_pool.append(dom)

    rng.shuffle(domain_pool)
    for dom in domain_pool:
        if len(phish_urls) >= MAX_PHISHING_SAMPLES:
            break
        consider_phish(f"https://{dom}/")

    if len(phish_urls) > MAX_PHISHING_SAMPLES:
        rng.shuffle(phish_urls)
        phish_urls = phish_urls[:MAX_PHISHING_SAMPLES]

    # Legitimate URLs: stratify across top 20K, 20K-200K, and 200K-1M Tranco ranks
    # so obscure valid sites aren't penalized, and mix realistic benign paths/subdomains.
    phish_domains = set()
    for u in phish_urls:
        try:
            h = (urlsplit(u).hostname or "").rstrip(".").lower()
            if h:
                phish_domains.add(h[4:] if h.startswith("www.") else h)
        except ValueError:
            pass

    legit_candidates_top = [d for d in tranco[:20000] if d not in phish_domains]
    legit_candidates_mid = [d for d in tranco[20000:200000] if d not in phish_domains]
    legit_candidates_tail = [d for d in tranco[200000:] if d not in phish_domains]
    rng.shuffle(legit_candidates_top)
    rng.shuffle(legit_candidates_mid)
    rng.shuffle(legit_candidates_tail)

    target_legit = min(len(phish_urls), MAX_LEGIT_SAMPLES)
    n_top = min(len(legit_candidates_top), int(target_legit * 0.25))
    n_mid = min(len(legit_candidates_mid), int(target_legit * 0.35))
    n_tail = target_legit - n_top - n_mid

    selected_legit = (
        legit_candidates_top[:n_top]
        + legit_candidates_mid[:n_mid]
        + legit_candidates_tail[:n_tail]
    )
    legit_urls = []
    for dom in selected_legit:
        sub = rng.choice(_REALISTIC_BENIGN_SUBDOMAINS)
        path = _random_benign_path(rng)
        # Never prepend extra subdomain onto an existing multi-label domain
        host = f"{sub}{dom}" if dom.count(".") <= 1 or sub in ("", "www.") else dom
        legit_urls.append(f"https://{host}{path}")

    urls = phish_urls + legit_urls
    labels = np.array([-1] * len(phish_urls) + [1] * len(legit_urls), dtype=int)
    print(f"Built corpus: {len(phish_urls):,} phishing + {len(legit_urls):,} legitimate = {len(urls):,} URLs")
    return urls, labels


def fit_platt_calibrator(raw_scores: np.ndarray, y_binary: np.ndarray) -> tuple[float, float]:
    """Fit logistic (Platt) scaling: P(phish) = sigmoid(a * logit(p) + b)."""
    eps = 1e-5
    clipped = np.clip(raw_scores, eps, 1 - eps)
    logits = np.log(clipped / (1 - clipped)).reshape(-1, 1)
    cal = LogisticRegression(C=1.0, max_iter=500)
    cal.fit(logits, y_binary)
    return float(cal.coef_[0][0]), float(cal.intercept_[0])


def apply_platt(raw_scores: np.ndarray, a: float, b: float) -> np.ndarray:
    eps = 1e-5
    clipped = np.clip(raw_scores, eps, 1 - eps)
    logits = np.log(clipped / (1 - clipped))
    return 1.0 / (1.0 + np.exp(-(a * logits + b)))


def main():
    rng = random.Random(RANDOM_STATE)
    print("Loading Tranco Top 1M...")
    tranco = _load_tranco()
    print(f"Loaded {len(tranco):,} clean Tranco domains")
    tranco_top_roots = set(tranco[:25000])

    print("\nBuilding compact local worldwide phishing hash index...")
    build_local_phish_index(tranco_top_roots)

    print("\nBuilding balanced worldwide URL corpus...")
    urls, labels = build_training_corpus(rng, tranco, tranco_top_roots)

    print("Extracting shortcut-free URL features...")
    texts = []
    numeric_rows = []
    groups = []
    for url in urls:
        text, num, reg = extract_url_representation(url)
        texts.append(text)
        numeric_rows.append(num)
        # Group by exact subdomain for shared platforms, else registrable domain.
        try:
            host = (urlsplit(url).hostname or "").rstrip(".").lower()
        except ValueError:
            host = reg
        groups.append(host if reg in SHARED_PLATFORM_SUFFIXES else (reg or host))

    X_num = np.asarray(numeric_rows, dtype=np.float32)
    groups = np.asarray(groups)
    y_bin = (labels == -1).astype(int)

    # Strict 70 / 15 / 15 domain-grouped split (train / calibration / test)
    gss1 = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=RANDOM_STATE)
    train_idx, temp_idx = next(gss1.split(X_num, y_bin, groups))
    gss2 = GroupShuffleSplit(n_splits=1, test_size=0.50, random_state=RANDOM_STATE + 1)
    cal_rel, test_rel = next(gss2.split(X_num[temp_idx], y_bin[temp_idx], groups[temp_idx]))
    cal_idx = temp_idx[cal_rel]
    test_idx = temp_idx[test_rel]

    print(
        f"Domain-grouped split: train={len(train_idx):,}, cal={len(cal_idx):,}, test={len(test_idx):,} "
        f"(unique domains: {len(set(groups[train_idx])):,} / {len(set(groups[cal_idx])):,} / {len(set(groups[test_idx])):,})"
    )

    # Verify zero domain overlap across splits
    assert not (set(groups[train_idx]) & set(groups[test_idx])), "Domain leak between train and test!"
    assert not (set(groups[cal_idx]) & set(groups[test_idx])), "Domain leak between cal and test!"

    print("\nTraining Model A: Char n-gram TF-IDF + scaled numeric LogisticRegression...")
    vectorizer = TfidfVectorizer(
        analyzer="char_wb",
        ngram_range=(3, 5),
        min_df=8,
        max_features=35000,
        sublinear_tf=True,
        dtype=np.float32,
    )
    X_tr_txt = vectorizer.fit_transform([texts[i] for i in train_idx])
    X_cal_txt = vectorizer.transform([texts[i] for i in cal_idx])
    X_te_txt = vectorizer.transform([texts[i] for i in test_idx])

    scaler = StandardScaler()
    X_tr_num_s = scaler.fit_transform(X_num[train_idx])
    X_cal_num_s = scaler.transform(X_num[cal_idx])
    X_te_num_s = scaler.transform(X_num[test_idx])

    X_tr_comb = hstack([X_tr_txt, csr_matrix(X_tr_num_s)], format="csr")
    X_cal_comb = hstack([X_cal_txt, csr_matrix(X_cal_num_s)], format="csr")
    X_te_comb = hstack([X_te_txt, csr_matrix(X_te_num_s)], format="csr")

    lr = LogisticRegression(C=1.5, max_iter=500, solver="lbfgs")
    lr.fit(X_tr_comb, y_bin[train_idx])
    p_lr_cal = lr.predict_proba(X_cal_comb)[:, 1]
    p_lr_te = lr.predict_proba(X_te_comb)[:, 1]

    print("Training Model B: HistGradientBoostingClassifier on 41 engineered URL features...")
    hgb = HistGradientBoostingClassifier(
        max_iter=250,
        learning_rate=0.06,
        max_leaf_nodes=31,
        min_samples_leaf=40,
        l2_regularization=2.0,
        random_state=RANDOM_STATE,
    )
    hgb.fit(X_num[train_idx], y_bin[train_idx])
    p_hgb_cal = hgb.predict_proba(X_num[cal_idx])[:, 1]
    p_hgb_te = hgb.predict_proba(X_num[test_idx])[:, 1]

    # Blend & Platt-calibrate on domain-disjoint calibration split
    raw_cal = 0.60 * p_lr_cal + 0.40 * p_hgb_cal
    raw_te = 0.60 * p_lr_te + 0.40 * p_hgb_te

    platt_a, platt_b = fit_platt_calibrator(raw_cal, y_bin[cal_idx])
    p_te = apply_platt(raw_te, platt_a, platt_b)

    # Report metrics on STRICT domain-disjoint test set
    def report(name: str, probs: np.ndarray, thr: float = 0.5):
        preds = (probs >= thr).astype(int)
        print(
            f"  {name:<18} | acc={accuracy_score(y_bin[test_idx], preds):.4f} "
            f"bacc={balanced_accuracy_score(y_bin[test_idx], preds):.4f} "
            f"prec={precision_score(y_bin[test_idx], preds):.4f} "
            f"rec={recall_score(y_bin[test_idx], preds):.4f} "
            f"f1={f1_score(y_bin[test_idx], preds):.4f} "
            f"auc={roc_auc_score(y_bin[test_idx], probs):.4f} "
            f"brier={brier_score_loss(y_bin[test_idx], probs):.4f} "
            f"ll={log_loss(y_bin[test_idx], np.clip(probs, 1e-6, 1-1e-6)):.4f}"
        )

    print("\nSTRICT DOMAIN-DISJOINT TEST RESULTS")
    report("LR (TF-IDF+num)", p_lr_te)
    report("HGB (numeric)", p_hgb_te)
    report("Blend (uncal)", raw_te)
    report("Blend (Platt cal)", p_te)

    # Tune threshold on calibration split
    p_cal = apply_platt(raw_cal, platt_a, platt_b)
    best_thr, best_f1 = 0.5, -1.0
    for thr in np.linspace(0.35, 0.65, 61):
        score = f1_score(y_bin[cal_idx], (p_cal >= thr).astype(int))
        if score > best_f1:
            best_f1 = score
            best_thr = float(thr)
    best_thr = round(best_thr, 3)

    preds_te = (p_te >= best_thr).astype(int)
    print(f"\nTuned threshold: {best_thr:.3f}")
    print(
        classification_report(
            np.where(y_bin[test_idx] == 1, -1, 1),
            np.where(preds_te == 1, -1, 1),
            labels=[-1, 1],
            target_names=["Phishing", "Legitimate"],
        )
    )
    print("Confusion matrix (rows=actual, cols=pred; order: Phishing -1, Legit +1):")
    print(confusion_matrix(np.where(y_bin[test_idx] == 1, -1, 1), np.where(preds_te == 1, -1, 1), labels=[-1, 1]))

    # Sanity check real-world phishing + legitimate URLs (never seen in UCI!)
    print("\nREAL-WORLD SANITY CHECK:")
    sanity_urls = [
        "https://paypal.com.evil.xyz/login",
        "https://paypa1.top/verify",
        "https://login.microsoft.attacker.tk/password",
        "https://secure-paypal-login.xyz/verify",
        "https://xk9z2m4p7q1w.trycloudflare.com/urgent-login",
        "http://192.0.2.1/login",
        "https://0000000000c0.x9xcax2a.workers.dev",
        "https://aramex.track-ek.com/",
        "https://google.com",
        "https://support.google.com/accounts/login",
        "https://www.amazon.in/gp/css/homepage.html",
        "https://github.com/login",
        "https://www.usa.gov",
        "https://docs.python.org/3/",
        "https://en.wikipedia.org/wiki/Python_(programming_language)",
        "https://stackoverflow.com/questions/12345/how-to-parse-url",
        "https://www.bbc.co.uk/news/world-12345678",
        "https://example.com",
    ]
    for u in sanity_urls:
        txt, num, _ = extract_url_representation(u)
        xv = hstack([vectorizer.transform([txt]), csr_matrix(scaler.transform([num]))], format="csr")
        pl = float(lr.predict_proba(xv)[0, 1])
        ph = float(hgb.predict_proba([num])[0, 1])
        raw = 0.60 * pl + 0.40 * ph
        prob = float(apply_platt(np.array([raw]), platt_a, platt_b)[0])
        lbl = "PHISHING" if prob >= best_thr else "LEGIT"
        print(f"  {u:<56} -> {lbl:<8} phish_p={prob:.4f} (lr={pl:.3f}, hgb={ph:.3f})")

    # Global feature importance approximation from absolute standardized LR weights
    # (for the 41 numeric features, normalized to sum=1 for UI display).
    num_coefs = np.abs(lr.coef_[0, -len(URL_NUMERIC_FEATURES):])
    if num_coefs.sum() > 0:
        num_coefs = num_coefs / num_coefs.sum()

    bundle = {
        "schema_version": 3,
        "model_type": "Worldwide Hybrid (TF-IDF Logistic + HGB, Platt-calibrated)",
        "vectorizer": vectorizer,
        "scaler": scaler,
        "lr_model": lr,
        "hgb_model": hgb,
        "blend_weights": [0.60, 0.40],
        "platt_a": platt_a,
        "platt_b": platt_b,
        "numeric_features": URL_NUMERIC_FEATURES,
        "feature_importances": num_coefs.tolist(),
        "importance_method": "standardized_linear_magnitude_on_worldwide_urls",
        "optimal_threshold": best_thr,
        "training_corpus_size": len(urls),
        "cv_metrics": {
            "domain_disjoint_test": {
                "accuracy": round(float(accuracy_score(y_bin[test_idx], preds_te)), 4),
                "balanced_accuracy": round(float(balanced_accuracy_score(y_bin[test_idx], preds_te)), 4),
                "precision": round(float(precision_score(y_bin[test_idx], preds_te)), 4),
                "recall": round(float(recall_score(y_bin[test_idx], preds_te)), 4),
                "f1": round(float(f1_score(y_bin[test_idx], preds_te)), 4),
                "roc_auc": round(float(roc_auc_score(y_bin[test_idx], p_te)), 4),
                "brier": round(float(brier_score_loss(y_bin[test_idx], p_te)), 4),
                "log_loss": round(float(log_loss(y_bin[test_idx], np.clip(p_te, 1e-6, 1 - 1e-6))), 4),
                "threshold": best_thr,
            }
        },
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, MODEL_PATH, compress=3)
    size_mb = MODEL_PATH.stat().st_size / (1024 * 1024)
    print(f"\nSaved v3 worldwide hybrid model bundle to {MODEL_PATH} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
