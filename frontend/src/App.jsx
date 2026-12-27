import { useEffect, useMemo, useRef, useState } from "react";
import NetworkBackground from "./NetworkBackground";
import "./index.css";

const API_URL = (import.meta.env.VITE_API_URL || "http://127.0.0.1:8000").replace(/\/+$/, "");
const IS_LOCAL_API = /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?(\/|$)/i.test(API_URL);
const THEME_STORAGE_KEY = "zeroday_theme";
const HISTORY_STORAGE_KEY = "zeroday_recent_scans";

const EXAMPLE_URLS = [
  { label: "github.com/login", url: "https://github.com/login", risky: false },
  { label: "docs.python.org/3/", url: "https://docs.python.org/3/", risky: false },
  { label: "paypa1.top/verify", url: "https://paypa1.top/verify", risky: true },
  { label: "paypal.com.evil.xyz", url: "https://paypal.com.evil.xyz/login", risky: true },
];

const LOADING_STAGES = [
  "Parsing URL structure & brand lookalikes",
  "Resolving DNS & inspecting webpage TLS/HTML",
  "Scoring worldwide threat-intelligence feeds",
  "Running calibrated hybrid ML ensemble",
];

const REPORT_TABS = [
  { id: "all", label: "All sections" },
  { id: "technical", label: "Technical" },
  { id: "brand", label: "Brand" },
  { id: "explainability", label: "Explainability" },
  { id: "ml", label: "Model & impact" },
];

const VERDICTS = {
  likely_malicious: {
    label: "Likely malicious",
    badge: "HIGH RISK",
    tone: "danger",
    description: "The combined analysis found strong indicators associated with malicious activity.",
  },
  suspicious: {
    label: "Suspicious",
    badge: "SUSPICIOUS",
    tone: "warning",
    description: "Suspicious indicators were identified. Avoid interacting with this website until it is verified.",
  },
  inconclusive: {
    label: "Inconclusive",
    badge: "REVIEW REQUIRED",
    tone: "neutral",
    description: "There is not enough verified evidence to classify this website safely.",
  },
  likely_legitimate: {
    label: "Likely legitimate",
    badge: "LIKELY SAFE",
    tone: "success",
    description: "The available evidence supports a likely legitimate classification. This is not a guarantee of safety.",
  },
};

const array = (value) => (Array.isArray(value) ? value : []);
const display = (value, fallback = "Not available") => {
  if (value === null || value === undefined || value === "") return fallback;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) {
    if (!value.length) return "None";
    return value
      .map((item) =>
        item && typeof item === "object" ? JSON.stringify(item) : String(item)
      )
      .join(", ");
  }
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
};
const percent = (value) => {
  if (typeof value !== "number" || !Number.isFinite(value)) return "Not available";
  if (value >= 0.995) return ">99.5%";
  if (value <= 0.005) return "<0.5%";
  return `${(value * 100).toFixed(1)}%`;
};

const formatReputationStatus = (status) => {
  const labels = {
    confirmed_phishing: "Confirmed match",
    unverified: "Unverified listing",
    not_found: "Not found",
    not_checked: "Disabled",
    unavailable: "Unavailable",
  };
  return labels[status] || display(status, "Not checked");
};

const formatMatchType = (matchType) => {
  const labels = {
    brand_token_in_hostname: "Brand token in hostname",
    digit_substitution: "Digit-substitution lookalike",
    possible_one_character_typo: "Possible one-character typo",
    government_impersonation_pattern: "Government impersonation pattern",
  };
  return labels[matchType] || display(matchType, "Hostname match");
};

function getInitialTheme() {
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Ignore storage access errors.
  }
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

function loadRecentScans() {
  try {
    const raw = window.localStorage.getItem(HISTORY_STORAGE_KEY);
    const parsed = raw ? JSON.parse(raw) : [];
    return Array.isArray(parsed) ? parsed.slice(0, 5) : [];
  } catch {
    return [];
  }
}

function fetchWithTimeout(resource, options = {}, timeoutMs = 15000, externalSignal) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("Request timed out")), timeoutMs);
  const onAbort = () => controller.abort(externalSignal?.reason);
  if (externalSignal) {
    if (externalSignal.aborted) {
      clearTimeout(timer);
      controller.abort(externalSignal.reason);
    } else {
      externalSignal.addEventListener("abort", onAbort, { once: true });
    }
  }
  return fetch(resource, { ...options, signal: controller.signal }).finally(() => {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener("abort", onAbort);
    }
  });
}

function App() {
  const [theme, setTheme] = useState(getInitialTheme);
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [loadingStage, setLoadingStage] = useState(0);
  const [error, setError] = useState("");
  const [apiStatus, setApiStatus] = useState("waking"); // "waking" | "online" | "offline"
  const [activeTab, setActiveTab] = useState("all");
  const [copied, setCopied] = useState(false);
  const [recentScans, setRecentScans] = useState(loadRecentScans);
  const activeScanRef = useRef(null);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage access errors.
    }
  }, [theme]);

  useEffect(() => {
    let active = true;
    let timer = 0;

    const wakeAndCheck = async (attempt = 0) => {
      if (!active) return;
      if (document.hidden && attempt === 0) {
        timer = window.setTimeout(() => wakeAndCheck(0), 15000);
        return;
      }

      try {
        // Give cold-starting cloud backends (e.g. Render free tier) up to 60s to wake.
        const response = await fetchWithTimeout(`${API_URL}/health`, {}, 60000);
        if (!response.ok) throw new Error("API unavailable");
        const data = await response.json();
        if (!active) return;
        if (data.status === "healthy") {
          setApiStatus("online");
          // Light keep-alive poll while the tab stays open.
          timer = window.setTimeout(() => wakeAndCheck(0), 60000);
          return;
        }
        throw new Error("Unhealthy response");
      } catch {
        if (!active) return;
        // Retry quickly up to 4 times while waking a sleeping server before marking offline.
        if (attempt < 4) {
          setApiStatus("waking");
          timer = window.setTimeout(() => wakeAndCheck(attempt + 1), 4000);
        } else {
          setApiStatus("offline");
          timer = window.setTimeout(() => wakeAndCheck(0), 20000);
        }
      }
    };

    wakeAndCheck(0);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, []);

  useEffect(() => {
    if (!loading) return;
    const timer = setInterval(() => {
      setLoadingStage((prev) => Math.min(prev + 1, LOADING_STAGES.length - 1));
    }, 650);
    return () => clearInterval(timer);
  }, [loading]);

  useEffect(() => () => activeScanRef.current?.abort(), []);

  const saveRecentScan = (data) => {
    const entry = {
      url: data.url || "",
      verdict: String(data.risk_assessment?.verdict || "inconclusive").toLowerCase(),
      riskScore: Number.isFinite(Number(data.risk_assessment?.risk_score))
        ? Number(data.risk_assessment.risk_score)
        : 0,
    };
    if (!entry.url) return;
    setRecentScans((prev) => {
      const next = [entry, ...prev.filter((item) => item.url !== entry.url)].slice(0, 5);
      try {
        window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Ignore storage errors.
      }
      return next;
    });
  };

  const runScan = async (targetUrl) => {
    const cleaned = String(targetUrl || "").trim();
    if (!cleaned) {
      setError("Enter a website URL to begin the security assessment.");
      return;
    }
    setUrl(cleaned);
    activeScanRef.current?.abort();
    const controller = new AbortController();
    activeScanRef.current = controller;

    setLoading(true);
    setLoadingStage(0);
    setError("");
    setResult(null);
    setActiveTab("all");
    setCopied(false);

    try {
      const response = await fetchWithTimeout(
        `${API_URL}/analyze-url`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: cleaned }),
        },
        60000,
        controller.signal
      );
      if (!response.ok) {
        let message = "The analysis request failed.";
        try {
          const data = await response.json();
          message = data.detail || message;
        } catch {
          // Keep the default message.
        }
        throw new Error(message);
      }
      const data = await response.json();
      if (!data || typeof data !== "object") {
        throw new Error("The detection server returned an invalid response.");
      }
      if (activeScanRef.current === controller) {
        setResult(data);
        setApiStatus("online");
        saveRecentScan(data);
      }
    } catch (err) {
      if (err?.name === "AbortError") {
        if (activeScanRef.current === controller) {
          setError("The analysis request timed out. Please try again.");
        }
        return;
      }
      if (activeScanRef.current === controller) {
        setError(
          err.message ||
            "Unable to connect to the detection server. Confirm that the backend is running."
        );
      }
    } finally {
      if (activeScanRef.current === controller) {
        setLoading(false);
        activeScanRef.current = null;
      }
    }
  };

  const analyze = (event) => {
    event?.preventDefault();
    runScan(url);
  };

  const toggleTheme = () => setTheme((prev) => (prev === "dark" ? "light" : "dark"));

  const risk = result?.risk_assessment || {};
  const prediction = result?.prediction || {};
  const urlAnalysis = result?.url_analysis || {};
  const domain = result?.domain_analysis || {};
  const html = result?.html_analysis || {};
  const intelligence = result?.threat_intelligence || {};
  const explanation = result?.explanation || {};
  const featureCoverage = result?.feature_coverage || null;

  const verdictKey = String(risk.verdict || "inconclusive").toLowerCase();
  const verdict = VERDICTS[verdictKey] || VERDICTS.inconclusive;
  const riskScore = Number.isFinite(Number(risk.risk_score))
    ? Math.max(0, Math.min(100, Number(risk.risk_score)))
    : 0;
  const mlPrediction =
    prediction.label ||
    (prediction.prediction === -1
      ? "phishing"
      : prediction.prediction === 1
        ? "legitimate"
        : "unknown");
  const confidence = prediction.confidence;
  const phishingProbability = prediction.phishing_probability;
  const legitimateProbability = prediction.legitimate_probability;
  const validProbabilities =
    typeof phishingProbability === "number" &&
    Number.isFinite(phishingProbability) &&
    phishingProbability >= 0 &&
    phishingProbability <= 1 &&
    typeof legitimateProbability === "number" &&
    Number.isFinite(legitimateProbability) &&
    legitimateProbability >= 0 &&
    legitimateProbability <= 1;

  const tlsStatus =
    html.tls_measured === true
      ? html.tls_verified === true
        ? "Yes (TLS verified)"
        : "No / unverified"
      : "Not measured";

  const brandMatches = array(urlAnalysis.brand_matches);
  const brandDetails = array(urlAnalysis.brand_impersonation_details);
  const brandImpersonation = urlAnalysis.brand_impersonation === true;
  const brandTyposquatting = urlAnalysis.brand_typosquatting === true;
  const hasBrandEvidence =
    brandImpersonation ||
    brandTyposquatting ||
    brandMatches.length > 0 ||
    brandDetails.length > 0;

  const explanationWarnings = explanation.warnings;
  const riskWarnings = risk.warnings;
  const warnings = useMemo(
    () => [
      ...new Set(
        [...array(explanationWarnings), ...array(riskWarnings)].map(String)
      ),
    ],
    [explanationWarnings, riskWarnings]
  );

  const inconclusiveReasons = array(risk.inconclusive_reasons);
  const observedEvidence = array(explanation.observed_evidence);
  const positiveIndicators = array(explanation.positive_indicators);
  const unavailableFeatures = array(explanation.unavailable_features);
  const localContributions = array(explanation.local_feature_contributions);
  const featureImportance = array(explanation.global_model_feature_importance);
  const providerResults =
    intelligence.provider_results && typeof intelligence.provider_results === "object"
      ? Object.entries(intelligence.provider_results)
      : [];
  const domainAge =
    intelligence.domain_age_info && typeof intelligence.domain_age_info === "object"
      ? intelligence.domain_age_info
      : null;

  const coverageObject =
    featureCoverage && typeof featureCoverage === "object"
      ? featureCoverage
      : null;
  const numericCoverage =
    typeof coverageObject?.coverage_percent === "number"
      ? coverageObject.coverage_percent
      : typeof risk.model_input_coverage === "number"
        ? risk.model_input_coverage <= 1
          ? risk.model_input_coverage * 100
          : risk.model_input_coverage
        : null;
  const coverageValue =
    numericCoverage !== null && Number.isFinite(numericCoverage)
      ? Math.max(0, Math.min(100, numericCoverage))
      : null;

  const riskBandLabel =
    verdictKey === "suspicious" && risk.risk_level === "low"
      ? "low (elevated)"
      : display(risk.risk_level, "Unknown");

  const startNewScan = () => {
    activeScanRef.current?.abort();
    activeScanRef.current = null;
    setLoading(false);
    setLoadingStage(0);
    setResult(null);
    setError("");
    setCopied(false);
  };

  const clearHistory = () => {
    setRecentScans([]);
    try {
      window.localStorage.removeItem(HISTORY_STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
  };

  const copySummary = async () => {
    if (!result) return;
    const summaryText = [
      `ZeroDay Phishing Assessment`,
      `URL: ${result.url || url}`,
      `Verdict: ${verdict.label} (${verdict.badge})`,
      `Risk Score: ${riskScore}/100 (${riskBandLabel})`,
      `ML Classification: ${String(mlPrediction).toUpperCase()} (${percent(confidence)})`,
      `Threat Score: ${display(intelligence.threat_score, "0")}/100 (${String(intelligence.threat_level || "unknown").toUpperCase()})`,
      `Reputation Feed: ${formatReputationStatus(intelligence.reputation_status)}`,
    ].join("\n");
    try {
      await navigator.clipboard.writeText(summaryText);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  const downloadJson = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: "application/json" });
    const objectUrl = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = objectUrl;
    link.download = "zeroday-report.json";
    link.click();
    URL.revokeObjectURL(objectUrl);
  };

  const showSection = (id) => activeTab === "all" || activeTab === id;
  const threatScoreNum = Number(intelligence.threat_score) || 0;
  const threatRingTone = threatScoreNum >= 50 ? "tone-high" : threatScoreNum < 25 ? "tone-low" : "";

  return (
    <div className="app-shell">
      <NetworkBackground theme={theme} />
      <header className="topbar">
        <a
          className="brand"
          href="#top"
          onClick={(event) => {
            if (result || loading) {
              event.preventDefault();
              startNewScan();
            }
          }}
          aria-label="Zero-Day Phishing Detector home"
        >
          <span className="brand-mark"><ShieldMark /></span>
          <span className="brand-copy">
            <strong>ZERO<span>DAY</span></strong>
            <small>PHISHING INTELLIGENCE</small>
          </span>
        </a>

        <div className="topbar-right">
          <span className="environment-label">
            {IS_LOCAL_API ? "LOCAL NODE" : "REMOTE NODE"}
          </span>
          <button
            type="button"
            className="theme-toggle"
            onClick={toggleTheme}
            aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
            title={`Switch to ${theme === "dark" ? "white" : "dark"} theme`}
          >
            {theme === "dark" ? <SunIcon /> : <MoonIcon />}
            <span>{theme === "dark" ? "Light" : "Dark"}</span>
          </button>
          <span
            className={`api-status ${
              apiStatus === "online"
                ? "is-online"
                : apiStatus === "waking"
                  ? "is-waking"
                  : "is-offline"
            }`}
            title={
              apiStatus === "waking"
                ? "Waking backend server — cold start can take up to ~60s on free hosting"
                : apiStatus === "offline"
                  ? "Unable to reach the configured backend API"
                  : "Backend API is online"
            }
          >
            <i />
            {apiStatus === "online"
              ? "ONLINE"
              : apiStatus === "waking"
                ? "WAKING UP"
                : "OFFLINE"}
          </span>
        </div>
      </header>

      <main id="top" className="main-content">
        {!result && !loading && (
          <section className="hero-section">
            <div className="eyebrow"><span /> AI-ASSISTED WEB THREAT ANALYSIS</div>
            <h1>Know what’s behind<br /><em>the link.</em></h1>
            <p className="hero-description">
              Inspect any website with layered URL, DNS, webpage, worldwide
              threat-intelligence, and calibrated hybrid machine-learning analysis.
            </p>

            <form className="scan-form" onSubmit={analyze}>
              <div className="scan-input-wrap">
                <SearchIcon />
                <input
                  type="text"
                  inputMode="url"
                  placeholder="Paste a website URL to inspect (e.g. https://example.com)"
                  value={url}
                  onChange={(event) => setUrl(event.target.value)}
                  aria-label="Website URL"
                />
                {url && (
                  <button
                    className="clear-input"
                    type="button"
                    onClick={() => setUrl("")}
                    aria-label="Clear URL"
                  >×</button>
                )}
              </div>
              <button className="primary-button" type="submit" disabled={loading}>
                Analyze URL <ArrowIcon />
              </button>
            </form>

            <div className="scan-caption">
              <LockIcon />
              <span>URLs are sanitized before display</span>
              <span className="caption-divider">·</span>
              <span>577K+ offline worldwide phishing indicators</span>
              <span className="caption-divider">·</span>
              <span>Explainable hybrid scoring</span>
            </div>

            <div className="example-chips" aria-label="Example URLs">
              <span className="example-label">TRY:</span>
              {EXAMPLE_URLS.map((item) => (
                <button
                  key={item.url}
                  type="button"
                  className={`example-chip ${item.risky ? "is-risky" : ""}`}
                  onClick={() => runScan(item.url)}
                >
                  {item.label}
                </button>
              ))}
            </div>

            {error && <div className="error-banner" role="alert">{error}</div>}

            {recentScans.length > 0 && (
              <div className="recent-scans">
                <div className="recent-head">
                  <span>RECENT SCANS (SANITIZED)</span>
                  <button type="button" className="text-link" onClick={clearHistory}>
                    Clear
                  </button>
                </div>
                <div className="recent-list">
                  {recentScans.map((entry) => {
                    const meta = VERDICTS[entry.verdict] || VERDICTS.inconclusive;
                    const chipClass =
                      meta.tone === "danger"
                        ? "chip-danger"
                        : meta.tone === "warning"
                          ? "chip-warning"
                          : meta.tone === "success"
                            ? "chip-success"
                            : "";
                    return (
                      <button
                        key={entry.url}
                        type="button"
                        className="recent-item"
                        onClick={() => runScan(entry.url)}
                      >
                        <span className="recent-url">{entry.url}</span>
                        <span className="recent-meta">
                          <span className="recent-score">{entry.riskScore}/100</span>
                          <span className={`status-chip ${chipClass}`}>{meta.badge}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            )}

            <div className="capability-row">
              <Capability icon={<GlobeIcon />} title="URL, DNS & TLS" text="Structure, brand & certificate checks" />
              <Capability icon={<RadarIcon />} title="Threat intelligence" text="577K+ offline indicators & live feeds" />
              <Capability icon={<BrainIcon />} title="Calibrated hybrid ML" text="TF-IDF + HGB with per-URL impact" />
            </div>
          </section>
        )}

        {loading && (
          <section className="loading-state">
            <div className="loading-orbit"><span /></div>
            <p className="eyebrow">SECURITY ANALYSIS IN PROGRESS</p>
            <h2>Inspecting the destination</h2>
            <p>Running multi-layer verification without exposing sensitive URL values.</p>
            <div className="loading-track"><span /></div>
            <div className="loading-steps">
              {LOADING_STAGES.map((stage, index) => (
                <div
                  key={stage}
                  className={`loading-step ${index < loadingStage ? "is-done" : index === loadingStage ? "is-active" : ""}`}
                >
                  <i />
                  <span>{stage}</span>
                </div>
              ))}
            </div>
          </section>
        )}

        {result && !loading && (
          <div className="results-view">
            <div className="page-heading">
              <div>
                <div className="eyebrow"><span /> ANALYSIS REPORT</div>
                <h1>Security assessment</h1>
                <p className="target-url"><GlobeIcon /> {result.url || url}</p>
              </div>
              <div className="heading-actions">
                <button type="button" className="secondary-button" onClick={copySummary}>
                  {copied ? <CheckIcon /> : <CopyIcon />}
                  {copied ? "Copied" : "Copy summary"}
                </button>
                <button type="button" className="secondary-button" onClick={downloadJson}>
                  <DownloadIcon /> JSON
                </button>
                <button type="button" className="secondary-button" onClick={startNewScan}>
                  <ArrowLeftIcon /> New scan
                </button>
              </div>
            </div>

            <section className={`verdict-card tone-${verdict.tone}`}>
              <div className="verdict-main">
                <div className="verdict-kicker"><ShieldMark /> FINAL HYBRID VERDICT</div>
                <div className="verdict-title-row">
                  <h2>{verdict.label}</h2>
                  <span className="verdict-pill"><span /> {verdict.badge}</span>
                </div>
                <p>{verdict.description}</p>
                <div className="verdict-meta">
                  <span>Risk band <b>{riskBandLabel}</b></span>
                  <span>Analysis <b>{risk.analysis_complete === true ? "Complete" : "Partial"}</b></span>
                  <span>Model inputs <b>{risk.model_input_complete === true ? "Complete" : "Partial / unknown"}</b></span>
                  <span>Coverage <b>{coverageValue === null ? "—" : `${coverageValue.toFixed(0)}%`}</b></span>
                </div>
              </div>
              <RiskGauge score={riskScore} tone={verdict.tone} />
            </section>

            <div className="metric-grid">
              <MetricCard
                label="ML CLASSIFICATION"
                value={String(mlPrediction).toUpperCase()}
                sub={`${percent(confidence)} calibrated confidence`}
                icon={<BrainIcon />}
                tone={mlPrediction === "phishing" ? "danger" : mlPrediction === "legitimate" ? "success" : "neutral"}
              />
              <MetricCard
                label="THREAT INDICATORS"
                value={`${display(intelligence.threat_score, "0")}/100`}
                sub={`${String(intelligence.threat_level || "Unknown").toUpperCase()} indicator level`}
                icon={<RadarIcon />}
                tone={threatScoreNum >= 50 ? "danger" : threatScoreNum >= 25 ? "warning" : "success"}
              />
              <MetricCard
                label="DOMAIN RESOLUTION"
                value={domain.domain_exists === true ? "RESOLVED" : domain.domain_exists === false ? "NOT FOUND" : "UNKNOWN"}
                sub={`${display(domain.ip_address_count, "0")} public IP address(es)`}
                icon={<GlobeIcon />}
              />
              <MetricCard
                label="PAGE REACHABILITY"
                value={html.page_reachable === true ? "REACHABLE" : html.page_reachable === false ? "UNREACHABLE" : "UNKNOWN"}
                sub={html.status_code ? `HTTP ${html.status_code}` : "HTTP content inspection"}
                icon={<ActivityIcon />}
              />
            </div>

            <div className="report-tabs" role="tablist" aria-label="Report sections">
              {REPORT_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={activeTab === tab.id}
                  className={`report-tab ${activeTab === tab.id ? "is-active" : ""}`}
                  onClick={() => setActiveTab(tab.id)}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {showSection("technical") && (
              <>
                <SectionHeading number="01" title="Technical inspection" subtitle="Signals collected from the submitted destination" />
                <div className="analysis-grid">
                  <Panel title="URL characteristics" icon={<LinkIcon />}>
                    <Detail label="URL length" value={urlAnalysis.raw_url_length} />
                    <Detail label="TLS verified" value={tlsStatus} />
                    <Detail label="Hyphen count" value={urlAnalysis.hyphen_count} />
                    <Detail label="Subdomain count" value={urlAnalysis.subdomain_count} />
                    <Detail label="Suspicious keywords" value={array(urlAnalysis.suspicious_keywords).length} />
                    {array(urlAnalysis.suspicious_keywords).length > 0 && <TagList items={array(urlAnalysis.suspicious_keywords)} />}
                  </Panel>

                  <Panel title="Domain, DNS & webpage" icon={<GlobeIcon />}>
                    <Detail label="Hostname" value={domain.hostname} />
                    <Detail label="DNS record" value={domain.dns_record} />
                    <Detail label="Public IPs" value={array(domain.ip_addresses).length ? domain.ip_addresses : "None exposed"} />
                    <Detail label="Redirects" value={html.redirect_count ?? 0} />
                    <Detail label="Forms / password inputs" value={`${html.forms ?? 0} / ${html.password_inputs ?? 0}`} />
                    <Detail label="External form actions" value={html.external_form_actions ?? 0} />
                    <Detail label="Iframes" value={html.iframe_count ?? 0} />
                  </Panel>

                  <Panel title="Threat intelligence" icon={<RadarIcon />}>
                    <div className="threat-summary">
                      <div className={`threat-score-ring ${threatRingTone}`}>
                        <strong>{display(intelligence.threat_score, "0")}</strong><small>/100</small>
                      </div>
                      <div>
                        <b>{String(intelligence.threat_level || "Unknown").toUpperCase()}</b>
                        <p>{display(intelligence.suspicious_keyword_count, "0")} local threat keyword(s) identified.</p>
                      </div>
                    </div>
                    <Detail label="Reputation feed" value={formatReputationStatus(intelligence.reputation_status)} />
                    {typeof intelligence.local_feed_entries === "number" && intelligence.local_feed_entries > 0 && (
                      <Detail
                        label="Local worldwide index"
                        value={`${intelligence.local_feed_entries.toLocaleString()} (${formatReputationStatus(intelligence.local_feed_status)})`}
                      />
                    )}
                    <Detail label="Hostname entropy" value={intelligence.hostname_entropy} />
                    <Detail label="Digit ratio" value={intelligence.digit_ratio} />
                    <Detail label="Homograph / punycode" value={intelligence.homograph_detected} />
                    <Detail label="Abused hosting / tunnel" value={intelligence.abused_hosting_platform} />
                    <Detail label="Embedded URL / download lure" value={`${display(intelligence.embedded_url_detected)} / ${display(intelligence.suspicious_download_extension)}`} />
                    {domainAge?.checked && (
                      <Detail
                        label="Domain age (RDAP)"
                        value={domainAge.domain_age_days !== null ? `${domainAge.domain_age_days} day(s)` : "Unavailable"}
                      />
                    )}
                    {providerResults.length > 0 && (
                      <div className="coverage-categories">
                        {providerResults.map(([provider, info]) => (
                          <Detail
                            key={provider}
                            label={provider}
                            value={formatReputationStatus(info?.reputation_status)}
                          />
                        ))}
                      </div>
                    )}
                    <TagList items={array(intelligence.suspicious_keywords)} empty="No local keyword indicators returned." />
                  </Panel>

                  <Panel title="Machine-learning output" icon={<BrainIcon />}>
                    <div className="ml-summary">
                      <span className={`ml-state ${mlPrediction === "phishing" ? "danger" : mlPrediction === "legitimate" ? "success" : ""}`}><BrainIcon /></span>
                      <div>
                        <b>{String(mlPrediction).toUpperCase()}</b>
                        <p>{display(prediction.model_type, "Calibrated hybrid ensemble")}</p>
                      </div>
                      <strong>{percent(confidence)}</strong>
                    </div>
                    {validProbabilities ? (
                      <div className="probability-list">
                        <Probability label="Phishing probability" value={phishingProbability} tone="danger" />
                        <Probability label="Legitimate probability" value={legitimateProbability} tone="success" />
                      </div>
                    ) : <p className="muted-note">Class probability breakdown is unavailable.</p>}
                    {typeof prediction.decision_threshold === "number" && (
                      <Detail label="Decision threshold" value={`${(prediction.decision_threshold * 100).toFixed(1)}%`} />
                    )}
                    {prediction.component_probabilities && (
                      <div className="coverage-categories">
                        <Detail label="TF-IDF Logistic model" value={percent(prediction.component_probabilities.tfidf_logistic)} />
                        <Detail label="HGB Numeric model" value={percent(prediction.component_probabilities.hgb_numeric)} />
                      </div>
                    )}
                    <p className="disclaimer">Model probability is a calibrated estimate bounded between 0.5% and 99.5%, not a guarantee of real-world correctness.</p>
                  </Panel>
                </div>
              </>
            )}

            {showSection("brand") && (
              <>
                <SectionHeading number="02" title="Brand protection" subtitle="Lookalike and impersonation signals reported by the URL analyzer" />
                <Panel
                  title="Brand impersonation & typosquatting"
                  icon={<ShieldMark />}
                  action={<span className={`status-chip ${hasBrandEvidence ? "chip-warning" : "chip-success"}`}>{hasBrandEvidence ? "SIGNAL DETECTED" : "NO SIGNAL REPORTED"}</span>}
                >
                  <div className="brand-metrics">
                    <Detail label="Brand impersonation" value={brandImpersonation} />
                    <Detail label="Brand typosquatting" value={brandTyposquatting} />
                    <Detail label="Brand matches" value={brandMatches.length} />
                  </div>
                  {hasBrandEvidence ? (
                    <div className="brand-evidence">
                      {brandDetails.length > 0
                        ? brandDetails.map((detail, index) => (
                            <div className="brand-match" key={`${detail.brand || "match"}-${index}`}>
                              <span>!</span>
                              <div>
                                <b>{display(detail.brand, "Known brand")}</b>
                                <p>
                                  {formatMatchType(detail.match_type)} on{" "}
                                  <code>{display(detail.observed_domain)}</code>
                                  {array(detail.official_domains).length > 0 && (
                                    <> · Official: {detail.official_domains.join(", ")}</>
                                  )}
                                </p>
                              </div>
                            </div>
                          ))
                        : brandMatches.map((match, index) => {
                            const value = typeof match === "string" ? match : match?.brand || match?.name || JSON.stringify(match);
                            return (
                              <div className="brand-match" key={`${value}-${index}`}>
                                <span>!</span>
                                <div>
                                  <b>{String(value)}</b>
                                  <p>Review the hostname carefully. A brand-related signal is not by itself proof of malicious activity.</p>
                                </div>
                              </div>
                            );
                          })}
                    </div>
                  ) : <p className="empty-copy">The URL analyzer did not report brand impersonation or typosquatting evidence.</p>}
                </Panel>
              </>
            )}

            {showSection("explainability") && (
              <>
                <SectionHeading number="03" title="Explainability & coverage" subtitle="Understand the evidence, missing inputs and model limitations" />
                <div className="analysis-grid">
                  <Panel title="Observed evidence" icon={<ScanIcon />}>
                    {explanation.summary && <p className="explanation-summary">{explanation.summary}</p>}
                    {observedEvidence.length ? observedEvidence.map((item, index) => (
                      <div className="evidence-row" key={index}>
                        <span className="evidence-index">{String(index + 1).padStart(2, "0")}</span>
                        <div>
                          <small>{display(item.category, "GENERAL")}</small>
                          <b>{display(item.indicator, "Observed indicator")}</b>
                          <p>{display(item.explanation, "No additional explanation provided.")}</p>
                          {item.value !== undefined && <code>{display(item.value)}</code>}
                        </div>
                      </div>
                    )) : <EmptyState text="No individual evidence items were returned by the explanation layer." />}
                  </Panel>

                  <Panel title="Analysis completeness" icon={<GaugeIcon />}>
                    <Detail label="Analysis complete" value={risk.analysis_complete} />
                    <Detail label="Model input complete" value={risk.model_input_complete} />
                    <Detail
                      label="Feature coverage"
                      value={
                        coverageValue === null
                          ? "Not reported"
                          : coverageObject
                            ? `${coverageObject.measured_count}/${coverageObject.total_count} (${coverageValue.toFixed(1)}%)`
                            : `${coverageValue.toFixed(1)}%`
                      }
                    />
                    {coverageValue !== null && <div className="coverage-track"><span style={{ width: `${coverageValue}%` }} /></div>}
                    {coverageObject?.by_category && (
                      <div className="coverage-categories">
                        {Object.entries(coverageObject.by_category).map(([cat, stats]) => (
                          <Detail key={cat} label={cat.replace(/_/g, " ").toUpperCase()} value={`${stats.measured}/${stats.total}`} />
                        ))}
                      </div>
                    )}
                    {inconclusiveReasons.length > 0 && (
                      <div className="reason-list">
                        <h4>Reasons for inconclusive assessment</h4>
                        {inconclusiveReasons.map((reason, index) => <p key={index}><span>!</span>{String(reason)}</p>)}
                      </div>
                    )}
                    {unavailableFeatures.length > 0 && (
                      <div className="unavailable-box">
                        <b>Unavailable analysis features</b>
                        <p>{unavailableFeatures.map(String).join(", ")}</p>
                      </div>
                    )}
                  </Panel>

                  <Panel title="Positive indicators" icon={<CheckIcon />}>
                    {positiveIndicators.length ? positiveIndicators.map((item, index) => (
                      <SignalRow key={index} positive title={display(item.indicator, "Positive indicator")} text={display(item.explanation, "")} />
                    )) : <EmptyState text="No positive indicators were reported." />}
                  </Panel>

                  <Panel title="Warnings & limitations" icon={<AlertIcon />}>
                    {warnings.length ? warnings.map((warning, index) => (
                      <SignalRow key={index} title="Review" text={String(warning)} />
                    )) : <EmptyState text="No additional warnings were returned." />}
                  </Panel>
                </div>
              </>
            )}

            {showSection("ml") && (
              <>
                <SectionHeading number="04" title="Model transparency" subtitle="Per-URL directional feature impact and global weights" />
                <div className="importance-stack">
                  {localContributions.length > 0 && (
                    <Panel title="Per-URL feature impact" icon={<ScanIcon />} action={<span className="subtle-label">THIS URL</span>}>
                      <div className="importance-grid">
                        {localContributions.map((item, index) => {
                          const impact = Number(item.impact);
                          const maxImpact = Math.max(...localContributions.map((entry) => Math.abs(Number(entry.impact) || 0)), 0.0001);
                          const pushesPhishing = impact > 0;
                          const dirClass = pushesPhishing ? "is-phish" : "is-legit";
                          return (
                            <div className="importance-item" key={`${item.feature}-${index}`}>
                              <div className="importance-heading">
                                <b>{display(item.feature, "Feature")}</b>
                                <strong className={dirClass}>
                                  {`${pushesPhishing ? "+" : ""}${(impact * 100).toFixed(1)}% ${pushesPhishing ? "phishing" : "legit"}`}
                                </strong>
                              </div>
                              <div className={`importance-track ${dirClass}`}>
                                <span style={{ width: `${(Math.abs(impact) / maxImpact) * 100}%` }} />
                              </div>
                              {item.description && <p>{item.description}</p>}
                            </div>
                          );
                        })}
                      </div>
                    </Panel>
                  )}

                  <Panel
                    title="Global feature importance"
                    icon={<ChartIcon />}
                    action={
                      <span className="subtle-label">
                        {explanation.importance_method === "out_of_fold_permutation_accuracy"
                          ? "OOF PERMUTATION METRICS"
                          : explanation.importance_method === "standardized_linear_magnitude_on_worldwide_urls"
                            ? "WORLDWIDE LINEAR WEIGHTS"
                            : "GLOBAL MODEL METRICS"}
                      </span>
                    }
                  >
                    {featureImportance.length ? (
                      <div className="importance-grid">
                        {featureImportance.map((item, index) => {
                          const importance = Number(item.importance);
                          const valid = Number.isFinite(importance) && importance >= 0;
                          const maximum = Math.max(...featureImportance.map((entry) => Number(entry.importance) || 0), 0.0001);
                          return (
                            <div className="importance-item" key={item.feature || index}>
                              <div className="importance-heading">
                                <b>{display(item.feature, "Unknown feature")}</b>
                                <strong>{valid ? `${(importance * 100).toFixed(2)}%` : "N/A"}</strong>
                              </div>
                              <div className="importance-track">
                                <span style={{ width: valid ? `${(importance / maximum) * 100}%` : "0%" }} />
                              </div>
                              {item.description && <p>{item.description}</p>}
                            </div>
                          );
                        })}
                      </div>
                    ) : <EmptyState text="Feature importance information is unavailable." />}
                  </Panel>
                </div>
              </>
            )}

            <div className="report-footnote">
              <LockIcon />
              Assessment results are informational security signals. Verify critical destinations through trusted channels before entering credentials or sensitive information.
            </div>
          </div>
        )}
      </main>

      <footer className="site-footer">
        <div className="footer-brand"><ShieldMark /> <b>ZERO<span>DAY</span></b></div>
        <span>Explainable AI security analysis · Dual theme</span>
        <span>© 2026 Sahil Kanawade</span>
      </footer>
    </div>
  );
}

function RiskGauge({ score, tone }) {
  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, score));
  const offset = circumference - (clamped / 100) * circumference;
  const strokeVar =
    tone === "danger"
      ? "var(--red)"
      : tone === "warning"
        ? "var(--amber)"
        : tone === "success"
          ? "var(--green)"
          : "var(--blue)";

  return (
    <div className="risk-gauge-card" aria-label={`Risk score ${clamped} out of 100`}>
      <div className="risk-gauge-wrap">
        <svg className="risk-gauge-svg" viewBox="0 0 132 132" aria-hidden="true">
          <circle className="risk-gauge-bg" cx="66" cy="66" r={radius} />
          <circle
            className="risk-gauge-arc"
            cx="66"
            cy="66"
            r={radius}
            stroke={strokeVar}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
          />
        </svg>
        <div className="risk-gauge-center">
          <strong>{clamped}</strong>
          <small>/ 100</small>
        </div>
      </div>
      <span className="risk-gauge-caption">RISK INDEX</span>
    </div>
  );
}

function Capability({ icon, title, text }) {
  return <div className="capability"><span className="capability-icon">{icon}</span><div><b>{title}</b><small>{text}</small></div></div>;
}

function MetricCard({ label, value, sub, icon, tone = "" }) {
  return <div className="metric-card"><span className={`metric-icon ${tone}`}>{icon}</span><div className="metric-copy"><small>{label}</small><strong>{value}</strong><span>{sub}</span></div></div>;
}

function SectionHeading({ number, title, subtitle }) {
  return <div className="section-heading"><span>{number}</span><div><h2>{title}</h2><p>{subtitle}</p></div></div>;
}

function Panel({ title, icon, subtitle, action, children }) {
  return <section className="panel"><div className="panel-heading"><div className="panel-heading-main"><span className="panel-icon">{icon}</span><div><h3>{title}</h3>{subtitle && <p>{subtitle}</p>}</div></div>{action}</div>{children}</section>;
}

function Detail({ label, value }) {
  return <div className="detail-row"><span>{label}</span><b>{display(value)}</b></div>;
}

function TagList({ items, empty }) {
  return items.length ? <div className="tag-list">{items.map((item, index) => <span key={`${item}-${index}`}>{String(item)}</span>)}</div> : <p className="empty-copy">{empty || "No indicators returned."}</p>;
}

function Probability({ label, value, tone }) {
  return <div className="probability-item"><div><span>{label}</span><b>{percent(value)}</b></div><div className={`probability-track ${tone}`}><span style={{ width: `${Math.max(1, value * 100)}%` }} /></div></div>;
}

function SignalRow({ title, text, positive = false }) {
  return <div className={`signal-row ${positive ? "positive" : ""}`}><span>{positive ? <CheckIcon /> : <AlertIcon />}</span><div><b>{title}</b><p>{text}</p></div></div>;
}

function EmptyState({ text }) {
  return <div className="empty-state"><span>—</span><p>{text}</p></div>;
}

function ShieldMark() {
  return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 2.8 20 6v5.7c0 5.1-3.4 8.2-8 9.8-4.6-1.6-8-4.7-8-9.8V6l8-3.2Z" stroke="currentColor" strokeWidth="1.6"/><path d="m8.5 12.1 2.3 2.3 4.8-5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"/></svg>;
}
function SearchIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="10.8" cy="10.8" r="6.8" stroke="currentColor" strokeWidth="1.7"/><path d="m16 16 4.2 4.2" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"/></svg>; }
function ArrowIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12h14m-6-6 6 6-6 6" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function ArrowLeftIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="m14 6-6 6 6 6M8 12h12" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function LockIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="5" y="10" width="14" height="11" rx="2" stroke="currentColor" strokeWidth="1.6"/><path d="M8 10V7a4 4 0 0 1 8 0v3" stroke="currentColor" strokeWidth="1.6"/></svg>; }
function GlobeIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="1.6"/><path d="M3.5 12h17M12 3c2.4 2.5 3.5 5.5 3.5 9S14.4 18.5 12 21c-2.4-2.5-3.5-5.5-3.5-9S9.6 5.5 12 3Z" stroke="currentColor" strokeWidth="1.4"/></svg>; }
function BrainIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 5.2a3.2 3.2 0 0 0-5.9-1.1 3.5 3.5 0 0 0-2.2 5.8 3.7 3.7 0 0 0 1.3 6.3A3.5 3.5 0 0 0 12 18.8V5.2Zm0 0a3.2 3.2 0 0 1 5.9-1.1 3.5 3.5 0 0 1 2.2 5.8 3.7 3.7 0 0 1-1.3 6.3 3.5 3.5 0 0 1-6.8 2.6V5.2Z" stroke="currentColor" strokeWidth="1.4"/><path d="M8.5 8.5c1.5 0 2.2.8 2.2 2m4.8-2c-1.5 0-2.2.8-2.2 2M8 15c1.2 0 2 .5 2.4 1.5m5.6-1.5c-1.2 0-2 .5-2.4 1.5" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"/></svg>; }
function RadarIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="1.5"/><circle cx="12" cy="12" r="5.5" stroke="currentColor" strokeWidth="1.2"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/><path d="m12 12 6.4-6.4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"/></svg>; }
function ActivityIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M3 12h4l2.2-6 4.1 12 2.2-6H21" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function LinkIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M10 13.5a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.7 1.7M14 10.5a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.7-1.7" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/></svg>; }
function ScanIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 8V5a1 1 0 0 1 1-1h3m8 0h3a1 1 0 0 1 1 1v3m0 8v3a1 1 0 0 1-1 1h-3m-8 0H5a1 1 0 0 1-1-1v-3M7 12h10" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/></svg>; }
function GaugeIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4.5 17a9 9 0 1 1 15 0M12 12l4-4M7 18h10" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function CheckIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="m5 12.5 4.5 4L19 7" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function AlertIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3 22 20H2L12 3Z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round"/><path d="M12 9v5m0 3h.01" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"/></svg>; }
function ChartIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 19V5m0 14h17M8 15l3-4 3 2 5-6" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function SunIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="4" stroke="currentColor" strokeWidth="1.7"/><path d="M12 2.5v2.2m0 14.6v2.2M4.9 4.9l1.6 1.6m11 11 1.6 1.6M2.5 12h2.2m14.6 0h2.2M4.9 19.1l1.6-1.6m11-11 1.6-1.6" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"/></svg>; }
function MoonIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M20.5 14.2A8.5 8.5 0 0 1 9.8 3.5a8.5 8.5 0 1 0 10.7 10.7Z" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round"/></svg>; }
function CopyIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2" stroke="currentColor" strokeWidth="1.6"/><path d="M5 15V6a2 2 0 0 1 2-2h9" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/></svg>; }
function DownloadIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 4v11m0 0-4-4m4 4 4-4M5 19h14" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"/></svg>; }

export default App;
