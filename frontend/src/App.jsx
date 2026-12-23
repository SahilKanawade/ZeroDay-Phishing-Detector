import { useEffect, useMemo, useState } from "react";
import "./index.css";

const API_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

const VERDICTS = {
  likely_malicious: {
    label: "Likely malicious",
    tone: "danger",
    description: "The combined analysis found strong indicators associated with malicious activity.",
  },
  suspicious: {
    label: "Suspicious",
    tone: "warning",
    description: "Suspicious indicators were identified. Avoid interacting with this website until it is verified.",
  },
  inconclusive: {
    label: "Inconclusive",
    tone: "neutral",
    description: "There is not enough verified evidence to classify this website safely.",
  },
  likely_legitimate: {
    label: "Likely legitimate",
    tone: "success",
    description: "The available evidence supports a likely legitimate classification. This is not a guarantee of safety.",
  },
};

const array = (value) => (Array.isArray(value) ? value : []);
const display = (value, fallback = "Not available") => {
  if (value === null || value === undefined || value === "") return fallback;
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "None";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
};
const percent = (value) =>
  typeof value === "number" && Number.isFinite(value)
    ? `${(value * 100).toFixed(1)}%`
    : "Not available";

function App() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [apiOnline, setApiOnline] = useState(false);

  useEffect(() => {
    let active = true;
    const check = async () => {
      try {
        const response = await fetch(`${API_URL}/health`);
        if (!response.ok) throw new Error("API unavailable");
        const data = await response.json();
        if (active) setApiOnline(data.status === "healthy");
      } catch {
        if (active) setApiOnline(false);
      }
    };
    check();
    const interval = setInterval(check, 10000);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, []);

  const analyze = async (event) => {
    event?.preventDefault();
    if (!url.trim()) {
      setError("Enter a website URL to begin the security assessment.");
      return;
    }
    setLoading(true);
    setError("");
    setResult(null);
    try {
      const response = await fetch(`${API_URL}/analyze-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim() }),
      });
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
      setResult(data);
      setApiOnline(true);
    } catch (err) {
      setError(
        err.message ||
          "Unable to connect to the detection server. Confirm that the backend is running."
      );
    } finally {
      setLoading(false);
    }
  };

  const risk = result?.risk_assessment || {};
  const prediction = result?.prediction || {};
  const urlAnalysis = result?.url_analysis || {};
  const domain = result?.domain_analysis || {};
  const html = result?.html_analysis || {};
  const intelligence = result?.threat_intelligence || {};
  const explanation = result?.explanation || {};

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

  const brandMatches = array(urlAnalysis.brand_matches);
  const brandDetails = urlAnalysis.brand_impersonation_details;
  const brandImpersonation = urlAnalysis.brand_impersonation === true;
  const brandTyposquatting = urlAnalysis.brand_typosquatting === true;
  const hasBrandEvidence =
    brandImpersonation ||
    brandTyposquatting ||
    brandMatches.length > 0 ||
    Boolean(brandDetails && Object.keys(brandDetails).length);

  const warnings = useMemo(
    () =>
      [
        ...new Set(
          [...array(explanation.warnings), ...array(risk.warnings)].map(String)
        ),
      ],
    [result]
  );

  const inconclusiveReasons = array(risk.inconclusive_reasons);
  const observedEvidence = array(explanation.observed_evidence);
  const positiveIndicators = array(explanation.positive_indicators);
  const unavailableFeatures = array(explanation.unavailable_features);
  const featureImportance = array(explanation.global_model_feature_importance);
  const modelCoverage = risk.model_input_coverage;
  const coverageValue =
    typeof modelCoverage === "number"
      ? Math.max(0, Math.min(100, modelCoverage <= 1 ? modelCoverage * 100 : modelCoverage))
      : null;

  const startNewScan = () => {
    setResult(null);
    setError("");
  };

  return (
    <div className="app-shell">
      <header className="topbar">
        <a className="brand" href="#top" aria-label="Zero-Day Phishing Detector home">
          <span className="brand-mark"><ShieldMark /></span>
          <span className="brand-copy">
            <strong>ZERO<span>DAY</span></strong>
            <small>PHISHING INTELLIGENCE</small>
          </span>
        </a>

        <div className="topbar-right">
          <span className="environment-label">LOCAL ANALYSIS NODE</span>
          <span className={`api-status ${apiOnline ? "is-online" : "is-offline"}`}>
            <i />
            {apiOnline ? "SYSTEM ONLINE" : "API OFFLINE"}
          </span>
        </div>
      </header>

      <main id="top" className="main-content">
        {!result && !loading && (
          <section className="hero-section">
            <div className="eyebrow"><span /> AI-ASSISTED WEB THREAT ANALYSIS</div>
            <h1>Know what’s behind<br /><em>the link.</em></h1>
            <p className="hero-description">
              Assess suspicious websites with layered URL, domain, webpage,
              threat-intelligence and machine-learning signals.
            </p>

            <form className="scan-form" onSubmit={analyze}>
              <div className="scan-input-wrap">
                <SearchIcon />
                <input
                  type="text"
                  inputMode="url"
                  placeholder="Paste a website URL to inspect"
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
              <span>Analysis is performed by your configured detection API.</span>
              <span className="caption-divider">·</span>
              <span>No website is declared safe based on a single signal.</span>
            </div>
            {error && <div className="error-banner" role="alert">{error}</div>}

            <div className="capability-row">
              <Capability icon={<GlobeIcon />} title="URL & domain" text="Structure and DNS signals" />
              <Capability icon={<LayersIcon />} title="Multi-layer analysis" text="Web and threat indicators" />
              <Capability icon={<BrainIcon />} title="Explainable ML" text="Evidence-led assessment" />
            </div>
          </section>
        )}

        {loading && (
          <section className="loading-state">
            <div className="loading-orbit"><span /></div>
            <p className="eyebrow">SECURITY ANALYSIS IN PROGRESS</p>
            <h2>Inspecting the destination</h2>
            <p>Collecting URL, DNS, webpage, model and threat-intelligence signals.</p>
            <div className="loading-track"><span /></div>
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
              <button className="secondary-button" onClick={startNewScan}>
                <ArrowLeftIcon /> New scan
              </button>
            </div>

            <section className={`verdict-card tone-${verdict.tone}`}>
              <div className="verdict-main">
                <div className="verdict-kicker"><ShieldMark /> FINAL HYBRID VERDICT</div>
                <div className="verdict-title-row">
                  <h2>{verdict.label}</h2>
                  <span className="verdict-pill"><span /> {verdict.tone === "neutral" ? "REVIEW REQUIRED" : verdict.tone.toUpperCase()}</span>
                </div>
                <p>{verdict.description}</p>
                <div className="verdict-meta">
                  <span>Risk engine <b>{display(risk.risk_level, "Unknown")}</b></span>
                  <span>Analysis <b>{risk.analysis_complete === true ? "Complete" : "Partial"}</b></span>
                  <span>Model inputs <b>{risk.model_input_complete === true ? "Complete" : "Partial / unknown"}</b></span>
                </div>
              </div>
              <div className="risk-meter">
                <div className="risk-meter-label">RISK SCORE</div>
                <div className="risk-number">{riskScore}<small>/100</small></div>
                <div className="risk-bar"><span style={{ width: `${riskScore}%` }} /></div>
                <div className="risk-meter-foot"><span>0 · LOW</span><span>100 · HIGH</span></div>
              </div>
            </section>

            <div className="metric-grid">
              <MetricCard label="ML CLASSIFICATION" value={String(mlPrediction).toUpperCase()} sub={`${percent(confidence)} model confidence`} icon={<BrainIcon />} tone={mlPrediction === "phishing" ? "danger" : mlPrediction === "legitimate" ? "success" : "neutral"} />
              <MetricCard label="THREAT INDICATORS" value={`${display(intelligence.threat_score, "0")}/100`} sub={`${String(intelligence.threat_level || "Unknown").toUpperCase()} indicator level`} icon={<RadarIcon />} />
              <MetricCard label="DOMAIN RESOLUTION" value={domain.domain_exists === true ? "RESOLVED" : domain.domain_exists === false ? "NOT FOUND" : "UNKNOWN"} sub={`${display(domain.ip_address_count, "0")} IP address(es)`} icon={<GlobeIcon />} />
              <MetricCard label="PAGE REACHABILITY" value={html.page_reachable === true ? "REACHABLE" : html.page_reachable === false ? "UNREACHABLE" : "UNKNOWN"} sub="HTTP content inspection" icon={<ActivityIcon />} />
            </div>

            <SectionHeading number="01" title="Technical inspection" subtitle="Signals collected from the submitted destination" />
            <div className="analysis-grid">
              <Panel title="URL characteristics" icon={<LinkIcon />}>
                <Detail label="URL length" value={urlAnalysis.raw_url_length} />
                <Detail label="HTTPS detected" value={urlAnalysis.https === 1} />
                <Detail label="Hyphen count" value={urlAnalysis.hyphen_count} />
                <Detail label="Subdomain count" value={urlAnalysis.subdomain_count} />
                <Detail label="Suspicious keywords" value={array(urlAnalysis.suspicious_keywords).length} />
                {array(urlAnalysis.suspicious_keywords).length > 0 && <TagList items={array(urlAnalysis.suspicious_keywords)} />}
              </Panel>

              <Panel title="Domain & DNS" icon={<GlobeIcon />}>
                <Detail label="Hostname" value={domain.hostname} />
                <Detail label="DNS record" value={domain.dns_record} />
                <Detail label="Domain exists" value={domain.domain_exists} />
                <Detail label="Resolved addresses" value={domain.ip_address_count} />
                <Detail label="Page reachable" value={html.page_reachable} />
              </Panel>

              <Panel title="Threat intelligence" icon={<RadarIcon />}>
                <div className="threat-summary">
                  <div className="threat-score-ring"><strong>{display(intelligence.threat_score, "0")}</strong><small>/100</small></div>
                  <div><b>{String(intelligence.threat_level || "Unknown").toUpperCase()}</b><p>{display(intelligence.suspicious_keyword_count, "0")} local threat keyword(s) identified.</p></div>
                </div>
                <TagList items={array(intelligence.suspicious_keywords)} empty="No local keyword indicators returned." />
              </Panel>

              <Panel title="Machine-learning output" icon={<BrainIcon />}>
                <div className="ml-summary">
                  <span className={`ml-state ${mlPrediction === "phishing" ? "danger" : mlPrediction === "legitimate" ? "success" : ""}`}><BrainIcon /></span>
                  <div><b>{String(mlPrediction).toUpperCase()}</b><p>Random Forest classification</p></div>
                  <strong>{percent(confidence)}</strong>
                </div>
                {validProbabilities ? (
                  <div className="probability-list">
                    <Probability label="Phishing probability" value={phishingProbability} tone="danger" />
                    <Probability label="Legitimate probability" value={legitimateProbability} tone="success" />
                  </div>
                ) : <p className="muted-note">Class probability breakdown is unavailable.</p>}
                <p className="disclaimer">Model probability is an estimate, not a guarantee of real-world correctness or the final hybrid verdict.</p>
              </Panel>
            </div>

            <SectionHeading number="02" title="Brand protection" subtitle="Lookalike and impersonation signals reported by the URL analyzer" />
            <Panel title="Brand impersonation & typosquatting" icon={<ShieldMark />} action={<span className={`status-chip ${hasBrandEvidence ? "chip-warning" : "chip-success"}`}>{hasBrandEvidence ? "SIGNAL DETECTED" : "NO SIGNAL REPORTED"}</span>}>
              <div className="brand-metrics">
                <Detail label="Brand impersonation" value={brandImpersonation} />
                <Detail label="Brand typosquatting" value={brandTyposquatting} />
                <Detail label="Brand matches" value={brandMatches.length} />
              </div>
              {hasBrandEvidence ? (
                <div className="brand-evidence">
                  {brandMatches.map((match, index) => {
                    const value = typeof match === "string" ? match : match?.brand || match?.name || match?.matched_brand || JSON.stringify(match);
                    return <div className="brand-match" key={`${value}-${index}`}><span>!</span><div><b>{String(value)}</b><p>Review the hostname carefully. A brand-related signal is not by itself proof of malicious activity.</p></div></div>;
                  })}
                  {brandDetails && <div className="brand-match"><span>i</span><div><b>Detection details</b><p>{display(brandDetails)}</p></div></div>}
                </div>
              ) : <p className="empty-copy">The URL analyzer did not report brand impersonation or typosquatting evidence.</p>}
            </Panel>

            <SectionHeading number="03" title="Explainability & coverage" subtitle="Understand the evidence, missing inputs and model limitations" />
            <div className="analysis-grid">
              <Panel title="Observed evidence" icon={<ScanIcon />}>
                {explanation.summary && <p className="explanation-summary">{explanation.summary}</p>}
                {observedEvidence.length ? observedEvidence.map((item, index) => (
                  <div className="evidence-row" key={index}>
                    <span className="evidence-index">{String(index + 1).padStart(2, "0")}</span>
                    <div><small>{display(item.category, "GENERAL")}</small><b>{display(item.indicator, "Observed indicator")}</b><p>{display(item.explanation, "No additional explanation provided.")}</p>{item.value !== undefined && <code>{display(item.value)}</code>}</div>
                  </div>
                )) : <EmptyState text="No individual evidence items were returned by the explanation layer." />}
              </Panel>

              <Panel title="Analysis completeness" icon={<GaugeIcon />}>
                <Detail label="Analysis complete" value={risk.analysis_complete} />
                <Detail label="Model input complete" value={risk.model_input_complete} />
                <Detail label="Model input coverage" value={coverageValue === null ? "Not reported" : `${coverageValue.toFixed(1)}%`} />
                {coverageValue !== null && <div className="coverage-track"><span style={{ width: `${coverageValue}%` }} /></div>}
                {inconclusiveReasons.length > 0 && <div className="reason-list"><h4>Reasons for inconclusive assessment</h4>{inconclusiveReasons.map((reason, index) => <p key={index}><span>!</span>{String(reason)}</p>)}</div>}
                {unavailableFeatures.length > 0 && <div className="unavailable-box"><b>Unavailable analysis features</b><p>{unavailableFeatures.map(String).join(", ")}</p></div>}
              </Panel>

              <Panel title="Positive indicators" icon={<CheckIcon />}>
                {positiveIndicators.length ? positiveIndicators.map((item, index) => <SignalRow key={index} positive title={display(item.indicator, "Positive indicator")} text={display(item.explanation, "")} />) : <EmptyState text="No positive indicators were reported." />}
              </Panel>

              <Panel title="Warnings & limitations" icon={<AlertIcon />}>
                {warnings.length ? warnings.map((warning, index) => <SignalRow key={index} title="Review" text={String(warning)} />) : <EmptyState text="No additional warnings were returned." />}
              </Panel>
            </div>

            <SectionHeading number="04" title="Model transparency" subtitle="Global feature importance from the trained Random Forest model" />
            <Panel title="Feature importance" icon={<ChartIcon />} action={<span className="subtle-label">GLOBAL MODEL METRICS</span>}>
              {featureImportance.length ? (
                <div className="importance-grid">
                  {featureImportance.map((item, index) => {
                    const importance = Number(item.importance);
                    const valid = Number.isFinite(importance) && importance >= 0;
                    const maximum = Math.max(...featureImportance.map((entry) => Number(entry.importance) || 0), 0.0001);
                    return <div className="importance-item" key={item.feature || index}>
                      <div className="importance-heading"><b>{display(item.feature, "Unknown feature")}</b><strong>{valid ? `${(importance * 100).toFixed(2)}%` : "N/A"}</strong></div>
                      <div className="importance-track"><span style={{ width: valid ? `${(importance / maximum) * 100}%` : "0%" }} /></div>
                      {item.description && <p>{item.description}</p>}
                    </div>;
                  })}
                </div>
              ) : <EmptyState text="Feature importance information is unavailable." />}
            </Panel>

            <div className="report-footnote"><LockIcon /> Assessment results are informational security signals. Verify critical destinations through trusted channels before entering credentials or sensitive information.</div>
          </div>
        )}
      </main>

      <footer className="site-footer">
        <div className="footer-brand"><ShieldMark /> <b>ZERO<span>DAY</span></b></div>
        <span>Explainable AI security analysis</span>
        <span>© 2026 Sahil Kanawade</span>
      </footer>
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
  return <div className="probability-item"><div><span>{label}</span><b>{percent(value)}</b></div><div className={`probability-track ${tone}`}><span style={{ width: `${value * 100}%` }} /></div></div>;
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
function LayersIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="m12 3 9 5-9 5-9-5 9-5Zm-9 9 9 5 9-5M3 16l9 5 9-5" stroke="currentColor" strokeWidth="1.5" strokeLinejoin="round"/></svg>; }
function BrainIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 5.2a3.2 3.2 0 0 0-5.9-1.1 3.5 3.5 0 0 0-2.2 5.8 3.7 3.7 0 0 0 1.3 6.3A3.5 3.5 0 0 0 12 18.8V5.2Zm0 0a3.2 3.2 0 0 1 5.9-1.1 3.5 3.5 0 0 1 2.2 5.8 3.7 3.7 0 0 1-1.3 6.3 3.5 3.5 0 0 1-6.8 2.6V5.2Z" stroke="currentColor" strokeWidth="1.4"/><path d="M8.5 8.5c1.5 0 2.2.8 2.2 2m4.8-2c-1.5 0-2.2.8-2.2 2M8 15c1.2 0 2 .5 2.4 1.5m5.6-1.5c-1.2 0-2 .5-2.4 1.5" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"/></svg>; }
function RadarIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="12" r="9" stroke="currentColor" strokeWidth="1.5"/><circle cx="12" cy="12" r="5.5" stroke="currentColor" strokeWidth="1.2"/><circle cx="12" cy="12" r="1.5" fill="currentColor"/><path d="m12 12 6.4-6.4" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round"/></svg>; }
function ActivityIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M3 12h4l2.2-6 4.1 12 2.2-6H21" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function LinkIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M10 13.5a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1.7 1.7M14 10.5a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1.7-1.7" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/></svg>; }
function ScanIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 8V5a1 1 0 0 1 1-1h3m8 0h3a1 1 0 0 1 1 1v3m0 8v3a1 1 0 0 1-1 1h-3m-8 0H5a1 1 0 0 1-1-1v-3M7 12h10" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round"/></svg>; }
function GaugeIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4.5 17a9 9 0 1 1 15 0M12 12l4-4M7 18h10" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function CheckIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="m5 12.5 4.5 4L19 7" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/></svg>; }
function AlertIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 3 22 20H2L12 3Z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round"/><path d="M12 9v5m0 3h.01" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round"/></svg>; }
function ChartIcon() { return <svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M4 19V5m0 14h17M8 15l3-4 3 2 5-6" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"/></svg>; }

export default App;
