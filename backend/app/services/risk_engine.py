
import math


SUSPICIOUS_RISK_THRESHOLD = 25
LOW_CONFIDENCE_THRESHOLD = 0.70
HIGH_RISK_THRESHOLD = 70
MEDIUM_RISK_THRESHOLD = 40

# New independent URL evidence scoring.
BRAND_IMPERSONATION_POINTS = 30
BRAND_TYPOSQUATTING_POINTS = 25
MAX_BRAND_EVIDENCE_POINTS = 35


def _number(value, default=0.0):
    try:
        result = float(value)
        return result if math.isfinite(result) else default
    except (TypeError, ValueError, OverflowError):
        return default


def _confidence(value):
    if value is None:
        return None

    result = _number(value, default=-1.0)

    if not 0.0 <= result <= 1.0:
        return None

    return result


def _feature_names(value):
    if not isinstance(value, (list, tuple, set)):
        return []

    return list(dict.fromkeys(
        str(item) for item in value if item
    ))


def calculate_risk(
    url_features,
    domain_features,
    html_features,
    prediction,
    threat_intelligence
):
    """
    Combine URL, DNS, HTML, ML and threat-intelligence evidence.

    Risk score is a heuristic index from 0 to 100.
    It is not a calibrated probability.

    Verdicts:
        likely_malicious
        suspicious
        inconclusive
        likely_legitimate

    Verified phishing-feed matches take priority over ML.
    Brand impersonation and typosquatting provide independent
    evidence and cannot be cancelled by a legitimate ML result.
    """

    url_features = url_features or {}
    domain_features = domain_features or {}
    html_features = html_features or {}
    prediction = prediction or {}
    threat_intelligence = threat_intelligence or {}

    score = 0
    reasons = []
    warnings = []
    inconclusive_reasons = []

    # ----------------------------------------------------------
    # 1. URL ANALYSIS
    # ----------------------------------------------------------

    suspicious_keywords = url_features.get(
        "suspicious_keywords", []
    )

    if not isinstance(suspicious_keywords, (list, tuple, set)):
        suspicious_keywords = []

    suspicious_keywords = [
        str(item) for item in suspicious_keywords if item
    ]

    keyword_count = len(suspicious_keywords)

    if keyword_count >= 3:
        score += 20
        reasons.append(
            "Multiple suspicious keywords detected in URL: "
            + ", ".join(suspicious_keywords)
        )
    elif keyword_count > 0:
        score += 10
        reasons.append(
            "Suspicious keyword detected in URL: "
            + ", ".join(suspicious_keywords)
        )

    url_indicators = [
        (
            "having_ip_address",
            "URL uses an IP address instead of a normal domain",
            15
        ),
        (
            "url_length",
            "URL is unusually long",
            10
        ),
        (
            "shortining_service",
            "URL shortening service detected",
            10
        ),
        (
            "having_at_symbol",
            "@ symbol detected in URL",
            15
        ),
        (
            "double_slash_redirecting",
            "Suspicious double-slash redirect pattern detected",
            10
        ),
        (
            "prefix_suffix",
            "Hyphen detected in domain name",
            10
        ),
        (
            "having_sub_domain",
            "Multiple subdomains detected",
            10
        ),
        (
            "https_token",
            "HTTPS token detected inside domain name",
            10
        ),
    ]

    for feature, reason, points in url_indicators:
        if url_features.get(feature) == -1:
            score += points
            reasons.append(reason)

    # ----------------------------------------------------------
    # 1A. BRAND IMPERSONATION / TYPOSQUATTING
    # ----------------------------------------------------------

    brand_impersonation = (
        url_features.get("brand_impersonation") is True
        or "brand_impersonation" in (
            url_features.get("risk_signals", [])
            if isinstance(url_features.get("risk_signals"), (list, tuple, set))
            else []
        )
    )

    brand_typosquatting = (
        url_features.get("brand_typosquatting") is True
        or "brand_typosquatting" in (
            url_features.get("risk_signals", [])
            if isinstance(url_features.get("risk_signals"), (list, tuple, set))
            else []
        )
    )

    brand_matches = url_features.get("brand_matches", [])

    if not isinstance(brand_matches, (list, tuple, set)):
        brand_matches = []

    brand_matches = sorted(set(
        str(item) for item in brand_matches if item
    ))

    brand_points = 0

    if brand_impersonation:
        brand_points += BRAND_IMPERSONATION_POINTS

        brand_description = (
            ", ".join(brand_matches)
            if brand_matches
            else "a known brand"
        )

        reasons.append(
            "Possible brand impersonation detected in hostname: "
            + brand_description
        )

    if brand_typosquatting:
        brand_points += BRAND_TYPOSQUATTING_POINTS

        brand_description = (
            ", ".join(brand_matches)
            if brand_matches
            else "a known brand"
        )

        reasons.append(
            "Possible brand typosquatting detected in domain: "
            + brand_description
        )

    # Correlated brand indicators are capped to avoid
    # excessive scoring when both signals describe one domain.
    brand_points = min(
        brand_points,
        MAX_BRAND_EVIDENCE_POINTS
    )

    score += brand_points

    # ----------------------------------------------------------
    # 2. DNS / DOMAIN ANALYSIS
    # ----------------------------------------------------------

    dns_status = domain_features.get("dns_status")
    domain_exists = domain_features.get("domain_exists")
    dns_record = domain_features.get("dns_record")

    if dns_status == "not_resolved":
        score += 20
        reasons.append(
            "Hostname explicitly reported as nonexistent by DNS"
        )

    elif dns_status == "unknown":
        warnings.append(
            "DNS lookup could not be completed reliably"
        )
        inconclusive_reasons.append(
            "DNS information is unavailable"
        )

    elif dns_status != "resolved":
        if domain_exists is False and dns_record is False:
            warnings.append(
                "DNS lookup failed or hostname was not resolved; "
                "the cause is unknown"
            )
            inconclusive_reasons.append(
                "DNS result is ambiguous"
            )

        elif domain_exists is None or dns_record is None:
            warnings.append("DNS information is incomplete")
            inconclusive_reasons.append(
                "DNS information is incomplete"
            )

    # ----------------------------------------------------------
    # 3. HTML / WEBPAGE ANALYSIS
    # ----------------------------------------------------------

    page_reachable = (
        html_features.get("page_reachable") is True
    )

    html_analyzed = (
        html_features.get("html_analyzed", page_reachable) is True
    )

    if not page_reachable:
        warnings.append(
            "Webpage could not be fetched; HTML indicators "
            "are unavailable"
        )
        inconclusive_reasons.append(
            "Webpage content could not be inspected"
        )

    elif not html_analyzed:
        warnings.append(
            "Webpage was reached but HTML analysis was unavailable"
        )
        inconclusive_reasons.append(
            "Webpage analysis was incomplete"
        )

    else:
        html_indicators = [
            (
                "password_inputs",
                "Password input field detected",
                10
            ),
            (
                "external_form_actions",
                "Form submits data to an external domain",
                15
            ),
            (
                "email_form_actions",
                "Form submits information through email",
                15
            ),
            (
                "iframe_count",
                "Iframe detected on webpage",
                10
            ),
        ]

        for feature, reason, points in html_indicators:
            if _number(html_features.get(feature, 0)) > 0:
                score += points
                reasons.append(reason)

        behavioral_indicators = [
            (
                "onmouseover_present",
                "Suspicious onmouseover behavior detected"
            ),
            (
                "rightclick_blocking",
                "Right-click blocking behavior detected"
            ),
            (
                "popup_behavior",
                "Popup behavior detected"
            ),
            (
                "suspicious_javascript",
                "Suspicious JavaScript patterns detected"
            ),
        ]

        for feature, reason in behavioral_indicators:
            if html_features.get(feature) is True:
                score += 10
                reasons.append(reason)

    # ----------------------------------------------------------
    # 4. THREAT INTELLIGENCE
    # ----------------------------------------------------------

    threat_score = _number(
        threat_intelligence.get("threat_score", 0)
    )
    threat_score = min(max(threat_score, 0), 100)

    threat_level = threat_intelligence.get(
        "threat_level", "unknown"
    )

    threat_indicators = threat_intelligence.get(
        "threat_indicators", []
    )

    if not isinstance(threat_indicators, (list, tuple, set)):
        threat_indicators = []

    confirmed_phishing = (
        threat_intelligence.get("reputation_status")
        == "confirmed_phishing"
        and threat_intelligence.get("phishing_match") is True
        and threat_intelligence.get("verified") is True
        and threat_intelligence.get("valid") is True
    )

    if confirmed_phishing:
        score = 100

        reasons.append(
            "Confirmed phishing: URL matches a verified and online PhishTank record"
        )

    else:
        # Avoid double-counting local URL heuristics already scored above.
        overlapping_score = 0

        if (
            threat_intelligence.get("ip_based_url") is True
            and url_features.get("having_ip_address") == -1
        ):
            overlapping_score += 20

        if keyword_count > 0:
            ti_kw_count = _number(
                threat_intelligence.get("suspicious_keyword_count", 0)
            )
            if ti_kw_count >= 4:
                overlapping_score += 20
            elif ti_kw_count >= 2:
                overlapping_score += 10
            elif ti_kw_count == 1:
                overlapping_score += 5

        if (
            url_features.get("prefix_suffix") == -1
            and any(
                "multiple hyphens" in str(ind).lower()
                for ind in threat_indicators
            )
        ):
            overlapping_score += 5

        effective_threat_score = max(threat_score - overlapping_score, 0)

        if effective_threat_score >= 50:
            score += 20
            reasons.append(
                "Threat intelligence reports a high indicator score"
            )

        elif effective_threat_score >= 25:
            score += 10
            reasons.append(
                "Threat intelligence reports a medium indicator score"
            )

        elif effective_threat_score > 0:
            score += 5
            reasons.append(
                "Threat intelligence detected suspicious indicators"
            )

    for indicator in threat_indicators:
        indicator = str(indicator)

        if indicator.startswith("HTTPS is present"):
            continue

        message = f"Threat intelligence: {indicator}"

        if message not in reasons:
            reasons.append(message)

    reputation_status = threat_intelligence.get(
        "reputation_status"
    )

    if reputation_status in (
        None,
        "not_checked",
        "unavailable",
        "unverified",
    ):
        warnings.append(
            "External domain reputation was not verified"
        )
        inconclusive_reasons.append(
            "External reputation information is unavailable or unverified"
        )

    elif reputation_status == "not_found":
        warnings.append(
            "URL was not found in the available phishing database; "
            "this does not prove that it is safe"
        )

    # ----------------------------------------------------------
    # 5. MACHINE LEARNING INPUT QUALITY
    # ----------------------------------------------------------

    known_unavailable = set(
        _feature_names(
            prediction.get("known_unavailable_features", [])
        )
    )

    missing_features = set(
        _feature_names(prediction.get("missing_features", []))
    )

    invalid_features = set(
        _feature_names(prediction.get("invalid_features", []))
    )

    expected_missing = missing_features & known_unavailable
    unexpected_missing = missing_features - known_unavailable

    input_complete = prediction.get("input_complete")

    model_input_complete = (
        input_complete if isinstance(input_complete, bool)
        else None
    )

    if known_unavailable:
        names = ", ".join(sorted(known_unavailable))

        warnings.append(
            "Known model features are not measured by the current "
            "analysis pipeline: " + names
        )
        inconclusive_reasons.append(
            "Some model features are unavailable and use neutral "
            "placeholder values"
        )

    if unexpected_missing:
        names = ", ".join(sorted(unexpected_missing))

        warnings.append(
            "Unexpected model features are missing: " + names
        )
        inconclusive_reasons.append(
            "Unexpected missing model inputs reduce prediction reliability"
        )

    if invalid_features:
        names = ", ".join(sorted(invalid_features))

        warnings.append(
            "Invalid model feature values were replaced with neutral "
            "values: " + names
        )
        inconclusive_reasons.append(
            "Invalid model inputs reduce prediction reliability"
        )

    if input_complete is False and not (
        missing_features or invalid_features
    ):
        warnings.append(
            "Model reported incomplete input without identifying "
            "the affected features"
        )
        inconclusive_reasons.append(
            "Model input completeness could not be verified"
        )

    # ----------------------------------------------------------
    # 6. MACHINE LEARNING PREDICTION
    # ----------------------------------------------------------

    ml_prediction = prediction.get("prediction")

    ml_confidence = _confidence(
        prediction.get("confidence")
    )

    phishing_probability = _confidence(
        prediction.get("phishing_probability")
    )

    if ml_prediction == -1:
        score += 25
        reasons.append(
            "Machine learning model classified the URL as phishing"
        )

    elif ml_prediction == 1:
        if ml_confidence is not None:
            warnings.append(
                "Machine learning predicted legitimate with "
                f"{ml_confidence:.1%} confidence"
            )
        else:
            warnings.append(
                "Machine learning returned a legitimate prediction "
                "without valid confidence information"
            )

    else:
        warnings.append(
            "Machine learning prediction is unavailable or unknown"
        )
        inconclusive_reasons.append(
            "No reliable machine learning prediction is available"
        )

    if (
        ml_prediction == 1
        and ml_confidence is not None
        and ml_confidence < LOW_CONFIDENCE_THRESHOLD
    ):
        warnings.append(
            "Low-confidence legitimate prediction: "
            "manual review is recommended"
        )

        inconclusive_reasons.append(
            "Machine learning confidence is below the "
            f"{LOW_CONFIDENCE_THRESHOLD:.0%} threshold"
        )

    elif ml_prediction == 1 and ml_confidence is None:
        inconclusive_reasons.append(
            "Machine learning confidence is missing or invalid"
        )

    # ----------------------------------------------------------
    # 7. FINAL SCORE
    # ----------------------------------------------------------

    score = int(min(max(round(score), 0), 100))

    if score >= HIGH_RISK_THRESHOLD:
        risk_level = "high"
    elif score >= MEDIUM_RISK_THRESHOLD:
        risk_level = "medium"
    else:
        risk_level = "low"

    # ----------------------------------------------------------
    # 8. FINAL VERDICT
    # ----------------------------------------------------------

    if confirmed_phishing:
        verdict = "likely_malicious"

    elif score >= HIGH_RISK_THRESHOLD:
        verdict = "likely_malicious"

    elif score >= SUSPICIOUS_RISK_THRESHOLD:
        verdict = "suspicious"

    elif inconclusive_reasons:
        verdict = "inconclusive"

    elif (
        ml_prediction == 1
        and ml_confidence is not None
        and ml_confidence >= 0.80
        and page_reachable
        and html_analyzed
        and dns_status == "resolved"
    ):
        verdict = "likely_legitimate"

    else:
        verdict = "inconclusive"

        inconclusive_reasons.append(
            "Evidence is insufficient to establish that "
            "the website is legitimate"
        )

    warnings = list(dict.fromkeys(warnings))
    inconclusive_reasons = list(
        dict.fromkeys(inconclusive_reasons)
    )

    # ----------------------------------------------------------
    # 9. MODEL INPUT COVERAGE
    # ----------------------------------------------------------

    model_input_coverage = {
        "known_unavailable_features": sorted(known_unavailable),
        "expected_missing_features": sorted(expected_missing),
        "unexpected_missing_features": sorted(unexpected_missing),
        "invalid_features": sorted(invalid_features),
    }

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "verdict": verdict,
        "reasons": reasons,
        "warnings": warnings,
        "inconclusive_reasons": inconclusive_reasons,
        "ml_prediction": ml_prediction,
        "ml_confidence": ml_confidence,
        "phishing_probability": phishing_probability,
        "threat_score": threat_score,
        "threat_level": threat_level,
        "analysis_complete": (
            not bool(inconclusive_reasons)
            or confirmed_phishing
        ),
        "model_input_complete": model_input_complete,
        "model_input_coverage": model_input_coverage,
    }
