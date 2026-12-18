
def calculate_risk(
    url_features,
    domain_features,
    html_features,
    prediction,
    threat_intelligence
):
    """
    Hybrid risk engine combining URL, DNS, HTML,
    machine learning and local threat indicators.
    """

    score = 0
    reasons = []
    warnings = []

    # ==========================================================
    # 1. URL ANALYSIS
    # ==========================================================

    suspicious_keywords = url_features.get(
        "suspicious_keywords", []
    )

    keyword_count = len(suspicious_keywords)

    if keyword_count >= 3:
        score += 20
        reasons.append(
            "Multiple suspicious keywords detected in URL "
            f"({', '.join(suspicious_keywords)})"
        )

    elif keyword_count > 0:
        score += 10
        reasons.append(
            "Suspicious keyword detected in URL "
            f"({', '.join(suspicious_keywords)})"
        )

    url_indicators = [
        ("having_ip_address", "URL uses an IP address instead of a normal domain", 15),
        ("url_length", "URL is unusually long", 10),
        ("shortining_service", "URL shortening service detected", 10),
        ("having_at_symbol", "@ symbol detected in URL", 15),
        ("double_slash_redirecting", "Suspicious double-slash redirect pattern detected", 10),
        ("prefix_suffix", "Hyphen detected in domain name", 10),
        ("having_sub_domain", "Multiple subdomains detected", 10),
        ("https_token", "HTTPS token detected inside domain name", 10),
    ]

    for feature, reason, points in url_indicators:
        if url_features.get(feature) == -1:
            score += points
            reasons.append(reason)

    # ==========================================================
    # 2. DNS / DOMAIN ANALYSIS
    # ==========================================================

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
            "DNS lookup could not be completed reliably; "
            "no DNS-based phishing penalty was applied"
        )

    elif dns_status == "resolved":
        pass

    else:
        # Compatibility with older domain analyzer results.
        # Do not penalize missing or unknown DNS information.
        if domain_exists is False and dns_record is False:
            warnings.append(
                "DNS lookup failed or hostname was not resolved; "
                "the cause is unknown, so no DNS-based penalty was applied"
            )

        elif domain_exists is None or dns_record is None:
            warnings.append(
                "DNS information is incomplete; "
                "no DNS-based penalty was applied"
            )

    # ==========================================================
    # 3. HTML ANALYSIS
    # ==========================================================

    page_reachable = html_features.get(
        "page_reachable", False
    )

    html_analyzed = html_features.get(
        "html_analyzed",
        page_reachable
    )

    if not page_reachable:
        warnings.append(
            "Webpage could not be fetched; "
            "HTML-based indicators are unavailable"
        )

    elif not html_analyzed:
        warnings.append(
            "Webpage was reached but HTML analysis was unavailable"
        )

    else:
        password_inputs = html_features.get(
            "password_inputs", 0
        )

        if password_inputs > 0:
            score += 10
            reasons.append(
                "Password input field detected"
            )

        external_forms = html_features.get(
            "external_form_actions", 0
        )

        if external_forms > 0:
            score += 15
            reasons.append(
                "Form submits data to an external domain"
            )

        email_forms = html_features.get(
            "email_form_actions", 0
        )

        if email_forms > 0:
            score += 15
            reasons.append(
                "Form submits information through email"
            )

        iframe_count = html_features.get(
            "iframe_count", 0
        )

        if iframe_count > 0:
            score += 10
            reasons.append(
                "Iframe detected on webpage"
            )

        if html_features.get(
            "onmouseover_present", False
        ):
            score += 10
            reasons.append(
                "Suspicious onmouseover behavior detected"
            )

        if html_features.get(
            "rightclick_blocking", False
        ):
            score += 10
            reasons.append(
                "Right-click blocking behavior detected"
            )

        if html_features.get(
            "popup_behavior", False
        ):
            score += 10
            reasons.append(
                "Popup behavior detected"
            )

        if html_features.get(
            "suspicious_javascript", False
        ):
            score += 10
            reasons.append(
                "Suspicious JavaScript patterns detected"
            )

    # ==========================================================
    # 4. THREAT INTELLIGENCE
    # ==========================================================

    threat_score = threat_intelligence.get(
        "threat_score", 0
    )

    threat_level = threat_intelligence.get(
        "threat_level", "low"
    )

    threat_indicators = threat_intelligence.get(
        "threat_indicators", []
    )

    if threat_score >= 50:
        score += 20
        reasons.append(
            "Threat intelligence layer reports a high indicator score"
        )

    elif threat_score >= 25:
        score += 10
        reasons.append(
            "Threat intelligence layer reports a medium indicator score"
        )

    elif threat_score > 0:
        score += 5
        reasons.append(
            "Threat intelligence layer detected suspicious indicators"
        )

    for indicator in threat_indicators:
        if indicator not in reasons:
            if indicator.startswith("HTTPS is present"):
                continue

            reasons.append(
                f"Threat intelligence: {indicator}"
            )

    # ==========================================================
    # 5. MACHINE LEARNING
    # ==========================================================

    ml_prediction = prediction.get(
        "prediction"
    )

    ml_confidence = prediction.get(
        "confidence"
    )

    if ml_prediction == -1:
        score += 25
        reasons.append(
            "Machine learning model classified the URL as phishing"
        )

    elif ml_prediction == 1:
        if ml_confidence is not None:
            warnings.append(
                "Machine learning model classified the URL "
                f"as legitimate with {ml_confidence:.1%} confidence"
            )
        else:
            warnings.append(
                "Machine learning model classified the URL as legitimate"
            )

    # ==========================================================
    # 6. LIMIT SCORE
    # ==========================================================

    score = min(max(score, 0), 100)

    # ==========================================================
    # 7. RISK LEVEL
    # ==========================================================

    if score >= 70:
        risk_level = "high"

    elif score >= 40:
        risk_level = "medium"

    else:
        risk_level = "low"

    # ==========================================================
    # 8. FINAL RESULT
    # ==========================================================

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "reasons": reasons,
        "warnings": warnings,
        "ml_prediction": ml_prediction,
        "ml_confidence": ml_confidence,
        "threat_score": threat_score,
        "threat_level": threat_level
    }
