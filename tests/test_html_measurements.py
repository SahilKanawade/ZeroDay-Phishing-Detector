from types import SimpleNamespace

from backend.app.services import html_analyzer


def make_response(body):
    return SimpleNamespace(
        status_code=200,
        url="https://example.com/",
        headers={"Content-Type": "text/html; charset=utf-8"},
        text=body,
        _redirect_chain=[],
        _redirect_count=0,
        _redirect_hostnames=[],
        _redirect_domain_changed=False,
        _redirect_chain_complete=True,
    )


def analyze_body(monkeypatch, body):
    response = make_response(body)

    monkeypatch.setattr(
        html_analyzer,
        "fetch_webpage",
        lambda url: response,
    )

    return html_analyzer.analyze_html("https://example.com/")


def test_default_measurement_flags_are_false():
    result = html_analyzer.create_default_result()

    assert result["resources_measured"] is False
    assert result["anchors_measured"] is False
    assert result["tagged_resources_measured"] is False


def test_all_measurements_are_true_when_denominators_exist(monkeypatch):
    body = """
    <html>
        <head>
            <link rel="stylesheet" href="https://cdn.example.org/site.css">
            <meta property="og:image"
                  content="https://cdn.example.org/image.png">
        </head>
        <body>
            <a href="https://other.example.org/page">External</a>
            <img src="https://cdn.example.org/image.png">
            <script src="https://cdn.example.org/app.js"></script>
        </body>
    </html>
    """

    result = analyze_body(monkeypatch, body)

    assert result["html_analyzed"] is True
    assert result["resources_measured"] is True
    assert result["anchors_measured"] is True
    assert result["tagged_resources_measured"] is True


def test_empty_html_has_no_measurements(monkeypatch):
    result = analyze_body(
        monkeypatch,
        "<html><head></head><body></body></html>",
    )

    assert result["html_analyzed"] is True
    assert result["resources_measured"] is False
    assert result["anchors_measured"] is False
    assert result["tagged_resources_measured"] is False


def test_anchor_measurement_is_independent(monkeypatch):
    body = """
    <html>
        <body>
            <a href="https://other.example.org/">External</a>
        </body>
    </html>
    """

    result = analyze_body(monkeypatch, body)

    assert result["anchors_measured"] is True
    assert result["resources_measured"] is False
    assert result["tagged_resources_measured"] is False


def test_image_only_resource_does_not_count_as_tagged_resource(monkeypatch):
    body = """
    <html>
        <body>
            <img src="https://cdn.example.org/image.png">
        </body>
    </html>
    """

    result = analyze_body(monkeypatch, body)

    assert result["resources_measured"] is True
    assert result["anchors_measured"] is False
    assert result["tagged_resources_measured"] is False