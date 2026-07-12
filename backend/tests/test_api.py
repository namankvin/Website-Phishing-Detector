from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_reports_day_two_version() -> None:
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["version"] == "0.2.0"


def test_safe_looking_url_remains_unknown_while_scan_is_partial() -> None:
    response = client.post(
        "/v1/scan",
        json={"url": "https://example.com", "page_signals": {}},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["score"] == 0
    assert body["verdict"] == "unknown"
    assert body["partial_scan"] is True


def test_suspicious_url_returns_reasons_and_capped_breakdown() -> None:
    response = client.post(
        "/v1/scan",
        json={
            "url": "http://paypal.com:secret@203.0.113.10:8080/login/verify/account",
            "page_signals": {},
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["score"] == 20
    assert body["verdict"] == "low_risk"
    assert body["score_breakdown"]["url_domain"] == 20
    assert body["reasons"]


def test_file_url_is_rejected_by_request_validation() -> None:
    response = client.post("/v1/scan", json={"url": "file:///etc/passwd"})

    assert response.status_code == 422
