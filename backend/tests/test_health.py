from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    response = client.get("/api/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "OK"
    assert "service" in data
    assert "environment" in data
    assert "timestamp" in data


def test_database_health_endpoint() -> None:
    response = client.get("/api/health/db")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "OK"
    assert data["database"] == "connected"
    assert data["backend"] == "sqlite"


def test_swagger_docs_endpoint() -> None:
    response = client.get("/docs")
    assert response.status_code == 200
    assert "Swagger UI" in response.text


def test_not_found_uses_centralized_error_format() -> None:
    response = client.get("/api/nonexistent-route")
    assert response.status_code == 404
    data = response.json()
    assert data["error"]["code"] == "HTTP_404"
    assert data["path"] == "/api/nonexistent-route"
