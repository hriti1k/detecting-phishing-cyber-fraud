from pathlib import Path
from fastapi.testclient import TestClient
import main


def test_history_pdf_and_role_security(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", tmp_path / "test.sqlite")
    with TestClient(main.app) as client:
        scan = client.post("/api/scan", json={"scan_type": "URL", "content": "http://paypaI-security.example.test/login"})
        assert scan.status_code == 200
        scan_id = scan.json()["scan_id"]
        history = client.get("/api/scans", params={"q": "paypaI", "scan_type": "URL"})
        assert history.status_code == 200
        assert any(item["id"] == scan_id for item in history.json())
        pdf = client.get(f"/api/scans/{scan_id}/report.pdf")
        assert pdf.status_code == 200
        assert pdf.content.startswith(b"%PDF")
        admin = client.post("/api/admin/login", json={"username": "admin", "password": "ChangeMe-123!"})
        assert admin.status_code == 200
        admin_headers = {"Authorization": "Bearer " + admin.json()["access_token"]}
        evaluation = client.get("/api/ml/evaluation", headers=admin_headers)
        assert evaluation.status_code == 200
        assert {"accuracy", "precision", "recall", "f1_score"}.issubset(evaluation.json())
        logs = client.get("/api/admin/audit-logs", headers=admin_headers)
        assert logs.status_code == 200
        analyst = client.post("/api/admin/login", json={"username": "analyst", "password": "AnalystDemo-123!"})
        assert analyst.status_code == 200
        analyst_headers = {"Authorization": "Bearer " + analyst.json()["access_token"]}
        assert client.get("/api/admin/audit-logs", headers=analyst_headers).status_code == 403
