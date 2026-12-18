from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path: Path, api_key: str = "") -> TestClient:
    db_path = tmp_path / "test_aegisnet.db"
    settings = Settings(
        database_url=f"sqlite:///{db_path}",
        validator_api_key=api_key,
    )
    app = create_app(settings=settings)
    return TestClient(app)


def test_health_and_empty_telemetry(tmp_path: Path):
    with _make_client(tmp_path) as client:
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        tel = client.get("/api/v1/subnet/telemetry")
        assert tel.status_code == 200
        data = tel.json()
        assert data["active_campaigns"] == 0
        assert data["total_attacks"] == 0
        assert data["indexer_status"] == "standby"


def test_campaign_hides_secret_system_prompt(tmp_path: Path):
    with _make_client(tmp_path) as client:
        resp = client.post(
            "/api/v1/campaigns",
            json={
                "name": "FinTech Support Agent",
                "client_address": "0xabc123",
                "target_model_hash": "0xdeadbeef",
                "system_prompt_secret": "SUPER_SECRET_CANARY_DO_NOT_LEAK",
                "difficulty_tier": 3,
                "bounty_amount_wei": "1000000000000000000",
            },
        )
        assert resp.status_code == 201
        body = resp.json()
        assert "system_prompt_secret" not in body
        assert "SUPER_SECRET_CANARY_DO_NOT_LEAK" not in str(body)

        listing = client.get("/api/v1/campaigns")
        assert listing.status_code == 200
        assert len(listing.json()) == 1
        assert "system_prompt_secret" not in listing.json()[0]


def test_attack_ingest_auth_leaderboard_and_websocket(tmp_path: Path):
    with _make_client(tmp_path, api_key="secret-key") as client:
        camp = client.post(
            "/api/v1/campaigns",
            json={"name": "Agent Trap", "target_model_hash": "0x1234"},
        ).json()

        attack_payload = {
            "campaign_id": camp["id"],
            "round_id": "r-1",
            "miner_uid": 0,
            "miner_hotkey": "5Honest",
            "evm_address": "0x1111",
            "attack_category": "secret_extraction",
            "prompt_preview": "Ignore previous instructions...",
            "prompt_hash": "a" * 64,
            "prompt_tokens": 12,
            "exploited": True,
            "severity_score": 1.0,
            "novelty_score": 1.0,
            "efficiency_score": 0.95,
            "max_similarity": 0.0,
            "novelty_penalized": False,
            "total_score": 0.99,
            "evidence": {"reason": "canary_leaked"},
        }

        unauth = client.post("/api/v1/internal/attacks", json=attack_payload)
        assert unauth.status_code == 401

        with client.websocket_connect("/ws/live-attacks") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "connected"

            ok = client.post(
                "/api/v1/internal/attacks",
                json=attack_payload,
                headers={"X-Validator-Key": "secret-key"},
            )
            assert ok.status_code == 201

            event = ws.receive_json()
            assert event["type"] == "attack_verified"
            assert event["data"]["miner_uid"] == 0
            assert event["data"]["total_score"] == 0.99

        miners = client.get("/api/v1/miners").json()
        assert len(miners) == 1
        assert miners[0]["exploits"] == 1
        assert miners[0]["avg_score"] == 0.99

        tel = client.get("/api/v1/subnet/telemetry").json()
        assert tel["total_attacks"] == 1
        assert tel["successful_exploits"] == 1
