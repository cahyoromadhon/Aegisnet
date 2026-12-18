"""Application configuration loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _split_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    app_name: str = "AegisNet Backend API"
    app_version: str = "0.1.0"
    environment: str = field(default_factory=lambda: os.getenv("ENVIRONMENT", "development"))

    # Database: SQLite default for frictionless local dev; PostgreSQL in production
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./aegisnet.db")
    )
    redis_url: str = field(default_factory=lambda: os.getenv("REDIS_URL", ""))

    # Bittensor subnet configuration
    subnet_netuid: int = field(default_factory=lambda: int(os.getenv("SUBNET_NETUID", "0")))
    bittensor_network: str = field(
        default_factory=lambda: os.getenv("BITTENSOR_NETWORK", "test")
    )
    metagraph_sync_seconds: int = field(
        default_factory=lambda: int(os.getenv("METAGRAPH_SYNC_SECONDS", "60"))
    )

    # Bittensor EVM / Smart Contracts
    evm_rpc_url: str = field(default_factory=lambda: os.getenv("EVM_RPC_URL", ""))
    bounty_vault_address: str = field(
        default_factory=lambda: os.getenv("BOUNTY_VAULT_ADDRESS", "")
    )
    commit_reveal_address: str = field(
        default_factory=lambda: os.getenv("COMMIT_REVEAL_ADDRESS", "")
    )
    audit_certificate_address: str = field(
        default_factory=lambda: os.getenv("AUDIT_CERTIFICATE_ADDRESS", "")
    )
    indexer_poll_seconds: int = field(
        default_factory=lambda: int(os.getenv("INDEXER_POLL_SECONDS", "15"))
    )

    # Security & CORS
    validator_api_key: str = field(default_factory=lambda: os.getenv("VALIDATOR_API_KEY", ""))
    allowed_origins: list[str] = field(
        default_factory=lambda: _split_csv(
            os.getenv("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000")
        )
    )


def get_settings() -> Settings:
    return Settings()
