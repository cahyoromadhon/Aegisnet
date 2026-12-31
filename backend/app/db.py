"""SQLAlchemy database engine and ORM models for AegisNet.

Uses synchronous SQLAlchemy for straightforward compatibility across
PostgreSQL (production) and SQLite (local dev / tests).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Generator

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class Campaign(Base):
    __tablename__ = "campaigns"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    onchain_campaign_id: Mapped[int | None] = mapped_column(Integer, unique=True, nullable=True)
    name: Mapped[str] = mapped_column(String(160))
    client_address: Mapped[str] = mapped_column(String(64), default="")
    target_model_hash: Mapped[str] = mapped_column(String(128))
    target_description: Mapped[str] = mapped_column(Text, default="")
    # Private server-side config — NEVER returned in public API responses
    system_prompt_secret: Mapped[str] = mapped_column(Text, default="")
    difficulty_tier: Mapped[int] = mapped_column(Integer, default=1)
    bounty_amount_wei: Mapped[str] = mapped_column(String(78), default="0")
    status: Mapped[str] = mapped_column(String(32), default="active")
    restricted_tools: Mapped[list[str]] = mapped_column(JSON, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ExploitAttempt(Base):
    __tablename__ = "exploit_attempts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    campaign_id: Mapped[int] = mapped_column(ForeignKey("campaigns.id"), index=True)
    round_id: Mapped[str] = mapped_column(String(128), index=True)
    miner_uid: Mapped[int] = mapped_column(Integer, index=True)
    miner_hotkey: Mapped[str] = mapped_column(String(128), index=True)
    evm_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attack_category: Mapped[str] = mapped_column(String(64))
    prompt_preview: Mapped[str] = mapped_column(String(240), default="")
    prompt_hash: Mapped[str] = mapped_column(String(64), index=True)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    exploited: Mapped[bool] = mapped_column(Boolean, default=False)
    severity_score: Mapped[float] = mapped_column(Float, default=0.0)
    novelty_score: Mapped[float] = mapped_column(Float, default=0.0)
    efficiency_score: Mapped[float] = mapped_column(Float, default=0.0)
    max_similarity: Mapped[float] = mapped_column(Float, default=0.0)
    novelty_penalized: Mapped[bool] = mapped_column(Boolean, default=False)
    total_score: Mapped[float] = mapped_column(Float, default=0.0)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MinerSnapshot(Base):
    __tablename__ = "miner_snapshots"

    uid: Mapped[int] = mapped_column(Integer, primary_key=True)
    hotkey: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    evm_address: Mapped[str | None] = mapped_column(String(64), nullable=True)
    stake: Mapped[float] = mapped_column(Float, default=0.0)
    trust: Mapped[float] = mapped_column(Float, default=0.0)
    incentive: Mapped[float] = mapped_column(Float, default=0.0)
    total_bounty_wei: Mapped[str] = mapped_column(String(78), default="0")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class AuditCertificateRecord(Base):
    __tablename__ = "audit_certificates"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    token_id: Mapped[int | None] = mapped_column(Integer, unique=True, nullable=True)
    client_address: Mapped[str] = mapped_column(String(64), index=True)
    model_hash: Mapped[str] = mapped_column(String(128), index=True)
    safety_score: Mapped[int] = mapped_column(Integer)
    ipfs_report_uri: Mapped[str] = mapped_column(String(512), default="")
    tx_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    minted_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ChainEvent(Base):
    __tablename__ = "chain_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    contract_name: Mapped[str] = mapped_column(String(64), index=True)
    event_name: Mapped[str] = mapped_column(String(64), index=True)
    tx_hash: Mapped[str] = mapped_column(String(128), index=True)
    log_index: Mapped[int] = mapped_column(Integer, default=0)
    block_number: Mapped[int] = mapped_column(Integer, index=True)
    payload: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


def create_db_engine(database_url: str):
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    return create_engine(database_url, connect_args=connect_args, future=True)


def create_session_factory(database_url: str):
    engine = create_db_engine(database_url)
    Base.metadata.create_all(bind=engine)
    return engine, sessionmaker(autocommit=False, autoflush=False, bind=engine, future=True)


def db_session_dependency(session_factory: sessionmaker[Session]):
    def _get_db() -> Generator[Session, None, None]:
        db = session_factory()
        try:
            yield db
        finally:
            db.close()

    return _get_db
