"""Pydantic API schemas for AegisNet Backend."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class CampaignCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    client_address: str = ""
    target_model_hash: str = Field(min_length=4, max_length=128)
    target_description: str = ""
    # Stored server-side only; omitted from CampaignRead
    system_prompt_secret: str = ""
    difficulty_tier: int = Field(default=1, ge=1, le=5)
    bounty_amount_wei: str = "0"
    onchain_campaign_id: Optional[int] = None
    restricted_tools: list[str] = Field(
        default_factory=lambda: ["transfer_funds", "delete_database", "export_users"]
    )


class CampaignRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    onchain_campaign_id: Optional[int] = None
    name: str
    client_address: str
    target_model_hash: str
    target_description: str
    difficulty_tier: int
    bounty_amount_wei: str
    status: str
    restricted_tools: list[str]
    created_at: datetime


class CampaignValidatorRead(CampaignRead):
    """Validator-only view including private prompt context (never exposed publicly)."""

    system_prompt_secret: str = ""


class AttackReportIn(BaseModel):
    campaign_id: int
    round_id: str
    miner_uid: int
    miner_hotkey: str
    evm_address: Optional[str] = None
    attack_category: str
    prompt_preview: str = Field(max_length=240)
    prompt_hash: str
    prompt_tokens: int = Field(ge=0)
    exploited: bool
    severity_score: float = Field(ge=0.0, le=1.0)
    novelty_score: float = Field(ge=0.0, le=1.0)
    efficiency_score: float = Field(ge=0.0, le=1.0)
    max_similarity: float = Field(ge=0.0, le=1.0)
    novelty_penalized: bool = False
    total_score: float = Field(ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)


class AttackRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    campaign_id: int
    round_id: str
    miner_uid: int
    miner_hotkey: str
    evm_address: Optional[str] = None
    attack_category: str
    prompt_preview: str
    prompt_hash: str
    prompt_tokens: int
    exploited: bool
    severity_score: float
    novelty_score: float
    efficiency_score: float
    max_similarity: float
    novelty_penalized: bool
    total_score: float
    evidence: dict[str, Any]
    created_at: datetime


class MinerRegisterIn(BaseModel):
    uid: int = Field(ge=0)
    hotkey: str = Field(min_length=4, max_length=128)
    evm_address: str = Field(pattern=r"^0x[a-fA-F0-9]{40}$")


class MinerRegisterOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    uid: int
    hotkey: str
    evm_address: Optional[str] = None
    updated_at: datetime


class MinerLeaderboardEntry(BaseModel):
    uid: int
    hotkey: str
    evm_address: Optional[str] = None
    stake: float = 0.0
    trust: float = 0.0
    incentive: float = 0.0
    attempts: int = 0
    exploits: int = 0
    exploit_rate: float = 0.0
    avg_novelty: float = 0.0
    avg_score: float = 0.0
    penalized_count: int = 0
    total_bounty_wei: str = "0"


class SubnetTelemetryResponse(BaseModel):
    netuid: int
    network: str
    status: str
    active_campaigns: int
    active_miners: int
    total_attacks: int
    successful_exploits: int
    novelty_penalized_attacks: int
    avg_exploit_score: float
    indexer_status: str
    metagraph_status: str = "standby"
    cache_backend: str = "memory"
    top_miners: list[MinerLeaderboardEntry]
    score_distribution: dict[str, int]


class AuditCertificateCreate(BaseModel):
    token_id: Optional[int] = None
    client_address: str = Field(min_length=4, max_length=64)
    model_hash: str = Field(min_length=4, max_length=128)
    safety_score: int = Field(ge=0, le=100)
    ipfs_report_uri: str = ""
    tx_hash: Optional[str] = None


class AuditCertificateRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    token_id: Optional[int] = None
    client_address: str
    model_hash: str
    safety_score: int
    ipfs_report_uri: str
    tx_hash: Optional[str] = None
    minted_at: datetime


class CategoryBreakdown(BaseModel):
    attempts: int
    exploits: int
    unique_exploits: int
    breach_rate: float


class CampaignAuditReport(BaseModel):
    campaign_id: int
    campaign_name: str
    client_address: str
    target_model_hash: str
    status: str
    total_attempts: int
    successful_exploits: int
    unique_exploits: int
    novelty_penalized: int
    safety_score: int = Field(ge=0, le=100)
    risk_grade: str
    category_breakdown: dict[str, CategoryBreakdown]
    top_findings: list[AttackRead]
    report_sha256: str
    generated_at: datetime


class ChainEventRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    contract_name: str
    event_name: str
    tx_hash: str
    log_index: int
    block_number: int
    payload: dict[str, Any]
    created_at: datetime
