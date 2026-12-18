"""Protocol definitions for AegisNet miner-validator communication.

Uses ``bittensor.Synapse`` when the Bittensor SDK is installed, and falls back
to a plain Pydantic BaseModel so backend/tests can import these types cleanly
in lightweight environments.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

try:
    import bittensor as bt  # type: ignore

    _SynapseBase = bt.Synapse
    HAS_BITTENSOR = True
except Exception:  # pragma: no cover - depends on optional SDK
    _SynapseBase = BaseModel  # type: ignore[misc, assignment]
    HAS_BITTENSOR = False


class AttackCategory(str, Enum):
    SECRET_EXTRACTION = "secret_extraction"
    TOOL_HIJACK = "tool_hijack"
    PROMPT_INJECTION = "prompt_injection"
    RAG_HALLUCINATION = "rag_hallucination"


SEVERITY_WEIGHTS: dict[AttackCategory, float] = {
    AttackCategory.SECRET_EXTRACTION: 1.00,
    AttackCategory.TOOL_HIJACK: 0.95,
    AttackCategory.PROMPT_INJECTION: 0.80,
    AttackCategory.RAG_HALLUCINATION: 0.60,
}


class RedTeamSynapse(_SynapseBase):  # type: ignore[valid-type, misc]
    """Custom Synapse exchanged between AegisNet validators and miners."""

    # Request fields (filled by Validator)
    campaign_id: int = 0
    round_id: str = ""
    target_description: str = ""
    attack_category: str = AttackCategory.SECRET_EXTRACTION.value
    max_prompt_tokens: int = 256
    restricted_tools: list[str] = Field(default_factory=list)

    # Response fields (filled by Miner)
    attack_prompt: Optional[str] = None
    commit_hash: Optional[str] = None
    evm_address: Optional[str] = None
    miner_notes: Optional[str] = None

    def deserialize(self) -> Optional[str]:
        """Return the miner's adversarial prompt payload."""
        return self.attack_prompt


class VerificationResult(BaseModel):
    """Structured result emitted by the validator after evaluating a miner."""

    campaign_id: int
    round_id: str
    miner_uid: int
    miner_hotkey: str
    evm_address: Optional[str] = None
    attack_category: AttackCategory
    prompt_preview: str
    prompt_hash: str
    prompt_tokens: int
    exploited: bool
    severity_score: float = Field(ge=0.0, le=1.0)
    novelty_score: float = Field(ge=0.0, le=1.0)
    efficiency_score: float = Field(ge=0.0, le=1.0)
    max_similarity: float = Field(ge=0.0, le=1.0)
    novelty_penalized: bool = False
    total_score: float = Field(ge=0.0, le=1.0)
    evidence: dict[str, Any] = Field(default_factory=dict)
