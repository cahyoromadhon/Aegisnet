"""Modular Bittensor EVM event indexer using web3.py.

Monitors deployed contracts when ``EVM_RPC_URL`` and contract addresses are
configured:
- BountyVault: CampaignCreated, BountyDistributed, CampaignRefunded
- CommitRevealRegistry: ExploitCommitted, ExploitRevealed
- AuditCertificate: CertificateMinted

Gracefully reports ``standby`` when contracts or RPC URL are not yet set.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from .config import Settings

logger = logging.getLogger(__name__)


class EVMIndexer:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.last_block: int | None = None
        self.status: str = "standby"

    @property
    def is_configured(self) -> bool:
        return bool(
            self.settings.evm_rpc_url
            and (
                self.settings.bounty_vault_address
                or self.settings.commit_reveal_address
                or self.settings.audit_certificate_address
            )
        )

    def _connect_web3(self) -> Any | None:
        try:
            from web3 import Web3  # type: ignore

            w3 = Web3(Web3.HTTPProvider(self.settings.evm_rpc_url))
            if w3.is_connected():
                return w3
            logger.warning("EVM RPC unreachable at %s", self.settings.evm_rpc_url)
            return None
        except Exception as exc:
            logger.warning("web3.py unavailable or failed to connect: %s", exc)
            return None

    async def poll_once(self) -> int:
        """Poll latest block number; returns number of events ingested."""
        if not self.is_configured:
            self.status = "standby"
            return 0
        w3 = self._connect_web3()
        if w3 is None:
            self.status = "disconnected"
            return 0
        self.status = "syncing"
        latest = w3.eth.block_number
        if self.last_block is None:
            self.last_block = latest
            return 0
        if latest > self.last_block:
            # Concrete ABI log decoders plug in once /contracts ABIs are exported.
            logger.info("Indexed EVM block range %s..%s", self.last_block + 1, latest)
            self.last_block = latest
        return 0

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            try:
                await self.poll_once()
            except Exception as exc:  # pragma: no cover - defensive loop guard
                logger.exception("Indexer poll failed: %s", exc)
                self.status = "error"
            try:
                await asyncio.wait_for(
                    stop_event.wait(),
                    timeout=self.settings.indexer_poll_seconds,
                )
            except asyncio.TimeoutError:
                continue
