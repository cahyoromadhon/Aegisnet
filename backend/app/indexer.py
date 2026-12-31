"""Modular Bittensor EVM event indexer using web3.py.

Monitors deployed contracts when ``EVM_RPC_URL`` and contract addresses are
configured:
- BountyVault: CampaignCreated, BountyDistributed, CampaignRefunded
- CommitRevealRegistry: ExploitCommitted, ExploitRevealed
- AuditCertificate: CertificateMinted

Gracefully reports ``standby`` when contracts or RPC URL are not yet set, and
decodes + persists events idempotently into PostgreSQL/SQLite when live.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from .config import Settings
from .db import AuditCertificateRecord, Campaign, ChainEvent, MinerSnapshot
from .ws import ConnectionManager

logger = logging.getLogger(__name__)

ABI_DIR = Path(__file__).resolve().parent / "abis"


def _load_abi(filename: str) -> list[dict[str, Any]]:
    path = ABI_DIR / filename
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def _normalize_value(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return "0x" + value.hex()
    if isinstance(value, list):
        return [_normalize_value(v) for v in value]
    if isinstance(value, tuple):
        return [_normalize_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _normalize_value(v) for k, v in value.items()}
    return value


class EVMIndexer:
    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session] | None = None,
        ws_manager: ConnectionManager | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.ws_manager = ws_manager
        self.last_block: int | None = None
        self.status: str = "standby"
        self.events_indexed: int = 0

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

    def ingest_decoded_event(
        self,
        db: Session,
        contract_name: str,
        event_name: str,
        tx_hash: str,
        log_index: int,
        block_number: int,
        args: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Persist a decoded EVM event idempotently and update domain tables.

        Returns a WebSocket broadcast payload if the event was newly inserted,
        or ``None`` if it was already processed.
        """
        existing = db.scalar(
            select(ChainEvent).where(
                ChainEvent.tx_hash == tx_hash,
                ChainEvent.log_index == log_index,
            )
        )
        if existing is not None:
            return None

        normalized = _normalize_value(args)
        record = ChainEvent(
            contract_name=contract_name,
            event_name=event_name,
            tx_hash=tx_hash,
            log_index=log_index,
            block_number=block_number,
            payload=normalized,
        )
        db.add(record)

        if contract_name == "BountyVault" and event_name == "CampaignCreated":
            onchain_id = int(normalized["campaignId"])
            existing_camp = db.scalar(
                select(Campaign).where(Campaign.onchain_campaign_id == onchain_id)
            )
            if existing_camp is None:
                db.add(
                    Campaign(
                        onchain_campaign_id=onchain_id,
                        name=f"On-Chain Campaign #{onchain_id}",
                        client_address=str(normalized.get("client", "")),
                        target_model_hash=str(normalized.get("targetModelHash", "")),
                        difficulty_tier=int(normalized.get("difficultyTier", 1)),
                        bounty_amount_wei=str(normalized.get("bountyAmount", "0")),
                        status="active",
                        restricted_tools=["transfer_funds", "delete_database", "export_users"],
                    )
                )
            else:
                existing_camp.bounty_amount_wei = str(normalized.get("bountyAmount", existing_camp.bounty_amount_wei))

        elif contract_name == "BountyVault" and event_name == "BountyDistributed":
            onchain_id = int(normalized["campaignId"])
            camp = db.scalar(select(Campaign).where(Campaign.onchain_campaign_id == onchain_id))
            if camp is not None:
                camp.status = "completed"
            miners = normalized.get("topMiners") or []
            amounts = normalized.get("amounts") or []
            for addr, amount in zip(miners, amounts):
                addr_lower = str(addr).lower()
                snap = db.scalar(
                    select(MinerSnapshot).where(
                        func.lower(MinerSnapshot.evm_address) == addr_lower
                    )
                )
                if snap is not None:
                    prev_wei = int(snap.total_bounty_wei or "0")
                    snap.total_bounty_wei = str(prev_wei + int(amount))

        elif contract_name == "BountyVault" and event_name == "CampaignRefunded":
            onchain_id = int(normalized["campaignId"])
            camp = db.scalar(select(Campaign).where(Campaign.onchain_campaign_id == onchain_id))
            if camp is not None:
                camp.status = "refunded"

        elif contract_name == "AuditCertificate" and event_name == "CertificateMinted":
            token_id = int(normalized["tokenId"])
            existing_cert = db.scalar(
                select(AuditCertificateRecord).where(AuditCertificateRecord.token_id == token_id)
            )
            if existing_cert is None:
                db.add(
                    AuditCertificateRecord(
                        token_id=token_id,
                        client_address=str(normalized.get("client", "")),
                        model_hash=str(normalized.get("modelHash", "")),
                        safety_score=int(normalized.get("safetyScore", 0)),
                        ipfs_report_uri=str(normalized.get("ipfsReportUri", "")),
                        tx_hash=tx_hash,
                    )
                )

        db.commit()
        self.events_indexed += 1
        return {
            "type": f"chain_{event_name.lower()}",
            "data": {
                "contract": contract_name,
                "event": event_name,
                "tx_hash": tx_hash,
                "block_number": block_number,
                "args": normalized,
            },
        }

    def _contract_specs(self) -> list[tuple[str, str, str, list[str]]]:
        specs: list[tuple[str, str, str, list[str]]] = []
        if self.settings.bounty_vault_address:
            specs.append(
                (
                    "BountyVault",
                    self.settings.bounty_vault_address,
                    "BountyVault.json",
                    ["CampaignCreated", "BountyDistributed", "CampaignRefunded"],
                )
            )
        if self.settings.commit_reveal_address:
            specs.append(
                (
                    "CommitRevealRegistry",
                    self.settings.commit_reveal_address,
                    "CommitRevealRegistry.json",
                    ["ExploitCommitted", "ExploitRevealed"],
                )
            )
        if self.settings.audit_certificate_address:
            specs.append(
                (
                    "AuditCertificate",
                    self.settings.audit_certificate_address,
                    "AuditCertificate.json",
                    ["CertificateMinted"],
                )
            )
        return specs

    async def poll_once(self) -> int:
        """Poll latest EVM blocks and decode events for configured contracts."""
        if not self.is_configured:
            self.status = "standby"
            return 0
        w3 = self._connect_web3()
        if w3 is None:
            self.status = "disconnected"
            return 0

        self.status = "syncing"
        latest = int(w3.eth.block_number)
        if self.last_block is None:
            self.last_block = max(0, latest - 1)

        if latest <= self.last_block:
            return 0

        from_block = self.last_block + 1
        ingested = 0
        broadcasts: list[dict[str, Any]] = []

        if self.session_factory is not None:
            db = self.session_factory()
            try:
                for contract_name, address, abi_file, event_names in self._contract_specs():
                    abi = _load_abi(abi_file)
                    if not abi:
                        continue
                    checksum = w3.to_checksum_address(address)
                    contract = w3.eth.contract(address=checksum, abi=abi)
                    for ev_name in event_names:
                        ev_cls = getattr(contract.events, ev_name, None)
                        if ev_cls is None:
                            continue
                        try:
                            logs = ev_cls.get_logs(from_block=from_block, to_block=latest)
                        except TypeError:
                            # web3 v6 compatibility fallback
                            logs = ev_cls.get_logs(fromBlock=from_block, toBlock=latest)
                        for log in logs:
                            tx_hex = log["transactionHash"].hex()
                            if not tx_hex.startswith("0x"):
                                tx_hex = "0x" + tx_hex
                            ws_payload = self.ingest_decoded_event(
                                db=db,
                                contract_name=contract_name,
                                event_name=ev_name,
                                tx_hash=tx_hex,
                                log_index=int(log["logIndex"]),
                                block_number=int(log["blockNumber"]),
                                args=dict(log["args"]),
                            )
                            if ws_payload is not None:
                                ingested += 1
                                broadcasts.append(ws_payload)
            finally:
                db.close()

        self.last_block = latest
        if self.ws_manager is not None:
            for msg in broadcasts:
                await self.ws_manager.broadcast_json(msg)

        if ingested:
            logger.info("Indexed %d EVM events in blocks %s..%s", ingested, from_block, latest)
        return ingested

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
