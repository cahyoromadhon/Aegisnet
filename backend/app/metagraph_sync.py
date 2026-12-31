"""Bittensor Metagraph background syncer with Redis/memory caching."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session, sessionmaker

from .cache import CacheStore
from .config import Settings
from .db import MinerSnapshot

logger = logging.getLogger(__name__)


class MetagraphSyncer:
    def __init__(
        self,
        settings: Settings,
        session_factory: sessionmaker[Session] | None = None,
        cache: CacheStore | None = None,
    ) -> None:
        self.settings = settings
        self.session_factory = session_factory
        self.cache = cache
        self.status: str = "standby"
        self.last_synced_at: str | None = None

    def sync_once(self, db: Session) -> int:
        """Fetch live metagraph snapshot into DB + cache when Bittensor SDK & NetUID are set."""
        if self.settings.subnet_netuid <= 0:
            self.status = "standby"
            return 0
        try:
            import bittensor as bt  # type: ignore

            subtensor = bt.subtensor(network=self.settings.bittensor_network)
            metagraph = subtensor.metagraph(self.settings.subnet_netuid)
            now = datetime.now(timezone.utc)
            cached_rows: list[dict[str, object]] = []
            count = 0
            for uid in metagraph.uids.tolist():
                hotkey = str(metagraph.hotkeys[uid])
                snap = db.get(MinerSnapshot, int(uid))
                if snap is None:
                    snap = MinerSnapshot(uid=int(uid), hotkey=hotkey)
                    db.add(snap)
                snap.hotkey = hotkey
                snap.stake = float(metagraph.S[uid])
                snap.trust = float(metagraph.T[uid])
                snap.incentive = float(metagraph.I[uid])
                snap.updated_at = now
                cached_rows.append(
                    {
                        "uid": int(uid),
                        "hotkey": hotkey,
                        "stake": snap.stake,
                        "trust": snap.trust,
                        "incentive": snap.incentive,
                    }
                )
                count += 1
            db.commit()
            self.last_synced_at = now.isoformat()
            self.status = "synced"
            if self.cache is not None:
                self.cache.set_json(
                    f"aegisnet:metagraph:{self.settings.subnet_netuid}",
                    {"synced_at": self.last_synced_at, "neurons": cached_rows},
                    ttl_seconds=max(60, self.settings.metagraph_sync_seconds * 2),
                )
            return count
        except Exception as exc:
            logger.warning("Metagraph sync skipped: %s", exc)
            self.status = "standby"
            return 0

    async def run_forever(self, stop_event: asyncio.Event) -> None:
        while not stop_event.is_set():
            if self.session_factory is not None:
                db = self.session_factory()
                try:
                    await asyncio.to_thread(self.sync_once, db)
                except Exception as exc:  # pragma: no cover - defensive loop guard
                    logger.exception("Metagraph background sync failed: %s", exc)
                    self.status = "error"
                finally:
                    db.close()
            try:
                await asyncio.wait_for(
                    stop_event.wait(),
                    timeout=self.settings.metagraph_sync_seconds,
                )
            except asyncio.TimeoutError:
                continue
