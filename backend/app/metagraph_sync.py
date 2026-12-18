"""Bittensor Metagraph syncer with local standby fallback."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from .config import Settings
from .db import MinerSnapshot

logger = logging.getLogger(__name__)


class MetagraphSyncer:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.status: str = "standby"

    def sync_once(self, db: Session) -> int:
        """Fetch live metagraph snapshot into DB when Bittensor SDK & NetUID are set."""
        if self.settings.subnet_netuid <= 0:
            self.status = "standby"
            return 0
        try:
            import bittensor as bt  # type: ignore

            subtensor = bt.subtensor(network=self.settings.bittensor_network)
            metagraph = subtensor.metagraph(self.settings.subnet_netuid)
            now = datetime.now(timezone.utc)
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
                count += 1
            db.commit()
            self.status = "synced"
            return count
        except Exception as exc:
            logger.warning("Metagraph sync skipped: %s", exc)
            self.status = "standby"
            return 0
