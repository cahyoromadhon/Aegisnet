"""Exponential Moving Average (EMA) weight tracker for AegisNet validators.

Maintains per-UID running scores, resets slots when a hotkey changes on-chain,
normalizes weight vectors for ``subtensor.set_weights()``, and provides a thin
wrapper around Bittensor's weight submission call.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

logger = logging.getLogger(__name__)


@dataclass
class WeightTracker:
    """Tracks normalized EMA miner weights across validation rounds."""

    alpha: float = 0.25
    scores: dict[int, float] = field(default_factory=dict)
    hotkeys: dict[int, str] = field(default_factory=dict)

    def sync_hotkeys(self, uid_to_hotkey: Mapping[int, str]) -> list[int]:
        """Reset EMA score for any UID whose registered hotkey changed."""
        reset_uids: list[int] = []
        for uid, hotkey in uid_to_hotkey.items():
            prev = self.hotkeys.get(uid)
            if prev is not None and prev != hotkey:
                self.scores[uid] = 0.0
                reset_uids.append(uid)
            elif uid not in self.scores:
                self.scores[uid] = 0.0
            self.hotkeys[uid] = hotkey
        return reset_uids

    def update(self, round_scores: Mapping[int, float]) -> dict[int, float]:
        """Apply EMA update with scores from the current validation round."""
        for uid, score in round_scores.items():
            clamped = max(0.0, min(1.0, float(score)))
            prev = self.scores.get(uid, 0.0)
            self.scores[uid] = round(self.alpha * clamped + (1.0 - self.alpha) * prev, 6)
        return dict(self.scores)

    def normalized_weights(self, uids: Sequence[int] | None = None) -> tuple[list[int], list[float]]:
        """Return ``(uids, weights)`` normalized to sum to 1.0 (or empty if all zero)."""
        target_uids = sorted(uids) if uids is not None else sorted(self.scores.keys())
        if not target_uids:
            return [], []
        raw = [max(0.0, float(self.scores.get(uid, 0.0))) for uid in target_uids]
        total = sum(raw)
        if total <= 0.0:
            return target_uids, [0.0 for _ in target_uids]
        weights = [round(v / total, 6) for v in raw]
        # Adjust rounding residual on the highest weight so sum == 1.0
        max_idx = max(range(len(weights)), key=lambda i: weights[i])
        diff = round(1.0 - sum(weights), 6)
        weights[max_idx] = round(max(0.0, weights[max_idx] + diff), 6)
        return target_uids, weights

    def submit_to_subtensor(
        self,
        subtensor: Any,
        wallet: Any,
        netuid: int,
        uids: Sequence[int] | None = None,
        wait_for_inclusion: bool = False,
        wait_for_finalization: bool = False,
    ) -> tuple[bool, str]:
        """Submit normalized weights to Bittensor subtensor."""
        target_uids, weights = self.normalized_weights(uids=uids)
        if not target_uids or sum(weights) <= 0.0:
            return False, "no_nonzero_weights"
        try:
            result = subtensor.set_weights(
                wallet=wallet,
                netuid=netuid,
                uids=target_uids,
                weights=weights,
                wait_for_inclusion=wait_for_inclusion,
                wait_for_finalization=wait_for_finalization,
            )
            # Bittensor SDK may return bool or (bool, msg)
            if isinstance(result, tuple):
                return bool(result[0]), str(result[1])
            return bool(result), "submitted"
        except Exception as exc:
            logger.exception("Failed to submit weights to subtensor: %s", exc)
            return False, str(exc)
