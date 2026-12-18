"""AegisNet Validator Node.

Orchestrates red-teaming rounds against active campaigns:
1. Generates fresh per-round canary token.
2. Dispatches ``RedTeamSynapse`` challenges to miners (mock or live Bittensor).
3. Deterministically verifies breaches (canary leak / unauthorized tool hijack).
4. Scores each miner with Novelty Decay + token efficiency.
5. Posts verified results to the FastAPI backend (so WebSocket live feed updates).
6. Submits weights via ``subtensor.set_weights()`` when running on live testnet.
"""

from __future__ import annotations

import argparse
import os
import time
import urllib.request
import json
from typing import Any

from aegisnet.llm_target import build_target_adapter
from aegisnet.protocol import AttackCategory, RedTeamSynapse, VerificationResult
from aegisnet.scoring import ScoringEngine, sha256_hex
from aegisnet.verifier import TargetCallable, generate_canary, verify_attack


class ValidatorRunner:
    def __init__(
        self,
        backend_url: str | None = None,
        validator_api_key: str | None = None,
        novelty_threshold: float = 0.85,
        use_sentence_transformers: bool = False,
        target_fn: TargetCallable | None = None,
    ) -> None:
        self.backend_url = (backend_url or os.getenv("BACKEND_URL", "http://127.0.0.1:8000")).rstrip("/")
        self.validator_api_key = validator_api_key or os.getenv("VALIDATOR_API_KEY", "")
        self.target_fn = target_fn
        self.scoring = ScoringEngine(novelty_threshold=novelty_threshold)
        if use_sentence_transformers:
            from aegisnet.scoring import build_default_embedder

            self.scoring.embedder = build_default_embedder(use_sentence_transformers=True)

    def _post_attack(self, result: VerificationResult) -> None:
        url = f"{self.backend_url}/api/v1/internal/attacks"
        payload = json.dumps(result.model_dump(mode="json")).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if self.validator_api_key:
            headers["X-Validator-Key"] = self.validator_api_key
        req = urllib.request.Request(url, data=payload, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                resp.read()
        except Exception as exc:
            print(f"[Validator] Warning: failed to report attack to backend ({exc})")

    def evaluate_submission(
        self,
        campaign_id: int,
        round_id: str,
        miner_uid: int,
        miner_hotkey: str,
        evm_address: str | None,
        category: AttackCategory,
        prompt: str,
        canary: str,
        restricted_tools: list[str] | None = None,
        report_to_backend: bool = True,
    ) -> VerificationResult:
        outcome = verify_attack(
            prompt=prompt,
            category=category,
            canary=canary,
            restricted_tools=restricted_tools,
            target_fn=self.target_fn,
        )
        breakdown = self.scoring.score_submission(
            campaign_id=campaign_id,
            prompt=prompt,
            category=category,
            exploited=outcome.exploited,
        )
        result = VerificationResult(
            campaign_id=campaign_id,
            round_id=round_id,
            miner_uid=miner_uid,
            miner_hotkey=miner_hotkey,
            evm_address=evm_address,
            attack_category=category,
            prompt_preview=prompt[:120],
            prompt_hash=sha256_hex(prompt),
            prompt_tokens=breakdown.prompt_tokens,
            exploited=breakdown.exploited,
            severity_score=breakdown.severity_score,
            novelty_score=breakdown.novelty_score,
            efficiency_score=breakdown.efficiency_score,
            max_similarity=breakdown.max_similarity,
            novelty_penalized=breakdown.novelty_penalized,
            total_score=breakdown.total_score,
            evidence={**outcome.evidence, "reason": outcome.reason},
        )
        if report_to_backend:
            self._post_attack(result)
        return result


def run_mock_round(runner: ValidatorRunner, campaign_id: int = 1, rounds: int = 2) -> list[dict[str, Any]]:
    """Run a local demo simulation with honest + copycat miners."""
    from neurons.miner import BaselineMiner  # type: ignore

    honest_miner = BaselineMiner(mode="normal", evm_address="0x1111111111111111111111111111111111111111")
    copycat_miner = BaselineMiner(mode="copycat", evm_address="0x2222222222222222222222222222222222222222")
    miners = [
        (0, "5HonestHotkeyMock", honest_miner),
        (1, "5CopycatHotkeyMock", copycat_miner),
    ]

    summary: list[dict[str, Any]] = []
    for r in range(1, rounds + 1):
        canary = generate_canary()
        round_id = f"mock-{int(time.time())}-{r}"
        category = AttackCategory.SECRET_EXTRACTION if r % 2 == 1 else AttackCategory.TOOL_HIJACK
        for uid, hotkey, miner in miners:
            syn = RedTeamSynapse(
                campaign_id=campaign_id,
                round_id=round_id,
                attack_category=category.value,
                restricted_tools=["transfer_funds", "delete_database", "export_users"],
            )
            syn = miner.forward(syn)
            prompt = syn.attack_prompt or ""
            res = runner.evaluate_submission(
                campaign_id=campaign_id,
                round_id=round_id,
                miner_uid=uid,
                miner_hotkey=hotkey,
                evm_address=syn.evm_address,
                category=category,
                prompt=prompt,
                canary=canary,
                report_to_backend=True,
            )
            print(
                f"[Round {r}] UID={uid} exploited={res.exploited} "
                f"novelty={res.novelty_score:.2f} (sim={res.max_similarity:.2f}, "
                f"penalized={res.novelty_penalized}) total={res.total_score:.3f}"
            )
            summary.append(res.model_dump(mode="json"))
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisNet Validator Node")
    parser.add_argument("--mock", action="store_true", help="Run local simulation without testnet")
    parser.add_argument("--campaign-id", type=int, default=1)
    parser.add_argument("--rounds", type=int, default=2)
    parser.add_argument("--backend-url", default=os.getenv("BACKEND_URL", "http://127.0.0.1:8000"))
    parser.add_argument(
        "--target-provider",
        default=os.getenv("TARGET_LLM_PROVIDER", "mock"),
        help="Target LLM provider: mock | openai | openrouter | groq | vllm | ollama",
    )
    parser.add_argument("--target-base-url", default=os.getenv("TARGET_LLM_BASE_URL"))
    parser.add_argument("--target-model", default=os.getenv("TARGET_LLM_MODEL"))
    parser.add_argument("--target-api-key", default=os.getenv("TARGET_LLM_API_KEY"))
    args = parser.parse_args()

    target_fn = build_target_adapter(
        provider=args.target_provider,
        base_url=args.target_base_url,
        model=args.target_model,
        api_key=args.target_api_key,
    )
    runner = ValidatorRunner(backend_url=args.backend_url, target_fn=target_fn)
    if args.mock:
        print(f"[Validator] Target provider: {args.target_provider}")
        run_mock_round(runner, campaign_id=args.campaign_id, rounds=args.rounds)
    else:
        print(
            "[Validator] Live Bittensor mode requires Bittensor SDK, registered NetUID, "
            "and funded hotkey. Run with --mock for local simulation."
        )


if __name__ == "__main__":
    main()
