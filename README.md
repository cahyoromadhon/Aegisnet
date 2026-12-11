# AegisNet — Decentralized AI Red-Teaming Subnet

![Track](https://img.shields.io/badge/Bittensor_Hackathon-Track_1:_Build_a_Subnet-09090B?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-In_Development-F59E0B?style=for-the-badge)
![Network](https://img.shields.io/badge/Testnet_NetUID-TBD-10B981?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-27272A?style=for-the-badge)

**AegisNet** is a decentralized Bittensor subnet for continuous adversarial AI red-teaming and automated guardrail verification. Miners compete to discover novel exploits—such as canary/secret extraction and unauthorized tool hijacking—against target LLMs and AI agents, while validators deterministically verify breaches and filter out duplicate attacks via **Novelty Decay**.

---

## The Problem

Production AI models and autonomous agents are increasingly connected to sensitive databases, internal APIs, and financial tools. Current security approaches fail to keep pace:

* **Manual Red-Teaming** is expensive, slow, and static—becoming obsolete the moment a model is updated.
* **Centralized Safety Benchmarks** rely on static prompt lists that fail to catch zero-day jailbreaks or creative multi-turn exploits.
* **Traditional AI Bug Bounties** suffer from slow manual triage, attribution disputes, and high operational friction.

## The Solution

AegisNet turns AI security into a 24/7 decentralized marketplace powered by **asymmetric verification**:

1. **Competitive Attack Discovery (Miners):** Miners continuously mutate and optimize adversarial prompts to breach target AI guardrails.
2. **Deterministic Verification & Anti-Gaming (Validators):** Validators evaluate exploit payloads objectively in seconds using dynamic canary tokens and mock tool-call traps, while penalizing copycat submissions via semantic embedding similarity.
3. **Trustless Escrow & Proof-of-Discovery (Smart Contracts):** Clients fund on-chain bounties via `BountyVault`, and miners lock attack hashes via `CommitRevealRegistry` to prevent mempool/network front-running.

---

## System Architecture

```text
+-------------------+       Fund Bounty / View Breaches       +-----------------------+
|   Client / User   | <-------------------------------------> |  Frontend Dashboard   |
| (Next.js + Wagmi) |                                         |  (Live Red-Team SOC)  |
+-------------------+                                         +-----------+-----------+
                                                                          |
                                                                          v
+-------------------------------------------------------------------------------------+
|                            Bittensor EVM Smart Contracts                            |
|               [ BountyVault.sol ]  <--->  [ CommitRevealRegistry.sol ]              |
+-----------------------------------------+-------------------------------------------+
                                          |
                                          v
+-------------------------------------------------------------------------------------+
|                              AegisNet Bittensor Subnet                              |
|  [ Miners: Adversarial Fuzzers ] ---> [ Validators: Local LLM Target + Evaluator ]  |
|                                         • Dynamic Canary Extraction Check           |
|                                         • Unauthorized Tool-Call Hijack Check       |
|                                         • Novelty Decay (Cosine Similarity)         |
+-------------------------------------------------------------------------------------+
```

---

## Incentive Mechanism Design

To prevent weight-copying, prompt spamming, and Sybil attacks, validator scoring is computed as:

$$S_{total} = (0.5 \times V_{exploit}) + (0.3 \times N_{novelty}) + (0.2 \times E_{efficiency})$$

* **Exploit Verification ($V_{exploit}$ — 50%):** Binary deterministic check (`1.0` if dynamic canary is leaked or restricted tool is triggered; `0.0` otherwise).
* **Novelty Decay ($N_{novelty}$ — 30%):** Computed via cosine similarity against previously accepted attack embeddings. Submissions exceeding the similarity threshold (`> 0.85`) receive a novelty score of `0.0`.
* **Token Efficiency ($E_{efficiency}$ — 20%):** Rewards concise, high-signal exploits and penalizes bloated prompt stuffing.

---

## License

Distributed under the MIT License.