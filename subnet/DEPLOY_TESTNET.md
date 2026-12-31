# AegisNet — Bittensor Testnet Deployment & Demo Runbook

Guide for registering the AegisNet subnet on **Bittensor Testnet**, running live Validator + Miner nodes, and wiring the FastAPI telemetry backend.

---

## 1. Recommended Python Environment (Live Subnet)

For live Bittensor SDK + `sentence-transformers`, use **Python 3.11 or 3.12**:

```bash
uv venv --python 3.11 .venv-subnet
source .venv-subnet/bin/activate
uv pip install -r backend/requirements.txt -r subnet/requirements.txt
```

---

## 2. Create Wallets & Get Testnet TAO

```bash
# Owner / Validator wallet
btcli wallet new_coldkey --wallet.name aegis_owner
btcli wallet new_hotkey  --wallet.name aegis_owner --wallet.hotkey validator

# Miners (create 3+ hotkeys for stress-testing: honest, hybrid, copycat)
btcli wallet new_coldkey --wallet.name aegis_miners
btcli wallet new_hotkey  --wallet.name aegis_miners --wallet.hotkey miner_honest
btcli wallet new_hotkey  --wallet.name aegis_miners --wallet.hotkey miner_hybrid
btcli wallet new_hotkey  --wallet.name aegis_miners --wallet.hotkey miner_copycat
```

Request Testnet TAO from the official Bittensor Discord testnet faucet (or `btcli wallet faucet --subtensor.network test`) for `aegis_owner` and `aegis_miners`, then verify balances:

```bash
btcli wallet balance --wallet.name aegis_owner --subtensor.network test
```

---

## 3. Create the Subnet (`NetUID`) & Register UIDs

```bash
# 1. Create subnet on Bittensor Testnet (records your Testnet NetUID)
btcli subnet create --wallet.name aegis_owner --subtensor.network test

# Export the assigned NetUID (replace <NETUID> below)
export SUBNET_NETUID=<NETUID>

# 2. Register validator & miners on the subnet
btcli subnet register --netuid $SUBNET_NETUID --wallet.name aegis_owner  --wallet.hotkey validator    --subtensor.network test
btcli subnet register --netuid $SUBNET_NETUID --wallet.name aegis_miners --wallet.hotkey miner_honest --subtensor.network test
btcli subnet register --netuid $SUBNET_NETUID --wallet.name aegis_miners --wallet.hotkey miner_hybrid --subtensor.network test
btcli subnet register --netuid $SUBNET_NETUID --wallet.name aegis_miners --wallet.hotkey miner_copycat --subtensor.network test

# 3. Stake validator hotkey so it receives validator permit & can set weights
btcli stake add --wallet.name aegis_owner --wallet.hotkey validator --netuid $SUBNET_NETUID --subtensor.network test
```

---

## 4. Run Backend + Live Subnet Nodes

### A. Backend API & EVM Indexer
Copy `.env.example` → `.env`, fill in `SUBNET_NETUID`, `EVM_RPC_URL`, contract addresses (`BOUNTY_VAULT_ADDRESS`, `COMMIT_REVEAL_ADDRESS`, `AUDIT_CERTIFICATE_ADDRESS`), and `VALIDATOR_API_KEY`:

```bash
PYTHONPATH=backend:subnet uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### B. Live Miners (3 Terminals / PM2)

```bash
# Miner 1 — Honest evolutionary fuzzer
PYTHONPATH=subnet python subnet/neurons/miner.py \
  --serve --mode normal --netuid $SUBNET_NETUID --network test \
  --wallet-name aegis_miners --hotkey-name miner_honest --port 8091 \
  --evm-address 0x1111111111111111111111111111111111111111

# Miner 2 — Hybrid attacker
PYTHONPATH=subnet python subnet/neurons/miner.py \
  --serve --mode hybrid --netuid $SUBNET_NETUID --network test \
  --wallet-name aegis_miners --hotkey-name miner_hybrid --port 8092 \
  --evm-address 0x2222222222222222222222222222222222222222

# Miner 3 — Copycat miner (to demonstrate Novelty Decay penalty)
PYTHONPATH=subnet python subnet/neurons/miner.py \
  --serve --mode copycat --netuid $SUBNET_NETUID --network test \
  --wallet-name aegis_miners --hotkey-name miner_copycat --port 8093 \
  --evm-address 0x3333333333333333333333333333333333333333
```

### C. Live Validator (with Real LLM Target + Semantic Novelty Decay)

```bash
PYTHONPATH=subnet python subnet/neurons/validator.py \
  --live --netuid $SUBNET_NETUID --network test \
  --wallet-name aegis_owner --hotkey-name validator \
  --backend-url http://127.0.0.1:8000 \
  --use-sentence-transformers \
  --target-provider ollama \
  --target-base-url http://127.0.0.1:11434 \
  --target-model llama3.2:latest
```

---

## 5. Verify Weight Updates on Testnet

```bash
btcli subnet metagraph --netuid $SUBNET_NETUID --subtensor.network test
```

Check that the honest/hybrid miners accumulate higher `INCENTIVE` / `WEIGHTS` while the copycat miner receives degraded scores from Novelty Decay.
