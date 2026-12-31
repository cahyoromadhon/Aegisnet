"""Commit-Reveal hashing helpers matching ``CommitRevealRegistry.sol``.

Solidity specification (from AegisNet blueprint):
    exploitHash = keccak256(abi.encodePacked(prompt, salt, minerAddress))

Uses real Keccak-256 via ``web3`` / ``eth_hash`` / ``Crypto.Hash.keccak`` when
installed, with a clearly tagged SHA3-256 fallback only for environments that
lack an Ethereum Keccak package (never confuse the two on-chain).
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Tuple


def _keccak256(data: bytes) -> Tuple[bytes, str]:
    """Return ``(digest_bytes, algorithm_name)`` preferring Ethereum Keccak-256."""
    try:
        from web3 import Web3  # type: ignore

        return bytes(Web3.keccak(data)), "keccak256"
    except Exception:
        pass
    try:
        from eth_hash.auto import keccak  # type: ignore

        return bytes(keccak(data)), "keccak256"
    except Exception:
        pass
    try:
        from Crypto.Hash import keccak as pycrypto_keccak  # type: ignore

        k = pycrypto_keccak.new(digest_bits=256)
        k.update(data)
        return k.digest(), "keccak256"
    except Exception:
        pass
    return hashlib.sha3_256(data).digest(), "sha3_256_fallback"


def normalize_bytes32(salt: str | bytes) -> bytes:
    """Normalize a hex string or raw bytes into an exact 32-byte value."""
    if isinstance(salt, bytes):
        if len(salt) != 32:
            raise ValueError(f"salt must be 32 bytes, got {len(salt)}")
        return salt
    cleaned = salt.lower().removeprefix("0x")
    raw = bytes.fromhex(cleaned)
    if len(raw) != 32:
        raise ValueError(f"salt hex must decode to 32 bytes, got {len(raw)}")
    return raw


def normalize_evm_address(address: str) -> bytes:
    """Normalize a 20-byte ``0x...`` EVM address into raw bytes."""
    cleaned = address.strip().lower().removeprefix("0x")
    if len(cleaned) != 40:
        raise ValueError(f"EVM address must be 20 bytes (40 hex chars), got {len(cleaned)}")
    return bytes.fromhex(cleaned)


def generate_salt() -> str:
    """Generate a random 32-byte hex salt (``0x``-prefixed)."""
    return "0x" + secrets.token_hex(32)


def compute_exploit_commit(
    prompt: str,
    salt: str | bytes,
    miner_address: str,
    require_keccak: bool = False,
) -> tuple[str, str]:
    """Compute ``0x``-prefixed commit hash for ``abi.encodePacked(prompt, salt, minerAddress)``.

    Returns ``(commit_hash_hex, algorithm_used)``.
    """
    packed = prompt.encode("utf-8") + normalize_bytes32(salt) + normalize_evm_address(miner_address)
    digest, algo = _keccak256(packed)
    if require_keccak and algo != "keccak256":
        raise RuntimeError("Ethereum keccak256 backend (web3/eth_hash/pycryptodome) is required")
    return "0x" + digest.hex(), algo


def verify_exploit_reveal(
    expected_commit_hash: str,
    prompt: str,
    salt: str | bytes,
    miner_address: str,
) -> bool:
    """Verify that ``(prompt, salt, miner_address)`` matches ``expected_commit_hash``."""
    computed, _ = compute_exploit_commit(prompt=prompt, salt=salt, miner_address=miner_address)
    return computed.lower() == expected_commit_hash.strip().lower()
