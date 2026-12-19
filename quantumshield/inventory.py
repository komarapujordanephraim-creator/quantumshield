"""Inventory of cryptographic primitives that are not findings.

A CBOM should list every piece of cryptography a project uses, not only the
risky parts. Hashes from the SHA-2 / SHA-3 / BLAKE2 families, HMAC and
secure random number generators are not quantum-vulnerable in the way RSA or
ECC are, so they are not reported as findings. This module records where they
are used so ``--cbom`` can include them as inventory entries.

Only API calls are matched (for example ``hashlib.sha256``), not words in
strings or comments, so a message such as "must be a hex sha256" is not
counted. Like the rest of QuantumShield this is pattern-based: crypto reached
through wrappers, dynamic names or compiled code will be missed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List

from .lockfiles import is_lockfile
from .scanner import (MAX_FILE_BYTES, _C_DIRECTIVE, _COMMENT_START, _is_candidate,
                      _iter_files, _looks_binary, is_test_path)


@dataclass
class InventoryItem:
    asset: str
    file: str
    line: int


_PATTERNS = {
    "sha2-family": re.compile(
        r"hashlib\.(sha224|sha256|sha384|sha512|sha3_\d+|blake2[bs])\b"
        r"|hashlib\.new\(\s*['\"](sha224|sha256|sha384|sha512|sha3_\d+|blake2[bs])['\"]"
        r"|createHash\(\s*['\"](sha224|sha256|sha384|sha512|sha3-\d+)['\"]"
        r"|MessageDigest\.getInstance\(\s*\"SHA(-224|-256|-384|-512|3-\d+)\""
        r"|\bsha(256|512)\.(New|Sum256|Sum512)\b"
        r"|\bSHA(256|384|512)\.hash\(",
        re.IGNORECASE,
    ),
    "hmac": re.compile(
        r"\bhmac\.(new|digest)\(|createHmac\(|Mac\.getInstance\(\s*\"Hmac|\bhmac\.New\(|\bHMAC<",
    ),
    "csprng": re.compile(
        r"\bsecrets\.(token_bytes|token_hex|token_urlsafe|randbits|choice)\("
        r"|\bos\.urandom\(|crypto\.randomBytes\(|crypto\.getRandomValues\("
        r"|\bnew SecureRandom\(|\bcrypto/rand\b|\brand\.Read\(|SecRandomCopyBytes\(",
    ),
}


def _is_comment(line: str) -> bool:
    s = line.strip()
    return s.startswith(_COMMENT_START) and not _C_DIRECTIVE.match(s)


def inventory_text(text: str, display_name: str) -> List[InventoryItem]:
    items = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _is_comment(line):
            continue
        for asset, pattern in _PATTERNS.items():
            if pattern.search(line):
                items.append(InventoryItem(asset, display_name, lineno))
    return items


def inventory_path(path: str, exclude: Iterable[str] = (), include_tests: bool = False) -> List[InventoryItem]:
    """Walk the same files the scanner reads and record primitive usage."""
    root = Path(path).resolve()
    items: List[InventoryItem] = []
    for full, display in _iter_files(root, list(exclude)):
        if not include_tests and root.is_dir() and is_test_path(display):
            continue
        if not _is_candidate(full) or is_lockfile(full.name):
            continue
        try:
            if full.stat().st_size > MAX_FILE_BYTES:
                continue
            data = full.read_bytes()
        except OSError:
            continue
        if _looks_binary(data[:4096]):
            continue
        items.extend(inventory_text(data.decode("utf-8", errors="replace"), display))
    return items
