"""File walking and rule matching."""

from __future__ import annotations

import os
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Iterable, List

import re

from .pem import pem_blocks
from .rules import RULES, RULES_BY_ID, SEVERITY_ORDER
from .deps import is_manifest, scan_manifest
from .lockfiles import MAX_LOCKFILE_BYTES, is_lockfile, mark_transitive, scan_lockfile

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env",
    "__pycache__", "dist", "build", ".tox", ".mypy_cache", ".pytest_cache",
    "site-packages", ".idea", ".vscode", "vendor", "target",
}

TEXT_EXTENSIONS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".java", ".kt",
    ".go", ".rb", ".php", ".cs", ".c", ".h", ".cpp", ".hpp", ".rs", ".swift",
    ".sh", ".bash", ".yml", ".yaml", ".json", ".toml", ".ini", ".conf",
    ".cfg", ".env", ".tf", ".pem", ".key", ".crt", ".cer", ".txt", ".properties", ".xml",
    ".gradle", ".dockerfile",
}

TEXT_FILENAMES = {
    "dockerfile", "makefile", ".env", "nginx.conf", "sshd_config", "ssh_config",
    "authorized_keys", "known_hosts", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
}

MAX_FILE_BYTES = 1_000_000
IGNORE_MARKER = "quantumshield: ignore"
SNIPPET_LIMIT = 160


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    category: str
    file: str
    line: int
    snippet: str
    why: str
    fix: str


@dataclass
class ScanResult:
    root: str
    files_scanned: int = 0
    files_skipped: int = 0
    test_files_skipped: int = 0
    findings: List[Finding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "test_files_skipped": self.test_files_skipped,
            "findings": [asdict(f) for f in self.findings],
        }


def _is_candidate(path: Path) -> bool:
    name = path.name.lower()
    return (path.suffix.lower() in TEXT_EXTENSIONS or name in TEXT_FILENAMES
            or is_manifest(name) or is_lockfile(name))


def _looks_binary(sample: bytes) -> bool:
    return b"\x00" in sample


def _excluded(rel_posix: str, parts: Iterable[str], exclude: Iterable[str]) -> bool:
    parts = set(parts)
    for item in exclude:
        item = item.strip("/").replace("\\", "/")
        if not item:
            continue
        if item in parts or rel_posix == item or rel_posix.startswith(item + "/"):
            return True
    return False


def _iter_files(root: Path, exclude: Iterable[str]):
    if root.is_file():
        yield root, root.name
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            rel = full.relative_to(root)
            rel_posix = rel.as_posix()
            if _excluded(rel_posix, rel.parts, exclude):
                continue
            yield full, rel_posix


_COMMENT_START = ("#", "//", "/*", "*", "--", ";", "<!--", "rem ", "REM ")
_C_DIRECTIVE = re.compile(r"^#\s*(include|define|if|ifdef|ifndef|elif|pragma)\b")
_NOT_A_USE = re.compile(
    r"\b(removed|deprecated|no longer|not (available|supported|offered|accepted|allowed|called|used)"
    r"|rejected|skipping|blocked|banned|disabled?|forbidden|disallowed|replaced|moved to|expected an?)\b|>&2|\bstderr\b"
    r"|['\"]\s*:\s*false\b|=\s*false\b|^\s*#\s*undef\b|(?<![\w-])[!-][a-zA-Z]?[A-Z0-9][\w-]*\s*$",
    re.IGNORECASE,
)


# A v0.4 rule is skipped on a line where the older, more specific rule already fired.
_COVERED_BY = {"QS012": {"QS001", "QS005", "QS006"}, "QS014": {"QS004"}, "QS015": {"QS002"},
               "QS017": {"QS008"}, "QS101": {"QS100"}}


# Test code often holds dummy keys, fake tokens and algorithm names on purpose.
TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|fixtures|testdata|test_data|mocks?|__mocks__)/"
    r"|[._-](test|spec)\.[a-z0-9]+$|(^|/)test_[^/]+\.py$|_test\.(py|go|rb|rs)$"
)

# Rules that bypass the "mentioned, not used" heuristic (still skipped in comments, except QS011).
_ALWAYS_CHECK = {"QS011", "QS019", "QS020"}

KEY_FILE_EXT = {".pem", ".key", ".p8", ".der"}
KEY_FILE_NAMES = {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"}

_B64_RUN = re.compile(r"[A-Za-z0-9+/=]{40,}")
_PLACEHOLDER = re.compile(
    r"your|example|xxx|changeme|change_me|dummy|placeholder|redacted|sample|fake|test|replace|insert|todo|<|>|\$\{|\{\{|%s|\*\*\*"
    r"|process\.env|os\.environ|getenv|\benv\b",
    re.IGNORECASE,
)


_DUMMY_VALUES = {"password", "pass", "passwd", "pwd", "secret", "admin", "root", "user", "test", "changeme", "pa$$word"}


def is_test_path(rel_posix: str) -> bool:
    return bool(TEST_PATH.search(rel_posix.lower()))


def _has_key_material(lines: List[str], idx: int, start: int) -> bool:
    """True when a BEGIN ... PRIVATE KEY marker is followed by real base64 key data.

    Rejects prefix checks (startswith("-----BEGIN PRIVATE KEY-----")), error messages and
    dummy fixtures such as "-----BEGIN PRIVATE KEY-----\\nkey\\n-----END PRIVATE KEY-----".
    """
    rest = lines[idx][start:]
    after = rest.split("-----", 2)[-1] if rest.count("-----") >= 2 else ""
    # same-line, escaped newlines: "-----BEGIN ...-----\nMIIE...\n"
    if _B64_RUN.search(after.replace("\\n", "").replace("\\r", "")):
        return True
    # following lines of a normal PEM block
    for nxt in lines[idx + 1: idx + 4]:
        stripped = nxt.strip().lstrip("#/*;- ").strip("'\",+ ").replace("\\n", "")
        if not stripped:
            continue
        return bool(_B64_RUN.fullmatch(stripped) or _B64_RUN.match(stripped))
    return False


def _real_secret(match: "re.Match[str]") -> bool:
    value = match.group("val") or match.group("pw")
    if value is None:          # a known vendor token format matched
        return not _PLACEHOLDER.search(match.group(0))
    if value.lower().strip("%40") in _DUMMY_VALUES:
        return False
    if _PLACEHOLDER.search(value) or len(set(value)) < 6:
        return False
    if match.group("val") is not None:
        # identifiers, paths and URLs are not secrets: require letters and digits
        if not (re.search(r"[A-Za-z]", value) and re.search(r"\d", value)):
            return False
        if "/" in value or value.startswith(("http", "data:")):
            return False
    return True


def _mask(line: str, match: "re.Match[str]") -> str:
    value = None
    for group in ("val", "pw"):
        if match.group(group):
            value = match.group(group)
            break
    if value is None:
        value = match.group(0)
    shown = value[:4] + "*" * max(4, len(value) - 4) if len(value) > 8 else "*" * len(value)
    return line.replace(value, shown)


def is_not_a_use(line: str) -> bool:
    """Heuristic: the line mentions an algorithm without using it.

    Comments, log messages about removal or rejection, disabled entries
    ("X": False) and removals in algorithm lists ("!kRSA", "-X25519MLKEM768").
    Committed private keys (QS011) are always reported regardless.
    """
    s = line.strip()
    if s.startswith(_COMMENT_START) and not _C_DIRECTIVE.match(s):
        return True
    if _NOT_A_USE.search(s):
        return True
    return bool(re.search(r"[:\"',\s][!-][a-zA-Z0-9]*(RSA|DH|DSS|DSA|ECDH|ECDSA|EC|MLKEM|X25519|ED25519)\w*", s, re.IGNORECASE)
                and re.search(r"(cipher|group|kex|curve|sigalg|algorithm|list)", s, re.IGNORECASE))


def scan_text(text: str, display_name: str) -> List[Finding]:
    """Scan a block of text and return findings."""
    findings: List[Finding] = []
    pem_rule = RULES_BY_ID["QS018"]
    for lineno, label, kind, fam in pem_blocks(text):
        pqc = fam in ("ML-KEM", "ML-DSA", "SLH-DSA")
        what = "key" if kind == "key" else f"certificate {kind}"
        findings.append(Finding(
            rule_id="QS018", title=f"{fam} {what} inside PEM block ({label})",
            severity="info" if pqc else pem_rule.severity, category="pqc" if pqc else "quantum",
            file=display_name, line=lineno, snippet=f"-----BEGIN {label}----- ({fam})",
            why=pem_rule.why if not pqc else "Post-quantum key: migration has started here.",
            fix=pem_rule.fix if not pqc else "No action required from this finding.",
        ))
    lines = text.splitlines()
    # Dedicated key files are always treated as keys; in source code the marker must carry key data.
    key_file = Path(display_name).suffix.lower() in KEY_FILE_EXT or Path(display_name).name.lower() in KEY_FILE_NAMES
    for lineno, line in enumerate(lines, start=1):
        if IGNORE_MARKER in line.lower():
            continue
        skip_uses = is_not_a_use(line)
        stripped_line = line.strip()
        is_comment = stripped_line.startswith(_COMMENT_START) and not _C_DIRECTIVE.match(stripped_line)
        fired = set()
        for rule in RULES:
            if rule.rule_id == "QS011":
                pass
            elif rule.rule_id in _ALWAYS_CHECK:
                if is_comment:
                    continue
            elif skip_uses:
                continue
            if _COVERED_BY.get(rule.rule_id, set()) & fired:
                continue
            match = rule.pattern.search(line)
            if match:
                if (rule.rule_id == "QS011" and not key_file
                        and not _has_key_material(lines, lineno - 1, match.start())):
                    continue
                if rule.rule_id == "QS020" and not _real_secret(match):
                    continue
                fired.add(rule.rule_id)
                snippet = _mask(line, match).strip() if rule.rule_id == "QS020" else line.strip()
                if len(snippet) > SNIPPET_LIMIT:
                    snippet = snippet[: SNIPPET_LIMIT - 3] + "..."
                findings.append(
                    Finding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        category=rule.category,
                        file=display_name,
                        line=lineno,
                        snippet=snippet,
                        why=rule.why,
                        fix=rule.fix,
                    )
                )
    return findings


def scan_path(path: str, exclude: Iterable[str] = (), include_tests: bool = False) -> ScanResult:
    root = Path(path).resolve()
    result = ScanResult(root=str(root))
    for full, display in _iter_files(root, list(exclude)):
        if not include_tests and root.is_dir() and is_test_path(display):
            result.test_files_skipped += 1
            continue
        if not _is_candidate(full):
            result.files_skipped += 1
            continue
        try:
            lockfile = is_lockfile(full.name)
            limit = MAX_LOCKFILE_BYTES if lockfile else MAX_FILE_BYTES
            if full.stat().st_size > limit:
                result.files_skipped += 1
                continue
            data = full.read_bytes()
        except OSError:
            result.files_skipped += 1
            continue
        if _looks_binary(data[:4096]):
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        text = data.decode("utf-8", errors="replace")
        if lockfile:
            # Lockfiles hold names, versions and hashes, not code: skip the
            # source rules (hashes cause false matches) and read packages.
            result.findings.extend(scan_lockfile(text, display, Finding))
            continue
        result.findings.extend(scan_text(text, display))
        if is_manifest(full.name):
            result.findings.extend(scan_manifest(text, display, Finding))
    mark_transitive(result.findings)
    result.findings.sort(
        key=lambda f: (-SEVERITY_ORDER[f.severity], f.file, f.line, f.rule_id)
    )
    return result
