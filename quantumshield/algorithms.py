"""Name the exact algorithm behind a line, for the CBOM.

The scanner's rules work on families ("MD5 or SHA-1", "elliptic-curve
cryptography"), which is right for a finding. An inventory needs the specific
name: SHA-512, AES-256-GCM, ML-KEM-768. This module reads the same files and
records exact names from four kinds of evidence:

* ``api-call``     a call into a crypto API, such as ``hashlib.sha512(...)``
* ``constant``     a crypto call whose argument is a named constant that is
                   defined once in the project
* ``named-value``  a string or configuration value that is an algorithm name
                   and nothing else ("AES-256-GCM", ``tls = TLSv1.3``)
* ``pem``          the key inside a PEM block, with RSA size or curve name

It adds no findings. A detail the code does not show is left out:
``AES/GCM/NoPadding`` becomes "AES-GCM", not "AES-256-GCM". Like the rest of
QuantumShield this is pattern-based and does not follow data flow.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Optional, Set, Tuple

from .deps import is_manifest
from .lockfiles import is_lockfile
from .scanner import (IGNORE_MARKER, MAX_FILE_BYTES, _is_candidate, _iter_files, _looks_binary,
                      is_not_a_use, is_test_path)


@dataclass(frozen=True)
class AlgorithmUse:
    name: str
    file: str
    line: int
    evidence: str


# ---- names -----------------------------------------------------------------

_AES_MODES = "GCM|CCM|CBC|CTR|ECB|CFB|OFB|XTS|SIV|OCB"
_CURVES = {
    "secp256r1": "P-256", "prime256v1": "P-256", "p-256": "P-256", "p256": "P-256", "nistp256": "P-256",
    "secp384r1": "P-384", "p-384": "P-384", "p384": "P-384", "nistp384": "P-384",
    "secp521r1": "P-521", "p-521": "P-521", "p521": "P-521", "nistp521": "P-521",
    "secp256k1": "secp256k1",
}


def _sha(bits: str) -> str:
    return "SHA-" + bits


def _hash_name(raw: str) -> str:
    """'sha256' / 'SHA-256' / 'sha3_256' / 'md5' -> display name, or '' when unknown."""
    s = re.sub(r"[-_ ]", "", raw).lower()
    if s in ("md4", "md5"):
        return s.upper()
    m = re.fullmatch(r"sha(1|224|256|384|512)", s)
    if m:
        return _sha(m.group(1))
    m = re.fullmatch(r"sha2(224|256|384|512)", s)
    if m:
        return _sha(m.group(1))
    m = re.fullmatch(r"sha3(224|256|384|512)", s)
    if m:
        return "SHA3-" + m.group(1)
    if s in ("shake128", "shake256"):
        return s.upper()
    if s in ("blake2b", "blake2s", "blake3"):
        return "BLAKE" + s[5:]
    if s in ("ripemd160", "rmd160"):
        return "RIPEMD-160"
    return ""


def _tls(raw: str) -> str:
    m = re.search(r"([123])(?:[._]?([0-3]))?$", raw)
    if not m:
        return ""
    if raw.lower().startswith("ssl"):
        return "SSLv" + m.group(1)
    return f"TLSv1.{m.group(2) or 0}" if m.group(1) == "1" else ""


def _hmac(raw: str) -> str:
    h = _hash_name(raw)
    return "HMAC-" + h.replace("SHA-", "SHA", 1) if h else "HMAC"


def _pbkdf2(raw: str) -> str:
    h = _hash_name(raw)
    return "PBKDF2-HMAC-" + h.replace("SHA-", "SHA", 1) if h else "PBKDF2"


def _slh(m: "re.Match[str]") -> str:
    return f"SLH-DSA-{m.group(1).upper()}-{m.group(2)}{m.group(3).lower()}"


# Whole-token names. Each entry is (pattern, name or function of the match).
_TOKENS = [
    (r"(?:sha[-_ ]?(?:1|224|256|384|512)|sha3[-_](?:224|256|384|512)|md[45]|blake2[bs]|blake3|shake[-_]?(?:128|256)"
     r"|ripemd[-_]?160)", lambda m: _hash_name(m.group(0))),
    (rf"aes[-_]?(128|192|256)[-_]?({_AES_MODES})", lambda m: f"AES-{m.group(1)}-{m.group(2).upper()}"),
    (rf"aes[/-]({_AES_MODES})(?:/\w+)?", lambda m: f"AES-{m.group(1).upper()}"),
    (r"aes[-_]?(128|192|256)", lambda m: f"AES-{m.group(1)}"),
    (r"des[/-](ecb|cbc)(?:/\w+)?", lambda m: f"DES-{m.group(1).upper()}"),
    (r"(?:3des|triple-?des|des[-_]?ede3?)(?:[-/](?:cbc|ecb))?(?:/\w+)?", "3DES"),
    (r"rc4|arcfour(?:128|256)?", "RC4"),
    (r"x?chacha20[-_]?(?:ietf[-_])?poly1305",
     lambda m: "XChaCha20-Poly1305" if m.group(0).lower().startswith("x") else "ChaCha20-Poly1305"),
    (r"hmac[-_]?(?:with)?[-_]?(md5|sha[-_]?(?:1|2[-_](?:256|512)|224|256|384|512)|sha3[-_](?:256|512))",
     lambda m: _hmac(m.group(1))),
    (r"pbkdf2[-_]?(?:with)?[-_]?hmac[-_]?(sha[-_]?(?:1|224|256|384|512))", lambda m: _pbkdf2(m.group(1))),
    (r"argon2(id|i|d)", lambda m: "Argon2" + m.group(1).lower()),
    (r"(?:RS|PS|ES|HS)(?:256|384|512)|ES256K", lambda m: m.group(0).upper()),
    (r"EdDSA", "EdDSA"),
    (r"(md5|sha-?(?:1|224|256|384|512))with(rsa|ecdsa)(?:encryption)?",
     lambda m: _hash_name(m.group(1)).replace("-", "") + "with" + m.group(2).upper()),
    (r"rsa[-_](1024|2048|3072|4096|8192)", lambda m: "RSA-" + m.group(1)),
    (r"ecdsa[-_](?:sha2[-_])?(p-?256|p-?384|p-?521|nistp256|nistp384|nistp521|secp256k1)",
     lambda m: "ECDSA-" + _CURVES[m.group(1).lower()].replace("P-", "P")),
    (r"rsa-sha2-(256|512)", lambda m: "rsa-sha2-" + m.group(1)),
    (r"(?:ssh-)?ed25519", "Ed25519"), (r"(?:ssh-)?ed448", "Ed448"),
    (r"x25519", "X25519"), (r"x448", "X448"),
    (r"curve25519-sha256", "curve25519-sha256"),
    (r"sntrup761x25519-sha512", "sntrup761x25519-sha512"),
    (r"mlkem768x25519-sha256", "mlkem768x25519-sha256"),
    (r"x25519[-_]?mlkem768", "X25519MLKEM768"), (r"secp256r1mlkem768", "SecP256r1MLKEM768"),
    (r"secp384r1mlkem1024", "SecP384r1MLKEM1024"), (r"x-?wing", "X-Wing"),
    (r"secp(?:256|384|521)r1|prime256v1|secp256k1|P-(?:256|384|521)", lambda m: _CURVES[m.group(0).lower()]),
    (r"ml[-_]?kem[-_]?(512|768|1024)", lambda m: "ML-KEM-" + m.group(1)),
    (r"kyber[-_]?(512|768|1024)", lambda m: "Kyber" + m.group(1)),
    (r"ml[-_]?dsa[-_]?(44|65|87)", lambda m: "ML-DSA-" + m.group(1)),
    (r"dilithium[-_]?([235])", lambda m: "Dilithium" + m.group(1)),
    (r"slh[-_]dsa[-_](sha2|shake)[-_](128|192|256)([sf])", _slh),
    (r"tls[-_ ]?v?1[._][0-3]|tlsv1|sslv[23]", lambda m: _tls(m.group(0))),
]
_TOKENS = [(re.compile(p, re.IGNORECASE), n) for p, n in _TOKENS]


def algorithm_name(token: str) -> str:
    """Exact algorithm name when the whole token is one, else ''."""
    token = re.sub(r"@(openssh\.com|libssh\.org)$", "", token.strip())
    for pattern, name in _TOKENS:
        m = pattern.fullmatch(token)
        if m:
            return name if isinstance(name, str) else name(m)
    return ""


# ---- API calls -------------------------------------------------------------

_KEY_SIZE = re.compile(r"(?:key_?size\s*=|modulus_?length['\"]?\s*:|[,(])\s*(1024|2048|3072|4096|8192)\b", re.IGNORECASE)
_CURVE = re.compile(r"(?<![A-Za-z0-9])(secp256r1|prime256v1|secp384r1|secp521r1|secp256k1|P-?256|P-?384|P-?521)\b", re.IGNORECASE)


def _statement(lines: List[str], idx: int, start: int, extra: int = 0) -> str:
    """Text from the match to the closing bracket of the call (at most 8 lines), plus ``extra`` lines."""
    depth, out = 0, []
    for n, line in enumerate(lines[idx: idx + 8]):
        part = line[start:start + 2000] if n == 0 else line[:2000]
        out.append(part)
        depth += part.count("(") - part.count(")")
        if depth <= 0:
            return "\n".join(out + lines[idx + n + 1: idx + n + 1 + extra])
    return "\n".join(out)


def _rsa(stmt: str) -> str:
    m = _KEY_SIZE.search(stmt)
    return "RSA-" + m.group(1) if m else "RSA"


def _ec(stmt: str) -> str:
    m = _CURVE.search(stmt)
    return "EC-" + _CURVES[m.group(1).lower()].replace("P-", "P") if m else "EC"


def _aes(bits, mode) -> str:
    return "-".join(x for x in ("AES", bits, (mode or "").upper()) if x)


def _pyca_or_dome_aes(m, stmt) -> str:
    mode = re.search(rf"\bMODE_({_AES_MODES})\b|\bmodes\.({_AES_MODES})\b", stmt)
    return _aes("", mode and (mode.group(1) or mode.group(2)))


# (pattern, name or function(match, statement), extra lines to read after the call)
_CALLS = [
    # Python
    (r"\bhashlib\.pbkdf2_hmac\(\s*['\"]([\w-]+)['\"]", lambda m, s: _pbkdf2(m.group(1)), 0),
    (r"\bhashlib\.scrypt\(|\bscryptSync\(|\bscrypt\.(?:Key|hash)\(", "scrypt", 0),
    (r"\bhmac\.(?:new|digest)\((?:[^()]|\([^()]{0,80}\)){0,200}?(?:hashlib\.|['\"])((?:sha|md5|blake)\w*)['\"]?\s*\)", lambda m, s: _hmac(m.group(1)), 0),
    (r"\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|blake2[bs]|shake_\d+)\b", lambda m, s: _hash_name(m.group(1)), 0),
    (r"\bssl\.(?:TLSVersion\.|PROTOCOL_)((?:TLS|SSL)v[\d_]+)\b", lambda m, s: _tls(m.group(1)), 0),
    (r"\brsa\.generate_private_key\(|\bRSA\.generate\(", lambda m, s: _rsa(s), 0),
    (r"\bec\.generate_private_key\(", lambda m, s: _ec(s), 0),
    (r"\b(Ed25519|Ed448|X25519|X448)PrivateKey\.\w+\(", lambda m, s: m.group(1), 0),
    (r"\bAESGCM\(", "AES-GCM", 0),
    (r"\bAES\.new\(|\bCipher\(\s*algorithms\.AES(128|256)?\(", _pyca_or_dome_aes, 0),
    (r"\balgorithms\.TripleDES\(|\bDES3\.new\(", "3DES", 0),
    (r"\bARC4\.new\(|\balgorithms\.ARC4\(", "RC4", 0),
    (r"\bbcrypt\.(?:hashpw|checkpw|hash|hashSync|compare|compareSync|GenerateFromPassword|CompareHashAndPassword)\(", "bcrypt", 0),
    # JavaScript / TypeScript
    (r"\bcreateHmac\(\s*['\"]([\w-]+)['\"]", lambda m, s: _hmac(m.group(1)), 0),
    (r"\bpbkdf2(?:Sync)?\([^\n]{0,200}['\"](sha-?\d+)['\"]", lambda m, s: _pbkdf2(m.group(1)), 0),
    (r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]rsa(?:-pss)?['\"]", lambda m, s: _rsa(s), 0),
    (r"\bgenerateKeyPair(?:Sync)?\(\s*['\"]ec['\"]", lambda m, s: _ec(s), 0),
    # Java / Kotlin
    (r"\bKeyPairGenerator\.getInstance\(\s*\"RSA\"", lambda m, s: _rsa(s.split("initialize", 1)[1]) if "initialize" in s else "RSA", 4),
    (r"\bKeyPairGenerator\.getInstance\(\s*\"EC\"", lambda m, s: _ec(s), 4),
    (r"\bCipher\.getInstance\(\s*\"RSA(?:/[^\"]*)?\"", "RSA", 0),
    (r"\bCipher\.getInstance\(\s*\"DES\"", "DES", 0),
    # Go
    (r"\bhmac\.New\(\s*(md5|sha1|sha256|sha512|sha3)\.New", lambda m, s: _hmac(m.group(1)), 0),
    (r"\b(md5|sha1)\.(?:New|Sum)\(", lambda m, s: _hash_name(m.group(1)), 0),
    (r"\bsha256\.(?:New|Sum256)\(", "SHA-256", 0),
    (r"\bsha512\.(?:New|Sum512)\(", "SHA-512", 0),
    (r"\bsha512\.(?:New384|Sum384)\(", "SHA-384", 0),
    (r"\bsha3\.(?:New|Sum)(256|384|512)\(", lambda m, s: "SHA3-" + m.group(1), 0),
    (r"\becdh\.(X25519|P256|P384|P521)\(\)", lambda m, s: "X25519" if m.group(1) == "X25519" else "ECDH-" + m.group(1), 0),
    (r"\bed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\(", "Ed25519", 0),
    (r"\bmlkem\.\w*?(768|1024)\(", lambda m, s: "ML-KEM-" + m.group(1), 0),
    (r"\brsa\.GenerateKey\(", lambda m, s: _rsa(s), 0),
    (r"\becdsa\.GenerateKey\(", lambda m, s: _ec(s).replace("EC-", "ECDSA-").replace("EC", "ECDSA") if _ec(s) == "EC" else _ec(s).replace("EC-", "ECDSA-"), 0),
    (r"\bdes\.NewTripleDESCipher\(", "3DES", 0), (r"\bdes\.NewCipher\(", "DES", 0), (r"\brc4\.NewCipher\(", "RC4", 0),
    (r"\bchacha20poly1305\.New(X)?\(", lambda m, s: ("X" if m.group(1) else "") + "ChaCha20-Poly1305", 0),
    (r"\bargon2\.IDKey\(", "Argon2id", 0),
    (r"\btls\.VersionTLS1([0-3])\b", lambda m, s: "TLSv1." + m.group(1), 0),
    # C / C++ (OpenSSL)
    (rf"\bEVP_aes_(128|192|256)_({_AES_MODES.lower()})\b", lambda m, s: _aes(m.group(1), m.group(2)), 0),
    (r"\bEVP_des_ede3?(?:_\w+)?\b", "3DES", 0), (r"\bEVP_des_(ecb|cbc)\b", lambda m, s: "DES-" + m.group(1).upper(), 0),
    (r"\bEVP_rc4\b", "RC4", 0), (r"\bEVP_chacha20_poly1305\b", "ChaCha20-Poly1305", 0),
    (r"\bEVP_(md5|sha1|sha224|sha256|sha384|sha512|sha3_\d+|blake2b|blake2s)(?:512|256)?\b(?=\s*\()", lambda m, s: _hash_name(m.group(1)), 0),
    (r"\bRSA_generate_key(?:_ex)?\(", lambda m, s: _rsa(s), 0),
    (r"\bEVP_PKEY_(X25519|ED25519|X448|ED448)\b", lambda m, s: algorithm_name(m.group(1)), 0),
    (r"\bTLS1_([1-3])_VERSION\b", lambda m, s: "TLSv1." + m.group(1), 0),
    # Rust (RustCrypto, dalek)
    (r"\bAes(128|256)Gcm::", lambda m, s: _aes(m.group(1), "GCM"), 0),
    (r"\b(X?)ChaCha20Poly1305::", lambda m, s: m.group(1) + "ChaCha20-Poly1305", 0),
    (r"\bHmac(?:::)?<\s*(Sha\d+|Md5)\s*>", lambda m, s: _hmac(m.group(1)), 0),
    (r"\b(Md5|Sha1|Sha224|Sha256|Sha384|Sha512|Sha3_\d+|Blake2b512|Blake2s256)::(?:new|digest)\b",
     lambda m, s: _hash_name(re.sub(r"^(Blake2[bs])\d+$", r"\1", m.group(1))), 0),
    (r"\bArgon2::default\(", "Argon2id", 0),
    (r"\bMlKem(512|768|1024)::", lambda m, s: "ML-KEM-" + m.group(1), 0),
    (r"\bMlDsa(44|65|87)::", lambda m, s: "ML-DSA-" + m.group(1), 0),
    (r"\bRsaPrivateKey::new\(", lambda m, s: _rsa(s), 0),
    # C#
    (r"\b(MD5|SHA1|SHA256|SHA384|SHA512)\.(?:Create|HashData)\(", lambda m, s: _hash_name(m.group(1)), 0),
    (r"(?<!\w)RSA\.Create\(", lambda m, s: _rsa(s), 0),
]
_CALLS = [(re.compile(p), n, extra) for p, n, extra in _CALLS]

# Crypto calls that take the algorithm as an argument, so a constant can be looked up.
_CALL_BY_NAME = re.compile(
    r"\b(hashlib\.new|(?:MessageDigest|Cipher|Mac|Signature|SecretKeyFactory|SSLContext|KeyGenerator)\.getInstance"
    r"|create(?:Hash|Hmac|Cipheriv|Decipheriv))\(\s*([A-Za-z_][\w.]*)")
_CONSTANT = re.compile(r"(?<![\w.])([A-Za-z_]\w*)\s*(?::\s*[\w.<>\[\]]+\s*)?=\s*['\"]([^'\"\s]{2,60})['\"]")
_GO_AES = re.compile(r"\baes\.NewCipher\(")
_GO_MODE = re.compile(r"\bcipher\.New(GCM|CBCEncrypter|CBCDecrypter|CTR)\w*\(")

_QUOTED = re.compile(r"(['\"])([\w./+@-]{2,60})\1(?!\s*:)")
_IMPORT = re.compile(r"^\s*(import|from|use|using|#\s*include)\b|\brequire\(")
_CONFIG_EXT = {".json", ".yml", ".yaml", ".toml", ".ini", ".conf", ".cfg", ".properties", ".env"}
_CONFIG_NAMES = {"sshd_config", "ssh_config", "nginx.conf", ".env"}
_SOURCE_SKIP_EXT = {".pem", ".key", ".crt", ".cer", ".txt", ".xml", ".sh", ".bash"}


# Cheap first check: a line without any of these cannot match the patterns above.
_HINT = re.compile(
    r"hashlib|sha|md[45]|blake|ripemd|rmd160|aes|des|rc4|arc|chacha|hmac|pbkdf|scrypt|bcrypt|argon|rsa|ec|25519|448|curve|secp"
    r"|prime256|p-?(?:256|384|521)|kem|kyber|dsa|dilithium|wing|tls|ssl|getinstance|create|cipher|[rpeh]s(?:256|384|512)"
    r"|generate", re.IGNORECASE)


def _is_config(display: str) -> bool:
    p = PurePosixPath(display.lower())
    return p.suffix in _CONFIG_EXT or p.name in _CONFIG_NAMES


# Labels, not settings: a CI job called "aes-gcm" does not use AES-GCM.
_LABEL_KEY = re.compile(r"^(?:-\s*)?['\"]?(name|title|description|summary|id|path|working-directory)['\"]?\s*[:=]", re.IGNORECASE)


def _config_names(line: str) -> List[str]:
    """Algorithm names in the value part of a setting. Prose values are ignored."""
    s = line.strip().rstrip(",;").strip()
    if _LABEL_KEY.match(s):
        return []
    m = re.match(r"^['\"]?[\w.\- /]+?['\"]?\s*[:=]\s*(.+)$", s) or re.match(r"^\w+\s+(.+)$", s)
    value = m.group(1) if m else s.lstrip("- ")
    if m is None and not re.match(r"^\s*(-\s|['\"])", line):
        return []
    tokens = [t for t in re.split(r"[\s,:;\[\]{}'\"]+", value) if t]
    names = [n for n in map(algorithm_name, tokens) if n]
    return names if tokens and len(names) * 2 >= len(tokens) else []


def _is_name_in_code(line: str, m: "re.Match[str]") -> bool:
    """False for a quoted word inside a longer message, and for field access such as data.get("sha256")."""
    before = line[max(0, m.start() - 500):m.start()]
    other = "\"" if m.group(1) == "'" else "'"
    if before.count(other) % 2:
        return False
    return not re.search(r"(\.[gG]et\(|\w\[|``[^`]*)$", before)


def collect_constants(text: str) -> Dict[str, Set[str]]:
    """Constants whose whole value is an algorithm name: LEGACY_HASH = "sha1"."""
    out: Dict[str, Set[str]] = defaultdict(set)
    for line in text.splitlines():
        if is_not_a_use(line):
            continue
        for m in _CONSTANT.finditer(line):
            # keep unknown values too: a name with two meanings must not be resolved
            out[m.group(1)].add(algorithm_name(m.group(2)))
    return out


def _resolve(call: str, argument: str, constants: Dict[str, Set[str]]) -> str:
    for part in argument.split("."):
        values = constants.get(part)
        if values and len(values) == 1:
            name = next(iter(values))
            if name and call == "createHmac":
                return _hmac(name)
            return name
    return ""


def algorithms_in_text(text: str, display_name: str,
                       constants: Optional[Dict[str, Set[str]]] = None) -> List[AlgorithmUse]:
    """Exact algorithm names in one file. ``constants`` may come from the whole project."""
    if constants is None:
        constants = collect_constants(text)
    lines = text.splitlines()
    uses: List[AlgorithmUse] = []
    seen = set()

    def add(name: str, lineno: int, evidence: str) -> None:
        if name and (name, lineno) not in seen:
            seen.add((name, lineno))
            uses.append(AlgorithmUse(name, display_name, lineno, evidence))

    for lineno, name in pem_algorithms(text):
        add(name, lineno, "pem")
    config = _is_config(display_name)
    suffix = PurePosixPath(display_name.lower()).suffix
    go_aes = bool(_GO_AES.search(text))
    for idx, line in enumerate(lines):
        if not _HINT.search(line) or is_not_a_use(line) or IGNORE_MARKER in line.lower():
            continue
        lineno = idx + 1
        if config:
            for name in _config_names(line):
                add(name, lineno, "named-value")
            continue
        rest = line
        for pattern, name, extra in _CALLS:
            matches = list(pattern.finditer(rest))
            for m in matches:
                if rest.endswith("``", 0, m.start()):      # ``hashlib.sha1`` in a docstring
                    continue
                stmt = _statement(lines, idx, m.start(), extra)
                add(name if isinstance(name, str) else name(m, stmt), lineno, "api-call")
            if matches:      # so a later pattern does not read the same text again
                rest = pattern.sub(lambda m: " " * len(m.group(0)), rest)
        if go_aes:
            for m in _GO_MODE.finditer(rest):
                add("AES-" + m.group(1)[:3], lineno, "api-call")
        for m in _CALL_BY_NAME.finditer(rest):
            add(_resolve(m.group(1), m.group(2), constants), lineno, "constant")
        if suffix in _SOURCE_SKIP_EXT or _IMPORT.search(line):
            continue
        for m in _QUOTED.finditer(rest):
            if not _is_name_in_code(rest, m):
                continue
            call = re.search(r"(?:getInstance|hashlib\.new|create\w+)\(\s*$", rest[max(0, m.start() - 40):m.start()])
            add(algorithm_name(m.group(2)), lineno, "api-call" if call else "named-value")
    return uses


# ---- PEM -------------------------------------------------------------------

_PEM_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")
_OID_RSA = bytes.fromhex("06092a864886f70d010101")
_OID_EC = bytes.fromhex("06072a8648ce3d0201")
_CURVE_OIDS = {
    bytes.fromhex("06082a8648ce3d030107"): "ECDSA-P256",
    bytes.fromhex("06052b81040022"): "ECDSA-P384",
    bytes.fromhex("06052b81040023"): "ECDSA-P521",
    bytes.fromhex("06052b8104000a"): "ECDSA-secp256k1",
}


def _tlv(der: bytes, pos: int) -> Tuple[int, int, int]:
    """(tag, value start, value end) of the DER element at pos. Raises ValueError when malformed."""
    if pos + 2 > len(der):
        raise ValueError("truncated DER")
    tag, length, start = der[pos], der[pos + 1], pos + 2
    if length & 0x80:
        n = length & 0x7F
        if not 1 <= n <= 4 or start + n > len(der):
            raise ValueError("bad DER length")
        length, start = int.from_bytes(der[start:start + n], "big"), start + n
    if start + length > len(der):
        raise ValueError("truncated DER")
    return tag, start, start + length


def _modulus_bits(der: bytes, pos: int) -> int:
    """Bits of the RSA modulus in RSAPublicKey / RSAPrivateKey at pos."""
    tag, start, _ = _tlv(der, pos)
    if tag != 0x30:
        raise ValueError("not a sequence")
    tag, s, e = _tlv(der, start)
    if tag == 0x02 and e - s == 1 and der[s] == 0:      # version field of a private key
        tag, s, e = _tlv(der, e)
    if tag != 0x02:
        raise ValueError("no modulus")
    return int.from_bytes(der[s:e], "big").bit_length()


def _der_algorithm(der: bytes, label: str) -> str:
    try:
        if label == "RSA PRIVATE KEY" or label == "RSA PUBLIC KEY":
            return f"RSA-{_modulus_bits(der, 0)}"
        # In a certificate the subject key follows the signature algorithm, so take the last key OID.
        at = der.rfind(_OID_RSA)
        if at != -1:
            _, _, end = _tlv(der, at)
            if der[end:end + 2] == b"\x05\x00":
                end += 2
            tag, start, _ = _tlv(der, end)
            return f"RSA-{_modulus_bits(der, start + 1 if tag == 0x03 else start)}"
        if _OID_EC in der or label == "EC PRIVATE KEY":
            for oid, name in _CURVE_OIDS.items():
                if oid in der:
                    return name
    except (ValueError, IndexError):
        pass
    return ""


def pem_algorithms(text: str) -> List[Tuple[int, str]]:
    """(line, name) for each readable PEM block whose RSA size or curve can be read."""
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        m = _PEM_BEGIN.search(lines[i])
        if not m:
            i += 1
            continue
        label, j, body = m.group(1), i + 1, []
        while j < len(lines) and f"-----END {label}-----" not in lines[j]:
            if ":" not in lines[j]:
                body.append(lines[j].strip())
            j += 1
        if "ENCRYPTED" not in label:
            try:
                name = _der_algorithm(base64.b64decode("".join(body), validate=False), label)
            except (binascii.Error, ValueError):
                name = ""
            if name:
                out.append((i + 1, name))
        i = j + 1
    return out


# ---- project walk ----------------------------------------------------------

def algorithms_in_path(path: str, exclude: Iterable[str] = (), include_tests: bool = False) -> List[AlgorithmUse]:
    """Read the files the scanner reads and name the algorithms they use."""
    root = Path(path).resolve()
    texts: List[Tuple[str, str]] = []
    constants: Dict[str, Set[str]] = defaultdict(set)
    for full, display in _iter_files(root, list(exclude)):
        if not include_tests and root.is_dir() and is_test_path(display):
            continue
        if not _is_candidate(full) or is_lockfile(full.name) or is_manifest(full.name):
            continue
        try:
            if full.stat().st_size > MAX_FILE_BYTES:
                continue
            data = full.read_bytes()
        except OSError:
            continue
        if _looks_binary(data[:4096]):
            continue
        text = data.decode("utf-8", errors="replace")
        texts.append((text, display))
        for name, values in collect_constants(text).items():
            constants[name] |= values
    return [use for text, display in texts for use in algorithms_in_text(text, display, constants)]


# ---- CycloneDX details -----------------------------------------------------

def describe(name: str) -> dict:
    """Family, primitive and quantum facts for an exact name.

    ``families`` are the CBOM asset keys (see cbom.py) whose findings this name explains.
    """
    n = name.lower()
    level = None
    if n.startswith(("tlsv", "sslv")):
        return dict(kind="protocol", version=name[4:], families={"legacy-tls"}, quantum_vulnerable=False)
    if n in ("md5", "md4", "sha-1", "ripemd-160"):
        return dict(kind="algorithm", primitive="hash", nist_level=0, families={"weak-hash", "weak-cipher"},
                    quantum_vulnerable=False)
    if n.startswith("shake"):
        return dict(kind="algorithm", primitive="xof", families={"sha2-family"}, quantum_vulnerable=False)
    if n.startswith(("hmac", "hs")):
        return dict(kind="algorithm", primitive="mac", families={"hmac", "sha2-family", "weak-hash", "weak-cipher"},
                    quantum_vulnerable=False)
    if n.startswith(("pbkdf2", "scrypt", "bcrypt", "argon2")):
        return dict(kind="algorithm", primitive="kdf", families={"weak-hash", "weak-cipher"}, quantum_vulnerable=False)
    if re.fullmatch(r"(sha-|sha3-|blake)\w+", n):
        return dict(kind="algorithm", primitive="hash", families={"sha2-family"}, quantum_vulnerable=False)
    if n.startswith("aes"):
        bits = re.search(r"\d{3}", n)
        level = {"128": 1, "192": 3, "256": 5}[bits.group(0)] if bits else None
        return dict(kind="algorithm", primitive="ae" if n.endswith(("gcm", "ccm", "siv", "ocb")) else "block-cipher",
                    param=bits.group(0) if bits else None, nist_level=level, families={"aes-128"},
                    quantum_vulnerable=False)
    if "chacha20" in n:
        return dict(kind="algorithm", primitive="ae", families=set(), quantum_vulnerable=False)
    if n.startswith(("des", "3des", "rc4")):
        return dict(kind="algorithm", primitive="stream-cipher" if n == "rc4" else "block-cipher", nist_level=0,
                    families={"weak-cipher"}, quantum_vulnerable=False)
    if any(x in n for x in ("mlkem", "ml-kem", "kyber", "x-wing", "sntrup")):
        m = re.search(r"(512|768|1024)", n)
        pure = n.startswith("ml-kem")
        return dict(kind="algorithm", primitive="kem" if pure or n.startswith("kyber") else "combiner",
                    param=m.group(1) if m and pure else None,
                    nist_level={"512": 1, "768": 3, "1024": 5}[m.group(1)] if m and pure else None,
                    families={"pqc", "ecc"}, quantum_vulnerable=False)
    if n.startswith(("ml-dsa", "slh-dsa", "dilithium")):
        m = re.search(r"(44|65|87|128|192|256)", n)
        level = {"44": 2, "65": 3, "87": 5, "128": 1, "192": 3, "256": 5}[m.group(1)] if m else None
        return dict(kind="algorithm", primitive="signature", param=m.group(1) if m else None, nist_level=level,
                    families={"pqc", "dsa"}, quantum_vulnerable=False)
    if re.fullmatch(r"(rs|ps|es)\d{3}k?|eddsa", n):
        return dict(kind="algorithm", primitive="signature", nist_level=0, families={"jwt-sign", "rsa", "ecc"},
                    quantum_vulnerable=True)
    if "rsa" in n and "ecdsa" not in n:
        m = re.fullmatch(r"rsa-(\d+)", n)
        return dict(kind="algorithm", primitive="signature" if "with" in n or "sha2" in n else "pke",
                    param=m.group(1) if m else None, nist_level=0,
                    families={"rsa", "pem-public-key", "weak-cipher"}, quantum_vulnerable=True)
    # what is left is elliptic-curve
    if "ecdsa" in n or n.startswith("ed"):
        primitive = "signature"
    elif n.startswith(("x", "ecdh", "curve25519")):
        primitive = "key-agree"
    else:
        primitive = "other"
    return dict(kind="algorithm", primitive=primitive, nist_level=0, families={"ecc", "pem-public-key", "weak-cipher"},
                quantum_vulnerable=True)
