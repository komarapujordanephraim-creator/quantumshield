"""CycloneDX 1.6 CBOM (Cryptographic Bill of Materials) export.

A CBOM lists the cryptographic assets a project uses: algorithms, protocols,
keys and credentials, plus the crypto libraries it depends on. This module
turns a QuantumShield scan into a CycloneDX 1.6 JSON document so the result can
be handed to procurement, auditors or other CBOM tools.

Mapping notes (be honest about the limits):

* Findings are grouped into one component per asset, with every place it was
  found listed under ``evidence.occurrences``.
* Where algorithms.py can name the exact algorithm (SHA-512, AES-256-GCM), the
  component carries that name. Otherwise it keeps the family name.
* Values come from pattern matching, so key sizes, curves and modes are only
  recorded when the rule itself identifies them. Unknown details are left out
  rather than guessed.
* Hard-coded credentials and private keys are listed by location only. The
  secret value is never copied into the CBOM.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional

from . import __version__
from .algorithms import describe
from .rules import SEVERITY_ORDER
from .scanner import ScanResult

# rule id -> asset definition. "kind" is algorithm | protocol | material.
# nist_level follows CycloneDX nistQuantumSecurityLevel: 0 means broken by a
# large quantum computer; 1 is roughly AES-128 strength.
_ASSETS: Dict[str, dict] = {
    "rsa": dict(kind="algorithm", name="RSA", primitive="pke", nist_level=0, quantum_vulnerable=True),
    "ecc": dict(kind="algorithm", name="Elliptic-curve cryptography (ECDSA, ECDH, EdDSA, X25519)",
                primitive="other", nist_level=0, quantum_vulnerable=True),
    "dh": dict(kind="algorithm", name="Diffie-Hellman (finite field)", primitive="key-agree",
               nist_level=0, quantum_vulnerable=True),
    "dsa": dict(kind="algorithm", name="DSA", primitive="signature", nist_level=0, quantum_vulnerable=True),
    "jwt-sign": dict(kind="algorithm", name="JWT signing with RSA, ECDSA or EdDSA", primitive="signature",
                     nist_level=0, quantum_vulnerable=True),
    "ssh-key": dict(kind="algorithm", name="SSH host or user key (ssh-rsa, ssh-dss)", primitive="signature",
                    nist_level=0, quantum_vulnerable=True),
    "aes-128": dict(kind="algorithm", name="AES-128", primitive="block-cipher", nist_level=1,
                    quantum_vulnerable=False, param="128"),
    "weak-hash": dict(kind="algorithm", name="MD5 or SHA-1", primitive="hash", nist_level=0,
                      quantum_vulnerable=False),
    "weak-cipher": dict(kind="algorithm", name="Weak cipher or hash (DES, 3DES, RC4, RC2, MD4)",
                        primitive="other", nist_level=0, quantum_vulnerable=False),
    "small-key": dict(kind="material", name="Small public-key size (512, 768 or 1024 bits)",
                      material_type="key", quantum_vulnerable=True),
    "legacy-tls": dict(kind="protocol", name="Legacy SSL/TLS protocol version", protocol_type="tls",
                       quantum_vulnerable=False),
    "private-key": dict(kind="material", name="Private key embedded in source", material_type="private-key",
                        quantum_vulnerable=False),
    "pem-public-key": dict(kind="material", name="Public-key algorithm inside a PEM block",
                           material_type="public-key", quantum_vulnerable=True),
    "credential": dict(kind="material", name="Hard-coded API key, token or credential",
                       material_type="credential", quantum_vulnerable=False),
    "pqc": dict(kind="algorithm", name="Post-quantum algorithm referenced (ML-KEM, ML-DSA, SLH-DSA or similar)",
                primitive="other", quantum_vulnerable=False),
    # Inventory-only assets (not findings): recorded so the CBOM lists all crypto in use.
    "sha2-family": dict(kind="algorithm", name="SHA-2 / SHA-3 / BLAKE2 hash", primitive="hash",
                        quantum_vulnerable=False),
    "hmac": dict(kind="algorithm", name="HMAC", primitive="mac", quantum_vulnerable=False),
    "csprng": dict(kind="algorithm", name="Cryptographically secure random number generator",
                   primitive="drbg", quantum_vulnerable=False),
}

_RULE_TO_ASSET = {
    "QS001": "rsa", "QS012": "rsa",
    "QS002": "ecc", "QS015": "ecc", "QS016": "ecc",
    "QS003": "dh", "QS013": "dh",
    "QS004": "dsa", "QS014": "dsa",
    "QS005": "jwt-sign",
    "QS006": "ssh-key",
    "QS007": "aes-128",
    "QS008": "weak-hash",
    "QS017": "weak-cipher",
    "QS009": "small-key",
    "QS010": "legacy-tls",
    "QS011": "private-key",
    "QS018": "pem-public-key",
    "QS020": "credential",
    "QS100": "pqc", "QS101": "pqc",
}

# Configuration problems that are not crypto assets themselves. They are counted
# in the metadata so nothing disappears silently.
_NOT_AN_ASSET = {"QS019"}

_PURL_TYPE = {"pypi": "pypi", "npm": "npm", "go": "golang", "cargo": "cargo",
              "maven": "maven", "rubygems": "gem", "composer": "composer"}


def _purl_name(package: str) -> str:
    """Package name in purl form: scoped npm '@x/y' -> '%40x/y', Maven 'g:a' -> 'g/a'."""
    name = package.replace(":", "/")
    return "%40" + name[1:] if name.startswith("@") else name


def _dep_rules() -> Dict[str, object]:
    from . import deps
    out = {}
    for value in vars(deps).values():
        if isinstance(value, (list, tuple)) and value and hasattr(value[0], "package"):
            for rule in value:
                out[rule.rule_id] = rule
    return out


def _worst(severities: List[str]) -> str:
    return max(severities, key=lambda s: SEVERITY_ORDER.get(s, 0)) if severities else "info"


def _occurrences(findings) -> List[dict]:
    seen, out = set(), []
    for f in findings:
        key = (f.file, f.line)
        if key in seen:
            continue
        seen.add(key)
        out.append({"location": f.file, "line": f.line})
    return out


def _props(pairs) -> List[dict]:
    return [{"name": n, "value": str(v)} for n, v in pairs if v is not None and v != ""]


def _crypto_component(key: str, findings, inventory=()) -> dict:
    spec = _ASSETS[key]
    rule_ids = sorted({f.rule_id for f in findings})
    comp = {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto:{key}",
        "name": spec["name"],
        "evidence": {"occurrences": _occurrences(list(findings) + list(inventory))},
        "properties": _props([
            ("quantumshield:rule-ids", ",".join(rule_ids)),
            ("quantumshield:severity", _worst([f.severity for f in findings]) if findings else None),
            ("quantumshield:source", "finding" if findings else "inventory"),
            ("quantumshield:quantum-vulnerable", str(spec["quantum_vulnerable"]).lower()),
            ("quantumshield:occurrence-count", len(findings) + len(inventory)),
        ]),
    }
    if spec["kind"] == "algorithm":
        algo = {"primitive": spec["primitive"]}
        if "param" in spec:
            algo["parameterSetIdentifier"] = spec["param"]
        if "nist_level" in spec:
            algo["nistQuantumSecurityLevel"] = spec["nist_level"]
        comp["cryptoProperties"] = {"assetType": "algorithm", "algorithmProperties": algo}
    elif spec["kind"] == "protocol":
        comp["cryptoProperties"] = {"assetType": "protocol",
                                    "protocolProperties": {"type": spec["protocol_type"]}}
    else:
        comp["cryptoProperties"] = {"assetType": "related-crypto-material",
                                    "relatedCryptoMaterialProperties": {"type": spec["material_type"]}}
    return comp


def _exact_component(name: str, uses, findings) -> dict:
    """One component for an exactly named algorithm, with the findings it explains."""
    spec = describe(name)
    comp = {
        "type": "cryptographic-asset",
        "bom-ref": f"algorithm:{name.lower()}",
        "name": name,
        "evidence": {"occurrences": _occurrences(uses)},
        "properties": _props([
            ("quantumshield:rule-ids", ",".join(sorted({f.rule_id for f in findings}))),
            ("quantumshield:severity", _worst([f.severity for f in findings]) if findings else None),
            ("quantumshield:source", "finding" if findings else "inventory"),
            ("quantumshield:evidence", ",".join(sorted({u.evidence for u in uses}))),
            ("quantumshield:quantum-vulnerable", str(spec["quantum_vulnerable"]).lower()),
            ("quantumshield:occurrence-count", len(_occurrences(uses))),
        ]),
    }
    if spec["kind"] == "protocol":
        comp["cryptoProperties"] = {"assetType": "protocol",
                                    "protocolProperties": {"type": "tls", "version": spec["version"]}}
        return comp
    algo = {"primitive": spec["primitive"]}
    if spec.get("param"):
        algo["parameterSetIdentifier"] = spec["param"]
    if spec.get("nist_level") is not None:
        algo["nistQuantumSecurityLevel"] = spec["nist_level"]
    comp["cryptoProperties"] = {"assetType": "algorithm", "algorithmProperties": algo}
    return comp


def _library_component(rule, findings) -> dict:
    purl_type = _PURL_TYPE.get(str(rule.ecosystem).lower())
    name = rule.package
    if purl_type == "maven" and findings:
        # The rule knows the artifact prefix (bcprov); the manifest has the full name (bcprov-jdk18on).
        m = re.search(rf"{re.escape(name)}[\w.-]*", findings[0].snippet)
        name = m.group(0) if m else name
    comp = {
        "type": "library",
        "bom-ref": f"lib:{rule.ecosystem}:{rule.package}",
        "name": name,
        "evidence": {"occurrences": _occurrences(findings)},
        "properties": _props([
            ("quantumshield:rule-ids", ",".join(sorted({f.rule_id for f in findings}))),
            ("quantumshield:ecosystem", rule.ecosystem),
            ("quantumshield:severity", _worst([f.severity for f in findings])),
            ("quantumshield:category", rule.category),
            ("quantumshield:note", rule.title),
            ("quantumshield:transitive", "true" if all("(locked)" in f.title for f in findings) else "false"),
        ]),
    }
    # Maven purls need a group id; the rule only knows the artifact name, so skip it there.
    if purl_type and not (purl_type == "maven" and ":" not in rule.package):
        comp["purl"] = f"pkg:{purl_type}/{_purl_name(rule.package)}"
    return comp


def cbom_dict(result: ScanResult, serial: Optional[str] = None, timestamp: Optional[str] = None,
              inventory: Optional[list] = None, algorithms: Optional[list] = None) -> dict:
    """Return the scan as a CycloneDX 1.6 CBOM dictionary.

    ``inventory`` is an optional list of InventoryItem (see inventory.py) for
    primitives that are not findings, such as SHA-256, HMAC and CSPRNG use.
    ``algorithms`` is an optional list of AlgorithmUse (see algorithms.py). A
    finding or inventory item on a line whose algorithm is known by name moves
    from the family component to the component with the exact name.
    """
    groups: Dict[str, list] = {}
    dep_groups: Dict[str, list] = {}
    skipped: Dict[str, int] = {}
    dep_rules = _dep_rules()

    for f in result.findings:
        if f.rule_id in _RULE_TO_ASSET:
            groups.setdefault(_RULE_TO_ASSET[f.rule_id], []).append(f)
        elif f.rule_id in dep_rules:
            dep_groups.setdefault(f.rule_id, []).append(f)
        else:
            skipped[f.rule_id] = skipped.get(f.rule_id, 0) + 1

    inv_groups: Dict[str, list] = {}
    for item in inventory or []:
        inv_groups.setdefault(item.asset, []).append(item)

    by_name: Dict[str, list] = {}
    explained: Dict[tuple, set] = {}
    for use in algorithms or []:
        by_name.setdefault(use.name, []).append(use)
        for family in describe(use.name)["families"]:
            explained.setdefault((family, use.file, use.line), set()).add(use.name)
    exact_findings: Dict[str, list] = {}
    for grouped in (groups, inv_groups):
        for family in list(grouped):
            left = []
            for item in grouped[family]:
                names = explained.get((family, item.file, item.line))
                if not names:
                    left.append(item)
                elif grouped is groups:
                    for name in names:
                        exact_findings.setdefault(name, []).append(item)
            if left:
                grouped[family] = left
            else:
                del grouped[family]

    components = [_exact_component(n, by_name[n], exact_findings.get(n, [])) for n in sorted(by_name)]
    components += [_crypto_component(k, groups.get(k, []), inv_groups.get(k, []))
                  for k in _ASSETS if k in groups or k in inv_groups]
    components += [_library_component(dep_rules[r], dep_groups[r]) for r in sorted(dep_groups)]

    vulnerable = sum(1 for c in components
                     if any(p["name"] == "quantumshield:quantum-vulnerable" and p["value"] == "true"
                            for p in c.get("properties", [])))

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{
                "type": "application",
                "name": "quantumshield",
                "version": __version__,
                "externalReferences": [{
                    "type": "vcs",
                    "url": "https://github.com/komarapujordanephraim-creator/quantumshield",
                }],
            }]},
            "component": {"type": "application", "bom-ref": "scanned-project",
                          "name": result.root.rstrip("/\\").split("/")[-1].split("\\")[-1] or result.root},
            "properties": _props([
                ("quantumshield:files-scanned", result.files_scanned),
                ("quantumshield:files-skipped", result.files_skipped),
                ("quantumshield:test-files-skipped", result.test_files_skipped),
                ("quantumshield:quantum-vulnerable-assets", vulnerable),
                ("quantumshield:findings-not-in-cbom",
                 ",".join(f"{k}={v}" for k, v in sorted(skipped.items()))),
                ("quantumshield:method",
                 "pattern-based static scan; details not identified by a rule are omitted, not guessed"),
            ]),
        },
        "components": components,
        "dependencies": [{"ref": "scanned-project", "dependsOn": [c["bom-ref"] for c in components]}],
    }


def cbom_report(result: ScanResult, inventory: Optional[list] = None, algorithms: Optional[list] = None) -> str:
    """Return the scan as CycloneDX 1.6 CBOM JSON text."""
    return json.dumps(cbom_dict(result, inventory=inventory, algorithms=algorithms), indent=2)
