<p align="center">
  <img src="docs/banner.svg" alt="QuantumShield" width="100%">
</p>

A small command-line tool that scans source code and configuration files for cryptography that a future quantum computer is expected to break, and for common classical crypto mistakes. It helps teams start a **cryptographic inventory** and plan a migration to the NIST post-quantum standards.

No dependencies. Python 3.8+.

## Why this exists

Attackers can record encrypted traffic today and decrypt it once quantum computers are strong enough ("harvest now, decrypt later"). Before you can migrate, you need to know where RSA, elliptic curves and Diffie-Hellman are used. NIST published the first post-quantum standards in August 2024: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA).

## Report preview

The HTML report is a single offline file: animated 3D scan visual, severity filter, search, and expandable fix guidance for every finding. Respects reduced-motion settings.

<p align="center">
  <img src="docs/report-preview.png" alt="QuantumShield HTML report" width="90%">
</p>

A project landing page is in `docs/index.html` (open it locally, or serve it with GitHub Pages: Settings, Pages, branch `main`, folder `/docs`).

## Install and run

```bash
git clone https://github.com/komarapujordanephraim-creator/quantumshield.git
cd quantumshield

python -m quantumshield scan path/to/your/project
python -m quantumshield scan path/to/your/project --html report.html
python -m quantumshield scan path/to/your/project --format json > report.json
python -m quantumshield scan path/to/your/project --sarif results.sarif
python -m quantumshield scan path/to/your/project --cbom cbom.json
```

Optional install as a command:

```bash
pip install -e .
quantumshield scan .
```

## Use it in GitHub Actions

QuantumShield ships a reusable composite action. Add this workflow to scan on every push and send findings to the Security tab:

```yaml
name: QuantumShield
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: komarapujordanephraim-creator/quantumshield@main
        with:
          path: .
          fail-on: none
```

Inputs: `path` (default `.`), `fail-on` (`critical`/`high`/`medium`/`low`/`none`, default `none`), `sarif-file` (default `quantumshield.sarif`), `upload-sarif` (default `true`). Results appear under **Security → Code scanning**.

## Options

| Option | Meaning |
|---|---|
| `--html FILE` | Write a standalone HTML report |
| `--format json` | Print machine-readable JSON |
| `--format sarif` / `--sarif FILE` | SARIF 2.1.0 for GitHub code scanning |
| `--format cbom` / `--cbom FILE` | CycloneDX 1.6 CBOM (cryptographic bill of materials) |
| `--exclude NAME` | Skip a directory or relative path (repeatable) |
| `--include-tests` | Also scan test files and fixtures (skipped by default since v0.6: they often hold dummy keys on purpose) |
| `--fail-on LEVEL` | Exit code 1 if a finding at this level or higher exists (`critical`, `high`, `medium`, `low`, `none`). Default `high` |

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` usage error.

Suppress a line you have reviewed by adding `quantumshield: ignore` in a comment on that line.

## What it detects (v0.2)

| ID | Finding | Severity | Type |
|---|---|---|---|
| QS001 | RSA usage | high | quantum |
| QS002 | ECC, ECDSA, ECDH, Ed25519, X25519 | high | quantum |
| QS003 | Diffie-Hellman | high | quantum |
| QS004 | DSA | high | quantum |
| QS005 | JWT signing with RS/PS/ES/EdDSA | medium | quantum |
| QS006 | ssh-rsa / ssh-dss keys | medium | quantum |
| QS007 | AES-128 (reduced margin vs Grover) | low | quantum |
| QS008 | MD5 / SHA-1 | medium | classical |
| QS009 | Key size 512/768/1024 | high | classical |
| QS010 | SSLv2/v3, TLS 1.0/1.1 | medium | classical |
| QS011 | Private key committed to source (in code, only when real key data follows the marker) | critical | classical |
| QS019 | TLS certificate verification disabled | high | classical |
| QS020 | Hard-coded API key, token or credential (value masked in output) | critical | classical |
| QS100 | Post-quantum algorithm referenced | info | pqc |
| QS012 | RSA in TLS suites, signature schemes, key types, OIDs | high | quantum |
| QS013 | Finite-field Diffie-Hellman (suites, groups, IKE, SSH) | high | quantum |
| QS014 | DSA / DSS | high | quantum |
| QS015 | Elliptic curve by curve name, key type or OID | high | quantum |
| QS016 | Ed25519 / Ed448 / X25519 / X448 OIDs | high | quantum |
| QS017 | DES, 3DES, RC4, RC2, MD4, SHA-1, MD5 by name | medium | classical |
| QS018 | Algorithm inside a PEM block (generic labels decoded) | high | quantum |
| QS101 | Post-quantum OIDs, LMS / XMSS, ML_KEM-style names | info | pqc |

### New in v0.8: exact algorithm names in the CBOM

The CBOM now names the specific algorithm where the code shows it: `SHA-512` instead of "SHA-2 / SHA-3 / BLAKE2 hash", `AES-256-GCM`, `RSA-2048`, `ECDSA-P256`, `TLSv1.2`, `ML-KEM-768`. Each entry says what it is based on (`quantumshield:evidence`):

| Evidence | Meaning |
|---|---|
| `api-call` | A call into a crypto API (`hashlib.sha512(...)`, `Cipher.getInstance("...")`, `EVP_aes_256_gcm()`) |
| `constant` | A crypto call whose argument is a constant with one value in the project, also across files |
| `named-value` | A string or setting that is an algorithm name and nothing else. This includes lists of supported algorithms, so it means "known to this code", not proof of use |
| `pem` | RSA size or curve read from a key or certificate |

- A detail the code does not show is left out: `AES/GCM/NoPadding` is listed as `AES-GCM`, and `key_size=bits` as `RSA`. Where no exact name can be read, the family entry stays, so nothing is dropped.
- Findings, severities and exit codes work as before. New files are read: `.crt`, `.cer`, `sshd_config`, `ssh_config`, and `find_package(OpenSSL)` in `CMakeLists.txt`. A project that has these can show new findings.
- **If you read the CBOM with a script:** component names and `bom-ref` values changed from families (`crypto:weak-hash`) to exact names (`algorithm:md5`) where one is known.
- Test results and their limits: [bench/cbom-index/RESULTS.md](bench/cbom-index/RESULTS.md).

### New in v0.7: CycloneDX 1.6 CBOM export

Banks, regulators and enterprise buyers increasingly ask suppliers for a **CBOM** (cryptographic bill of materials) as the first step of post-quantum migration. `--cbom FILE` (or `--format cbom`) writes the scan as a CycloneDX 1.6 document:

- One `cryptographic-asset` component per asset (RSA, ECC, Diffie-Hellman, DSA, JWT signing, AES-128, weak hashes and ciphers, legacy TLS, embedded keys, hard-coded credentials, post-quantum algorithms), with every file and line listed under `evidence.occurrences`.
- `nistQuantumSecurityLevel` is `0` for algorithms a large quantum computer breaks, `1` for AES-128.
- Crypto libraries from manifests and lockfiles become `library` components with a package URL (purl).
- Hard-coded credentials and private keys are listed **by location only**; the secret value is never copied into the CBOM.
- Details that cannot be identified (key size, curve, mode) are left out rather than guessed, and findings that are not crypto assets (such as disabled TLS verification) are counted in the metadata so nothing is dropped silently.

The output validates against the official CycloneDX 1.6 JSON schema (checked with `cyclonedx-python-lib` strict validation).

**v0.7.1:** the CBOM now also lists crypto that is used but not risky, so it is a complete inventory rather than a list of problems: SHA-2 / SHA-3 / BLAKE2 hashes, HMAC and secure random number generators (`hashlib.sha256`, `hmac.new`, `secrets.token_bytes`, `crypto.randomBytes` and similar). Only API calls are matched, not words in strings or comments, and these entries are marked `quantumshield:source = inventory` with no severity. They do not appear as findings in the text, HTML or SARIF reports. Also fixed: QS017 no longer treats lowercase keys such as `"head_sha"` (git commit ids) as SHA-1 cipher suites.

### New in v0.6
- **QS019** flags disabled TLS certificate checks (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify: true`, `ssl.CERT_NONE`, `NODE_TLS_REJECT_UNAUTHORIZED=0` and similar).
- **QS020** flags hard-coded credentials: known token formats, `api_key = "..."` style assignments and connection strings with a password. Placeholders and environment references are ignored, and the value is masked in every report.
- **QS011** no longer fires on prefix checks, error messages or dummy fixtures that mention `-----BEGIN PRIVATE KEY-----` without key data. Dedicated key files (`.pem`, `.key`, `id_rsa` ...) are still always reported.
- Test files and fixtures are skipped by default and counted in the summary; use `--include-tests` to scan them.

### New in v0.2: dependency-level discovery

Many projects never call RSA or ECC directly: a library does it for them. QuantumShield now reads dependency manifests and lists the crypto libraries a project pulls in.

Manifests: `requirements*.txt`, `pyproject.toml`, `Pipfile`, `setup.cfg`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle`, `Gemfile`, `composer.json`.

| Signal | Example | Severity |
|---|---|---|
| Unmaintained / discontinued crypto library | `pycrypto`, `crypto-js` | high / medium |
| Library that exists to do RSA or ECC | `rsa`, `ecdsa`, `node-rsa`, `elliptic`, `jsrsasign` | medium |
| General crypto, JWT, SSH libraries | `cryptography`, `PyJWT`, `golang.org/x/crypto`, Bouncy Castle | low |
| Post-quantum libraries (migration already started) | `liboqs-python`, `@noble/post-quantum`, `cloudflare/circl` | info |

Rule IDs start with `QSD`. Try it: `python -m quantumshield scan examples/deps_demo`.

### New in v0.4: measured against ShorList

[ShorList](https://github.com/shorlist/shorlist) is an open catalogue of the forms in which public-key crypto appears in code and config, with decoys. On its quantum axis, line-exact hits went from **36.1% to 81.5%** (1465 rows), and decoys flagged by mistake from 66 to 41 (174 decoys).

- Generic PEM labels (`PRIVATE KEY`, `PUBLIC KEY`, `CERTIFICATE`) are decoded and the algorithm OID inside is reported. Certificates report the signature algorithm and the subject key as separate findings.
- New rules for TLS cipher suites, signature schemes, groups, OIDs, curve names and weak ciphers.
- Mentions that are not uses are skipped: comments, removal or rejection messages, `"X": False`, and removals such as `-X25519MLKEM768` or `!kRSA`. Committed private keys are always reported.

These are unofficial numbers from our own scoring script, and the v0.4 rules were written after reading the catalogue, so this is not a blind test. Details and how to reproduce: [bench/shorlist/RESULTS.md](bench/shorlist/RESULTS.md).

### New in v0.3: lockfiles, versions and transitive dependencies

A manifest only shows what a project asks for. The lockfile shows what actually gets installed. QuantumShield now reads lockfiles, so findings include the **locked version** and catch crypto libraries that arrive **through other packages**.

Lockfiles: `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock` (classic and Berry), `pnpm-lock.yaml`, `poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `Cargo.lock`, `go.sum`, `composer.lock`, `Gemfile.lock`, `gradle.lockfile`.

- `(locked)`: the project names the package directly; the finding shows the exact version.
- `(transitive)`: the package is only in the lockfile, so another dependency pulls it in.

Example from a real npm project that only asks for `jsonwebtoken` and `crypto-browserify`:

```text
[MEDIUM] QSD103 ECC library: elliptic (transitive)
    package-lock.json:345
    elliptic 6.6.1
[LOW] QSD106 JWT library: jsonwebtoken (locked)
    package-lock.json:603
    jsonwebtoken 9.0.3
```

Lockfiles are parsed line by line with no extra dependencies, and nothing from the project is executed. Try it: `python -m quantumshield scan examples/lockfile_demo`.

Languages and files covered: Python, JavaScript/TypeScript, Java, Kotlin, Go, Ruby, PHP, C#, C/C++, Rust, Swift, shell, YAML, JSON, TOML, INI, Terraform, PEM and common config files.

## Limitations (read this)

- Detection is **pattern-based**, line by line. It does not parse code or follow data flow.
- It can **miss** crypto used through wrappers or runtime configuration, and transitive dependencies when no lockfile is committed. It skips lines that look like comments or removals, so a real use written on such a line can be missed, and it can still **flag** harmless mentions.
- It does not scan compiled binaries, container images or network traffic.
- A clean result does **not** prove a system is quantum-safe.
- Severity reflects general guidance, not your specific threat model.

## Run the tests

```bash
python -m unittest discover -s tests -t . -v
```

## Roadmap

- [x] v0.1 Pattern scanner, text/JSON/HTML reports, CI exit codes
- [x] v0.2 Dependency manifest checks (Python, npm, Go, Rust, Java, Ruby, PHP)
- [x] v0.3 Lockfiles: locked versions and transitive dependencies (npm, yarn, pnpm, Poetry, uv, PDM, Pipenv, Cargo, Go, Composer, Bundler, Gradle)
- [x] v0.4 ShorList-driven rules, PEM decoding, not-a-use filter
- [ ] Per-language parsing (Python AST)
- [x] v0.5 SARIF 2.1.0 output (GitHub code scanning)
- [x] v0.5 A reusable GitHub Action (composite, uploads SARIF to code scanning)
- [x] v0.7 CycloneDX 1.6 CBOM export
- [x] v0.8 Exact algorithm names in the CBOM

## Credits and license

MIT. Fonts embedded in the report and landing page: Instrument Serif and Inter, both under the SIL Open Font License 1.1 (see `licenses/`).
