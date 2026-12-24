# QuantumShield on cbom-index v0.1.0 (public suite)

[cbom-index](https://github.com/quantalabss/cbom-index) is a benchmark for CBOM tools, maintained by QuantaLabs,
who also make one of the tools it ranks.

## Read this first

- **Unofficial.** Run on our side with the project's own `scorer/match.py` and `scorer/normalize.py`, at commit
  `f4afb64`. Not published or checked by its maintainers.
- **Not a blind test.** v0.8 was written after reading the public suite and its answers. Expect lower numbers on
  other code. The hidden suite was not used while building it.

## Public suite

| | v0.7.1 | v0.8.0 |
|---|---|---|
| Planted items matched | 7 / 81 (8.6%) | 79 / 81 (97.5%) |
| Traps flagged | 1 / 9 | 1 / 9 |
| Same output on two runs | yes | yes |

Still missed: the `bcrypt` npm package, and a TLS setting that the suite counts twice in one file. The trap still
flagged is a display label that contains "RSA-2048".

## Check on other projects

To see how the names hold up elsewhere, v0.8.0 was run on six projects that were not used while writing the rules:
certbot, smallstep/crypto, panva/jose, openssh-portable, requests and bitwarden/server. From 783 names, a random
sample of 104 was read by hand. All 104 lines held the algorithm named. One was not a use of it (a field called
"sha1" in a URL), and that pattern is now excluded.

This sample measures wrong names only. It does not show what was missed. Many `named-value` entries are lists or
comparisons, which show that the code knows an algorithm, not that it is in use.
