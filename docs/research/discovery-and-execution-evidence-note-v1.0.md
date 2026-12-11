# Discovery Findings and Execution Evidence: A Scoped Technical Note

Version: v1.0
Authors: Komarapu Jordan Ephraim (QuantumShield); Motohiro Suzuki (Quantum Security Verification, QSV)
Licence: CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). This licence applies to this joint technical note only. Each author's existing software, research artefacts and repositories keep their own licence terms.

## What was observed, what is illustrative, what is proposed

- Observed: six existing, public, first-party QSV execution summaries (Section 2).
- Illustrative: a QuantumShield dependency finding (Section 1).
- Proposed: how a finding could reference those summaries, and how that reference should behave when the code changes (Section 3).

Definition: "matches referenced revision" means a source-revision match only. It does not establish a matching build, runtime environment or deployed system.

## 1. The discovery finding (illustrative example, not an observed result)

As an example, suppose QuantumShield reports that a repository depends on CIRCL at commit `cfa7c70defd831ffb0792ab2af560bfef43d60ca`. The evidence level would be dependency inference from the repository's dependency metadata.

Limits: such a finding would not show that ML-DSA (or any specific CIRCL primitive) is used by the application, reachable at runtime, or present in a deployed binary.

## 2. The six pinned QSV references

The six historical, first-party QSV execution summaries record ML-DSA signature-verification results associated with the specified CIRCL source revision. All six recorded outcomes match their respective expected results. These summaries do not independently establish complete source-to-binary provenance, deployment linkage, or third-party reproduction. These selected results also do not establish complete FIPS 204 conformance or formal validation.

Pinned source: https://github.com/mokkunsuzuki-code/qsv-mldsa-interoperability-corpus/blob/fa388dee16d829b1a59d7fb62482bbff67f49740/results/qsv_mldsa_minimal_sixcase_execution_result_evidence_v0_1.json (entries `/results/0` to `/results/5`, circl)

## 3. Hypothetical revision change (proposed evidence-management approach; not implemented or experimentally demonstrated)

Suppose the repository later moves to a different CIRCL commit. Then:

- The earlier finding and its six references are preserved as history, unchanged.
- Applicability of the references to the new revision becomes "not established".
- The finding moves to a "needs recheck" state until new evidence for the new revision is linked.
- Nothing is silently carried forward or deleted.

## Credits

- Discovery perspective and finding model: Komarapu Jordan Ephraim, QuantumShield.
- Verification references and evidence boundaries: Motohiro Suzuki, QSV.
