# Evidence and reproducibility

## Verified locally

- 54 direct-mode tests passed with Python 3.12, `genlayer-test==0.29.2`, SDK `v0.2.16` and deterministic/mock LLM fixtures.
- GenVM linter 0.11.0: three AST lint checks passed and SDK validation passed.
- ABI: `AlertRouteIQ`, 12 public methods, six writes and six views.
- Tests explicitly run the independent validator, reject mismatched independent reviews and reject failed grounding audits.
- Lifecycle tests recalculate event/decision hashes, test sealed evidence and preserve both assessment receipts through challenge.
- Adversarial coverage includes late/early delivery, failed delivery, wrong recipients/severity, unlinked/late/missing responses, skipped escalation, exact boundaries, incorrect commits/units, incomplete windows, missing samples, unsupported model output, unauthorized writes and JSON/schema tampering.

These are local tests with mocked semantic responses, not a claim of live blockchain finality or real provider authentication. Logs are under `evidence/`; fixtures are synthetic.

## Evidence format

`fixtures/policy.json` defines all immutable requirements. `fixtures/bundle.json` contains one metric window, alert record, notifications, acknowledgement, source declaration and four semantic narratives. `fixtures/review.mock.json` supplies mock findings used in tests; it is not a production verdict input.

Raw evidence SHA-256 and UTF-8 byte length are verified on submission. Canonical JSON uses `json.dumps(sort_keys=True, separators=(',', ':'), ensure_ascii=True)`. Policy, case, canonical evidence, decision and event hashes are independent of pretty formatting. The raw evidence hash intentionally changes if raw whitespace changes.

Every append-only event includes chain ID, contract address, actor, timestamp, sequence, previous hash and event hash. Assessment receipts additionally commit policy/case hashes, configuration commit, raw evidence hash, source attestation hash, challenge hash, semantic review and decision hash. `scripts/verify_chain.py` verifies exported event domains, continuity and decision hashes. Blockchain finality and source trust must be checked separately.

## Deployment evidence

Studio accepted the uploaded public source and displayed the constructor deployment form. Deployment was blocked by automatic approval review. There is no live address, finalized deployment receipt or exercised live lifecycle yet. Add those only after manual deployment and read-only verification as described in [DEPLOYMENT.md](DEPLOYMENT.md).
