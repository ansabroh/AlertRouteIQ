# AlertRouteIQ

**Monitoring alert and incident escalation verification on GenLayer.**

AlertRouteIQ compares a locked operational policy with a sealed, source-attested incident record. It checks thresholds, severity, detection latency, delivered notification routes, human acknowledgement links and escalation order. Independent GenLayer validators assess the operational meaning of the logs using real nondeterministic execution and a custom equivalence rule.

**Status:** implemented; 54 direct-mode tests passed; GenVM lint and SDK validation passed. Imported into GenLayer Studio with a constructor schema accepted by Studio. **Not deployed:** automatic approval review blocked the on-chain deployment action. There is no contract address or transaction evidence yet. See [DEPLOYMENT.md](DEPLOYMENT.md).

## Scope

One case represents one incident observation window for one nonnegative integer metric and configuration commit. Thresholds are inclusive (`value >= threshold`); severity is the highest threshold crossed in the submitted window. Its trigger is the first sample crossing that severity threshold. This deliberately narrow primitive does not infer multiple incidents, recovery periods, sustained thresholds, changing severities or unseen telemetry. Split those into separate predeclared cases.

Policies and observation windows must be locked before observation begins. This prevents changing deadlines after seeing an incident. Source provenance is an explicit attestor transaction binding the exact SHA-256 of submitted bytes; it is **not** native monitoring-provider signature verification. Use independent attestors and authenticated provider exports in real deployments. A trusted or compromised attestor can still supply false data.

## Outcomes

| Outcome | Rule |
| --- | --- |
| COMPLIANT | Attested, complete window and sample coverage; all deterministic checks pass; all four semantic components supported. |
| PARTIAL | Same complete coverage and passing deterministic checks, but only some semantic components have support; others are UNKNOWN. |
| VIOLATION | Attested complete coverage plus a deterministic breach or an evidence-grounded semantic contradiction. |
| INCONCLUSIVE | Unattested records, no observed threshold crossing, incomplete coverage, immature deadlines, all semantic components unknown or malformed model output. |

Missing observation coverage takes precedence over violations: missing initial samples can shift the apparent trigger and manufacture a false timing breach. Model or validator failures never establish compliance. A network consensus rejection reverts the transaction and adds no receipt.

## Workflow

1. `lock_policy(policy_json)` — operator locks service, metric/unit, configuration commit, thresholds, deadlines, routes, semantic criteria and role addresses. Policy ID is the canonical JSON SHA-256.
2. `open_case(case_id, policy_hash, start, end)` — operator commits a prospective 1–86,400 second UTC window. Start is between transaction time and 24 hours later. Use a unique unpredictable case ID.
3. `submit_evidence(case_id, bundle_json, sha256, byte_length)` — after the window closes, submit at most 60,000 UTF-8 bytes. The raw hash and byte count must match; evidence cannot be replaced.
4. `attest_evidence(case_id, sha256)` — the precommitted attestor binds their identity to those exact bytes, once and before any assessment.
5. `assess(case_id)` — operator/reviewer invokes deterministic checks and, when appropriate, independent semantic consensus.
6. `challenge(case_id, reason)` — reviewer may challenge once after the first assessment, then call `assess` once more over the same immutable evidence. Both receipts remain available.

A pending challenge makes a previous COMPLIANT/PARTIAL result effectively INCONCLUSIVE. An existing VIOLATION remains visible. Two committed assessment rounds maximum; failed blockchain transactions revert and do not consume a round.

The fixture uses the same address for all roles with `separate_duties: false`, strictly for reproducible synthetic testing. Set `separate_duties: true` and three distinct addresses for organizational use.

## Deterministic rules

- Only integer UTC Unix seconds and integer metric values; booleans are rejected as integers.
- First/last samples equal the window boundaries; successive sample gaps must fit the policy.
- The observation window extends through the largest response/detection/escalation deadline, even if an early acknowledgement made later escalation unnecessary.
- Detection and initial delivery deadlines are relative to the threshold trigger. Route offsets are also relative to that trigger, avoiding shifting escalation by reporting a late alert.
- Every supplied notification must match its step's recipient/channel and occur after detection and its scheduled offset. A provider acceptance or failed send is not delivered evidence.
- A human response must link to a delivered notification for the same recipient, at or after delivery. The LLM separately checks whether the text supports actual human acknowledgement.
- Escalation at offset T is required unless a valid acknowledgement occurred at or before T. Required delivery is in `[trigger+T, trigger+T+notify_seconds]`. All boundaries are inclusive.
- A later escalation must follow a delivered notification for the previous step. Missing or premature records do not satisfy the sequence.
- No external URLs are fetched by the contract. Inline evidence avoids mutable retrieval and SSRF; submit redacted public records only.

## GenLayer reasoning

`gl.vm.run_nondet_unsafe` executes a leader review and independent validator review over the full locked context. Validators compare all four component status fields, verify exact quotations, then independently audit quotation relevance and findings against the entire context. A matching verdict without independent evidence is insufficient. Deterministic violations, missing attestations and absent triggers skip unnecessary LLM work.

Untrusted policy text, logs and challenges are explicitly marked data. Strict schemas and quote checks constrain output. Malformed model output becomes UNKNOWN, never COMPLIANT; a validator grounding failure rejects consensus. Prompt injection and semantic error remain possible, so this is an assessment of submitted records, **not a guarantee of monitoring correctness, incident discovery, delivery or operational reliability**.

## Reproduce

Python 3.12 and Node 22:

```sh
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest
genvm-lint check contracts/alert_route_iq.py
python scripts/prepare_calls.py --policy fixtures/policy.json --bundle fixtures/bundle.json --start 1795600000 --end 1795600060 --output /tmp/alertroute-calls.json
npm ci
npm run schema
```

Tests use the real `genlayer-test` direct-mode SDK with mocked LLM responses and explicit validator execution. They test behavior but are not evidence of live network consensus. Fixture timestamps are historical; regenerate with prospective times for actual Studio use. `npm run schema` sends **public contract source** to the configured Studionet RPC for schema extraction; it does not deploy or sign anything.

See [EVIDENCE.md](EVIDENCE.md), [SECURITY.md](SECURITY.md), [DEPLOYMENT.md](DEPLOYMENT.md) and [SUBMISSION.md](SUBMISSION.md).

## Official references

- [GenLayer equivalence principle](https://docs.genlayer.com/developers/intelligent-contracts/equivalence-principle)
- [GenLayer nondeterministic execution](https://docs.genlayer.com/developers/intelligent-contracts/features/non-determinism)
- [GenLayer Studio](https://studio.genlayer.com/)

MIT licensed. No funds, payments or production infrastructure changes are managed by this contract.
