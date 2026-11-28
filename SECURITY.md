# Security model

## Authority and immutability

Every policy commits operator, attestor and reviewer addresses. Evidence submission and case creation require that policy's operator; attestation requires its attestor; challenge requires its reviewer. Only the operator or reviewer may assess. New policies cannot modify old cases. Duplicate evidence, attestations, challenges and exhausted assessment rounds revert. Policies are content-addressed; case IDs are globally unique, so choose random identifiers to avoid squatting. Identity ownership is the blockchain account, not a name in an uploaded record.

Set `separate_duties: true` to enforce three distinct accounts. The synthetic fixture intentionally opts out; it does not establish independent organizational assurance.

## Evidence trust

The source attestation records an accountable blockchain sender and binds the exact submitted bytes; it does not verify provider signatures, possession of production credentials, the real notification event or a complete external incident inventory. For production, export authenticated provider records, redact secrets, use independent source attestors, and explain the collection process. A configuration commit identifier alone does not prove repository existence or deployed configuration. The artifact hash binds the submitted snapshot, not the full external repository.

All storage is publicly readable, including raw records, roles and challenge reasons. Never submit personal contact details, access tokens, customer data or unredacted monitoring secrets. Recipient IDs should be public role aliases.

No contract HTTP fetch exists, so there is no URL redirect/SSRF or remote evidence mutability surface. Inputs are size/count bounded: 12,000 policy bytes, 60,000 evidence bytes, 128 samples, 24 notifications, four severity levels, six routes per level and 2,000 challenge bytes. Duplicated JSON keys, unknown fields, bool numerics, out-of-window timestamps and scope/configuration mismatches are rejected. Extremely nested malformed JSON may fail with a parser/runtime exception; failed transactions revert.

## Consensus and model risk

A leader cannot establish semantic truth by presenting a plausible schema. Validators independently rerun the full task, compare stable decision fields and perform a grounding audit. Exact quotations must be literal substrings of the correct component narrative; the audit checks the meaning against structured records, negations, incident context, delivery and human-response criteria.

The model may still misunderstand logs or follow malicious text. A dishonest source may fabricate both narratives and structured records. Network validators may disagree or a provider may be unavailable. Errors become UNKNOWN or transaction rejection, not fabricated support. Consensus disagreement is not automatically a VIOLATION. Detected deterministic violations do not require an LLM call.

A challenge cannot alter evidence or policy, and it is not a protocol appeal. It permits one further bounded assessment and preserves history. Failed transactions revert their counters; protocol retries are not a persistent per-case rate limit. There is no escrow, settlement, automatic paging, infrastructure modification or guarantee of reliability.

## Reporting

Report a suspected vulnerability privately through the repository owner's GitHub security reporting channel when available. Include minimal reproduction, affected method and expected/observed state without exposing production records or secrets.
