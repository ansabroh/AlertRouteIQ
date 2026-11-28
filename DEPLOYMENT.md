# Deployment

## Current state

The exact public `contracts/alert_route_iq.py` source was imported into GenLayer Studio. Studio loaded its no-argument constructor and offered **Deploy alert_route_iq.py** with **Normal (Full Consensus)** selected.

**No deployment transaction was submitted.** Automatic approval review rejected the deployment click because it creates irreversible blockchain state and can incur wallet gas costs without a user-specified spending limit/action-time authorization. No contract address is claimed, and no explorer address should be invented for a submission.

## Complete in Studio

1. Open https://studio.genlayer.com/run-debug and select `alert_route_iq.py`.
2. Keep **Normal (Full Consensus)**. Use Studio's built-in development wallet. Do not export its private key.
3. Click **Deploy alert_route_iq.py**, inspect any cost/confirmation, and wait for FINALIZED with SUCCESS and majority agreement.
4. Record the actual address, deployment hash, chain ID, exact source SHA-256 and validator receipts in `evidence/deployment.json`. Copy the explorer contract/transaction links shown by Studio.
5. Lock the fixture policy after replacing role addresses with your accounts. Predeclare a window safely in the future (allow time for transaction finality). Collect synthetic test records only after the case is opened; submit and attest after it ends.
6. Exercise assess → challenge → assess. Save both receipts and all events. Confirm all transactions are finalized and successful with full consensus, then compare deployed code bytes with the repository source.

Use `python scripts/prepare_calls.py --help` to prepare exact inputs. This command prepares data and never submits a transaction. Static fixture dates and configuration commit are synthetic; use a real configuration commit and authenticated exports for an actual operational assessment.

## Read-only verification after deployment

Create a manifest containing `address`, `chain_id`, `case_ids` and `transactions` (entries have `action`, `hash`). Run:

```sh
npm ci
npm run verify:live
python scripts/verify_chain.py evidence/events-live.json
```

The exporter checks deployed source bytes, FINALIZED / MAJORITY_AGREE, successful leader execution, and that `leader_only` is false. It exports final state and receipt history and refuses to label failed/rejected/pending transactions as verified. RPC limits or outages may require rerunning the read-only export later.

The SDK schema script is read-only remote source validation, not proof of deployment or live consensus. The local GenVM linter schema is stored separately. No faucet, funding, credential export or paid deployment is automated.
