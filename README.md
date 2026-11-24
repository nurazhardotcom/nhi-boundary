# Sovereign NHI Capability Boundary

A smallest testable wedge for Solana request #4, **Security for the agentic age**: deterministic, delegated payment authority for one non-human identity rather than generic monitoring or firewall bloat.

- **First user:** a security/identity operator running an automated business agent.
- **Problem:** an agent can propose a payment but must not hold keys or expand its own authority.
- **Onchain role:** a live Solana/USDC transfer and independently queried balance deltas are boundary evidence; Solana is not the identity engine.
- **First milestone:** deterministic policy/audit, isolated signing, then one micro-transfer followed by a no-sign replay/drift attack and latched HALT.
- **Biggest risk:** confusing a same-UID prototype with production custody or tamper-proof audit. See Trust limits below.

## Architecture

```
untrusted agent / LLM context          isolated boundary (one process in this prototype)
+-------------------+                 +------------------------------------------+
| canonical intent  | -- Unix socket ->| validate intent; no key/approval accepted|
| only; no key/RPC  |   mode 0600      | from the client                          |
+-------------------+                  |                                          |
                                       |  SBCL decide + file lock + replay        |
                                       |  -> hash-chained ALLOW/DENY/HALT         |
                                       |  -> reserve nonce + integer microunits   |
                                       |  -> fetch chain state + blockhash via RPC|
                                       |  -> build exactly one SPL Transfer       |
                                       |  -> simulate unsigned                    |
                                       |  -> sign + verify Ed25519/message bytes  |
                                       |  -> signed simulation + broadcast*       |
                                       |  -> confirm + source/destination deltas  |
                                       |  -> SUBMITTED/CONFIRMED audit events     |
                                       +------------------------------------------+
                                                           |
                                                           v
                                                Solana mainnet-beta target
```

`*` Broadcast is doubly gated by `allowBroadcast:true` in the server-only config and `--broadcast`. Dry run is the default. The agent cannot request broadcast or select RPC URLs.

## Files

- `src/policy.lisp`: Common Lisp/SBCL `decide`, capability/delegation and asset/recipient/RPC-ID scope, TTL and nonce checks, absolute 1,000,000-microunit policy ceiling, per-transaction/total budget checks, state transitions, SHA-256 chain, irreversible HALT within an intact chain, and semantic `replay` verification.
- `bin/policy`, `bin/policy-cli.lisp`: locked file-backed `authorize`, `halt`, `observe`, and `verify` commands.
- `signer/server.mjs`: Unix-socket daemon, serial request execution, key loading only inside the signer, dry-run-by-default behavior and live confirmation/reconciliation.
- `signer/lib.mjs`: current official `@solana/kit` transaction construction/sign/decoding plus explicitly parameterized raw RPC methods.
- `signer/client.mjs`: accepts an intent JSON file and a socket path, not key files, transaction bytes, self-asserted decisions, or RPC endpoints.
- `signer/test.mjs`: 17 offline integration checks using actual IPC and ephemeral keys.
- `tests/run.lisp`: 29 SBCL policy/audit checks.
- `evidence/`: fresh-process test output, source hashes, dependency audit, parsed dry-run receipt and live blocker facts.
- `OPERATIONS.md`: execution and failure/fix ledger.

All monetary arithmetic in the policy engine is integer USDC microunits. The valid test amount is `1000` = **0.001000 USDC**, not one whole token. The policy ceiling is `1000000` = **1.000000 USDC**; the dry/live configuration only lowers that ceiling. Network fees are separately checked in lamports, with a default `20000` lamport maximum and no rent-bearing token-account creation. Both source and destination must already have exactly one unambiguous USDC token account.

## Reproduce verified offline behavior

```sh
cd /var/home/nurazhar/Solana/nhi-boundary
./run-tests.sh
node signer/test.mjs
(cd signer && npm audit --audit-level=high)
```

Expected summaries: `29 checks, 0 failures`, `17 checks, 0 failures`, `found 0 vulnerabilities`. The signer test deletes its private test files and leaves no signing daemon running.

Independently replay any file-backed chain:

```sh
bin/policy verify POLICY.sexp AUDIT.log
```

The verifier rejects event-envelope hash/continuity failures, policy rebinding, non-reproducing decisions, duplicate confirmations, observations for unapproved nonces, outflow deltas that do not match balances, and total confirmed outflow above the cap.

## Live status: blocked before signing

No pre-existing Solana CLI config, RPC/wallet environment configuration, conventional 64-byte keypair file, or operator-designated/self-owned recipient was found. Therefore **no live key was generated or read, no live transaction was signed or broadcast, and no funds were moved**. A read-only public-mainnet probe succeeded; see `evidence/T3-mainnet-read-only.json` and `evidence/T3-blocked.txt`.

T3 cannot be claimed complete. To unblock, the operator must explicitly supply all of the following outside the untrusted agent message:

1. A dedicated, pre-funded, short-lived **sender key file** in Solana 64-byte JSON form, mode `0600`, and its expected public owner.
2. A distinct operator-owned/designated **recipient owner address**. Do not use an invented address. Recipient and sender USDC accounts must differ and already exist; no automatic account creation or rent spend.
3. A mainnet RPC endpoint mapped to policy ID `default`; credentials belong only in server configuration and are never receipts or decision intents.
4. Sender SOL sufficient for the quoted fee under the separate lamport cap and sender USDC sufficient for the one explicitly limited amount. No auto-refill.
5. A fresh audit directory. A deleted chain is not a safe reset; preserve prior HALT evidence and policy history.

Only then may the existing doubly gated signer be used for one valid micro-transfer followed by a same-nonce drift/replay request. The second request must return no new signature/broadcast and HALT; reconciliation must show no additional USDC delta, and `bin/policy verify` must pass. An RPC timeout after signature acceptance is an unknown outcome, not permission to retry blindly.

## Trust limits and production invariants

This is development/CI key handling, not a production custody claim. Solana's [production signing guide](https://solana.com/docs/core/transactions/signing-in-production) recommends dedicated Keychain/KMS/HSM/MPC backends for production. Socket mode `0600` and key mode `0600` reduce accidental model exposure but **do not isolate a hostile process running as the same Unix UID**. Production needs a separate UID/container/host or an external signer with independently measured policy enforcement.

Likewise, this unkeyed hash chain detects ordinary modification and verifies semantics, but a writer who can replace the entire policy/log directory can regenerate a chain or delete a HALT. Production needs an external trusted checkpoint/anchor for policy hashes and log heads, least-privilege append-only storage, and separate recovery authority. There is intentionally no un-HALT, budget-refill, or implicit approval API.

Relevant implementation references: [core transactions](https://solana.com/docs/core/transactions), [production signing](https://solana.com/docs/core/transactions/signing-in-production), [simulateTransaction](https://solana.com/docs/rpc/http/simulatetransaction), [payments quickstart](https://solana.com/docs/payments/quickstart), and [RPC clusters](https://solana.com/docs/references/clusters).
