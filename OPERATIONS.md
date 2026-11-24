# Operations ledger

Date: 2026-11-24. Working root: `/var/home/nurazhar/Solana/nhi-boundary`.

## Kanzo prerequisite

The mandated initial command was attempted at the supplied path:

```sh
cd /var/home/nurazhar/Solana/kanzo && git remote -v
```

Observed: `fatal: not a git repository`; that directory contains `kanzo.db`, `config.toml`, and exports. The existing upstream source checkout was located instead:

```sh
cd /var/home/nurazhar/Nusantara-LLC/vendor/kanzo
git fetch origin
git pull --ff-only origin main
cargo install --path . --locked --force
/var/home/nurazhar/.cargo/bin/kanzo --version
```

Observed: fast-forward `3ad2aee..f26be67`, HEAD `f26be670df0f7189a3b5722dbf0ba3a12a38aec7`, successful release build/install, `kanzo 0.4.2`. Binary SHA-256 immediately after install: `05349df2db7dec976991d78789bc0332e4247fa395f7a21ac2e997b285d2cd91`. The configured MCP server was restarted with `(mcp:restart "kanzo")` and listed successfully. Tasks `nhi-boundary#1`, `#2`, `#3` were created in that order with waits-on edges.

## T1: policy and replay

```sh
cd /var/home/nurazhar/Solana/nhi-boundary
./run-tests.sh
```

Initial failures exposed an invalid test reporter and SBCL readable representations for non-simple/base strings (`#A((...) BASE-CHAR ...)`) that broke canonical log round trips. The reporter and canonical string serializer were corrected; generated audit evidence was discarded and regenerated. The adapter was also corrected for SBCL `--script` argv, which omits the script pathname.

Final observed result: **29 checks, 0 failures — T1 POLICY TESTS PASS**. Evidence: `evidence/T1-policy-tests.txt`.

The actual locked adapter was then exercised with fixed test timestamps:

```sh
bin/policy authorize run/cli-smoke/policy.sexp run/cli-smoke/audit.log 1800000000 < run/cli-smoke/intent.sexp
bin/policy authorize run/cli-smoke/policy.sexp run/cli-smoke/audit.log 1800000000 < run/cli-smoke/intent.sexp
bin/policy halt run/cli-smoke/policy.sexp run/cli-smoke/audit.log 1800000001 cli-smoke-stop test-complete
bin/policy verify run/cli-smoke/policy.sexp run/cli-smoke/audit.log
```

Observed decision sequence: `ALLOW`, `DENY/replay`, `HALT`, `verified=t`, `events=3`, `spent=1000`, `halted=t`. No `#A` array syntax remained. Evidence: `evidence/T1-cli-smoke.txt`; component hashes: `evidence/T1-sha256.txt`.

## T2: isolated signer

Initial legacy local dependencies produced a reported set of high/moderate advisories, including `bigint-buffer` CWE-120. No key or live wallet was used with that dependency set. It was removed rather than hidden with `npm audit fix --force` and replaced with current `@solana/kit@8.6.0` plus `bs58@6.0.0`:

```sh
cd /var/home/nurazhar/Solana/nhi-boundary/signer
npm uninstall @solana/web3.js @solana/spl-token bs58 --no-fund
npm install @solana/kit bs58 --no-fund
npm prune
npm audit --audit-level=high
```

Final observed dependency result: **found 0 vulnerabilities**. A Kit primitive probe initially rejected an invalid placeholder program/account collision and is not part of the shipped flow; the release uses a single SPL Transfer instruction. Final primitive observed values: 247-byte wire transaction, decoded message equals original, `verified=true`.

The end-to-end tests exposed and fixed two integration bugs before passing: successful responses initially omitted `allowed:true`; Node's default socket handling closed the response path when clients half-closed requests. `allowHalfOpen:true` and disabling the upload timeout during processing fixed the latter.

```sh
cd /var/home/nurazhar/Solana/nhi-boundary
node signer/test.mjs | tee evidence/T2-signer-tests.txt
```

Final observed result: **17 checks, 0 failures — T2 SIGNER TESTS PASS**. Tests exercised real IPC, SBCL file decisions, key-file/socket permissions, Ed25519 verification and message equality, same-nonce drift, replay/HALT, stale TTL, prompt-shaped input, unauthorized recipient, and independent replay. Every ephemeral private key was deleted; no orphan daemon remains.

A post-approval audit fix moved the `SUBMITTED` transition into the RPC acceptance callback, before confirmation polling. The entire 17-test suite and dependency audit were rerun after that change. Hashes: `evidence/T2-sha256.txt`.

## T3: live budget loop — safe stop observed

Configuration discovery checked `~/.config/solana`, `~/.solana`, RPC/wallet environment variable presence, `/var/home/nurazhar/Solana`, and narrow conventional keypair filenames to depth six while excluding dependencies/build directories and this project's runtime directory. No candidate or recipient configuration was found. Key values were never printed.

Only read-only calls to public `https://api.mainnet-beta.solana.com` were executed through the RPC adapter: `getHealth` and `getLatestBlockhash`. Observed at `2026-11-24T06:55:28.960Z`:

- `getHealth`: `"ok"`.
- RPC API version `4.4.0`, context slot `473251526`.
- latest blockhash `4tVWQeaJSSDdSbGRadLpSukE7LUHGVN6qEGd5X4pyVNs`, last valid block height `451264848`.

An initial inline probe script had a JavaScript delimiter typo and exited before any RPC call; it was corrected and rerun. The endpoint URL is public and contains no credential.

**No live signer was started; no signing or send/broadcast command was executed. Balance deltas cannot be claimed. Live spend is exactly 0 USDC microunits and 0 SOL lamports.** Task #3 is blocked awaiting the explicit wallet/recipient/funding inputs listed in `README.md`; it is not done.
