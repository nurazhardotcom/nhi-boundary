import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {
  AccountRole, address, appendTransactionMessageInstruction, assertIsBlockhash,
  blockhash, compileTransaction, createKeyPairSignerFromBytes,
  createTransactionMessage, getBase64EncodedWireTransaction,
  getTransactionDecoder, getTransactionEncoder, pipe,
  setTransactionMessageFeePayerSigner, setTransactionMessageLifetimeUsingBlockhash,
  signTransactionMessageWithSigners, verifySignature
} from '@solana/kit';
import bs58 from 'bs58';

export const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
export const TOKEN_PROGRAM = 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA';
export const INTENT_KEYS = ['version','delegator','subject','action','cluster','rpcId','recipient','mint','amount','nonce','issuedAt','notAfter'];
export class BoundaryError extends Error {}
const fail = message => { throw new BoundaryError(message); };
const sha256 = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

export function validateIntent(value, allowExtra = true) {
  if (!value || Object.getPrototypeOf(value) !== Object.prototype || Array.isArray(value)) fail('invalid-intent-object');
  const keys = Object.keys(value);
  if (!INTENT_KEYS.every(k => keys.includes(k))) fail('missing-intent-field');
  if (!allowExtra && keys.length !== INTENT_KEYS.length) fail('unexpected-intent-field');
  for (const key of keys) {
    if (!INTENT_KEYS.includes(key) &&
        (!/^[a-z][a-zA-Z0-9]{0,31}$/.test(key) || typeof value[key] !== 'string' || value[key].length > 256)) fail('invalid-extra-field');
  }
  const textFields = ['delegator','subject','action','cluster','rpcId','recipient','mint','nonce'];
  for (const key of textFields) {
    if (typeof value[key] !== 'string' || value[key].length === 0 || value[key].length > 256 || /[\x00-\x1f\x7f]/.test(value[key])) fail('invalid-intent-text');
  }
  for (const key of ['version','amount','issuedAt','notAfter']) {
    if (!Number.isSafeInteger(value[key])) fail('invalid-intent-number');
  }
  if (value.version !== 1 || value.amount <= 0 || value.amount > 1000000) fail('invalid-amount-or-version');
  if (!/^[0-9a-f]{32}$/.test(value.nonce)) fail('invalid-nonce');
  if (value.notAfter <= value.issuedAt || value.notAfter - value.issuedAt > 300) fail('invalid-ttl');
  try { address(value.recipient); address(value.mint); } catch { fail('invalid-address'); }
  return { exact: keys.length === INTENT_KEYS.length, keys };
}

export function canonicalIntent(intent) {
  validateIntent(intent, false);
  const ordered = {};
  for (const key of INTENT_KEYS) ordered[key] = intent[key];
  return JSON.stringify(ordered);
}
export const intentHash = intent => sha256(canonicalIntent(intent));

function sexpString(value) {
  if (/[\x00-\x1f\x7f]/.test(value)) fail('unsafe-string');
  return JSON.stringify(value);
}
function sexpValue(value) {
  if (Number.isSafeInteger(value)) return String(value);
  if (typeof value === 'string') return sexpString(value);
  fail('unsupported-intent-value');
}
export function intentToSexp(intent) {
  const known = INTENT_KEYS.filter(k => Object.hasOwn(intent,k));
  const extras = Object.keys(intent).filter(k => !INTENT_KEYS.includes(k)).sort();
  return `(${[...known,...extras].map(k => `(:${k.replace(/[A-Z]/g,c=>'-'+c.toLowerCase())} . ${sexpValue(intent[k])})`).join(' ')})`;
}

export function loadKeypairSigner(keyPath, expectedOwner = null) {
  const stat = fs.statSync(keyPath);
  if (!stat.isFile() || (stat.mode & 0o077) !== 0 || stat.uid !== process.getuid()) fail('unsafe-key-file-permissions');
  const parsed = JSON.parse(fs.readFileSync(keyPath,'utf8'));
  if (!Array.isArray(parsed) || parsed.length !== 64 || !parsed.every(n=>Number.isInteger(n)&&n>=0&&n<=255)) fail('invalid-key-file');
  const bytes = Uint8Array.from(parsed);
  const publicAddress = bs58.encode(bytes.slice(32));
  if (expectedOwner && publicAddress !== expectedOwner) fail('key-owner-mismatch');
  return createKeyPairSignerFromBytes(bytes).then(signer => {
    if (signer.address !== publicAddress) fail('key-public-half-mismatch');
    parsed.fill(0); bytes.fill(0);
    return signer;
  });
}

export function runPolicy(root, args, input = null) {
  const result = spawnSync(path.join(root,'bin','policy'), args,
    { cwd:root, input:input ?? undefined, encoding:'utf8', timeout:20000, maxBuffer:1024*1024,
      env:{...process.env, NHI_LOCK_FILE:path.join(root,'run','policy.lock')} });
  if (result.error || result.status !== 0) fail('policy-process-failed');
  return result.stdout;
}
export function parseDecision(output) {
  const allowed = /\(:allowed \. t\)/.test(output);
  if (!allowed && !/\(:allowed\)/.test(output)) fail('unparseable-policy-answer');
  const reason = output.match(/\(:reason \. :([a-z0-9-]+)\)/)?.[1];
  const eventHash = output.match(/\(:event-hash \. "([0-9a-f]{64})"\)/)?.[1];
  if (!reason || !eventHash) fail('unparseable-policy-proof');
  return {allowed, reason, eventHash, raw:output.trim()};
}
export function authorize(root, config, intent) {
  const now = Math.floor(Date.now()/1000).toString();
  return parseDecision(runPolicy(root,['authorize',config.policyPath,config.auditPath,now],intentToSexp(intent)+'\n'));
}
export function halt(root, config, reason, detail) {
  const now = Math.floor(Date.now()/1000).toString();
  runPolicy(root,['halt',config.policyPath,config.auditPath,now,reason,detail]);
}
export function observe(root, config, status, intent, amount, signature, before, after) {
  const now = Math.floor(Date.now()/1000).toString();
  runPolicy(root,['observe',config.policyPath,config.auditPath,now,status,intent.nonce,String(amount),signature,String(before),String(after)]);
}
export function verifyAudit(root, config) {
  const output = runPolicy(root,['verify',config.policyPath,config.auditPath]);
  if (!/\(:verified \. t\)/.test(output)) fail('audit-verification-failed');
  return output.trim();
}

export function buildUnsignedTransaction(intent, signer, lifetime, source, destination) {
  assertIsBlockhash(lifetime.blockhash);
  const data = new Uint8Array(9);
  data[0] = 3; // SPL Token Transfer
  new DataView(data.buffer).setBigUint64(1,BigInt(intent.amount),true);
  const transfer = {
    programAddress: TOKEN_PROGRAM,
    accounts: [
      {address:source,role:AccountRole.WRITABLE},
      {address:destination,role:AccountRole.WRITABLE},
      {address:signer.address,role:AccountRole.READONLY_SIGNER}
    ],
    data
  };
  let message = pipe(
    createTransactionMessage({version:0}),
    m => setTransactionMessageFeePayerSigner(signer,m),
    m => setTransactionMessageLifetimeUsingBlockhash(
      {blockhash:blockhash(lifetime.blockhash),lastValidBlockHeight:BigInt(lifetime.lastValidBlockHeight)},m),
    m => appendTransactionMessageInstruction(transfer,m));
  const unsigned = compileTransaction(message);
  return {message,unsigned};
}

export async function signAndVerify(message, unsigned, signer) {
  const signed = await signTransactionMessageWithSigners(message);
  const wire = getTransactionEncoder().encode(signed);
  if (wire.length > 1232) fail('transaction-too-large');
  const decoded = getTransactionDecoder().decode(wire);
  if (!Buffer.from(decoded.messageBytes).equals(Buffer.from(unsigned.messageBytes))) fail('signed-message-drift');
  const signature = decoded.signatures[signer.address];
  if (!signature || !(await verifySignature(signer.keyPair.publicKey,signature,decoded.messageBytes))) fail('invalid-ed25519-signature');
  return {signed,wire,base64:Buffer.from(wire).toString('base64'),signatureBase58:bs58.encode(signature),messageHash:sha256(decoded.messageBytes)};
}

export async function rpc(endpoint, method, params) {
  let response, body;
  try {
    response = await fetch(endpoint,{method:'POST',headers:{'content-type':'application/json'},
      body:JSON.stringify({jsonrpc:'2.0',id:1,method,params}),signal:AbortSignal.timeout(15000)});
    body = await response.text();
  } catch { fail(`rpc-transport-failed:${method}`); }
  if (!response.ok || body.length > 8*1024*1024) fail(`rpc-http-failed:${method}`);
  let parsed;
  try { parsed = JSON.parse(body); } catch { fail(`rpc-json-failed:${method}`); }
  if (parsed.error || !Object.hasOwn(parsed,'result')) fail(`rpc-method-failed:${method}`);
  return parsed.result;
}

export async function discoverUsdcAccount(endpoint, owner) {
  const result = await rpc(endpoint,'getTokenAccountsByOwner',[owner,{mint:USDC_MINT},{encoding:'jsonParsed',commitment:'confirmed'}]);
  if (!result?.value || !Array.isArray(result.value) || result.value.length !== 1) fail('expected-exactly-one-usdc-account');
  const entry = result.value[0];
  const info = entry?.account?.data?.parsed?.info;
  if (!info || info.mint !== USDC_MINT || info.tokenAmount?.decimals !== 6 || !/^\d+$/.test(info.tokenAmount?.amount ?? '')) fail('invalid-usdc-account-data');
  address(entry.pubkey);
  return {pubkey:entry.pubkey,amount:BigInt(info.tokenAmount.amount),owner:info.owner};
}
export async function readBalances(endpoint, owner, recipient) {
  const [source,destination] = await Promise.all([discoverUsdcAccount(endpoint,owner),discoverUsdcAccount(endpoint,recipient)]);
  if (source.pubkey === destination.pubkey) fail('source-destination-must-differ');
  if (source.owner !== owner || destination.owner !== recipient) fail('token-account-owner-mismatch');
  return {source,destination,sourceBefore:source.amount,destinationBefore:destination.amount};
}
export async function simulateWire(endpoint, wire, sigVerify) {
  const result = await rpc(endpoint,'simulateTransaction',[Buffer.from(wire).toString('base64'),
    {encoding:'base64',commitment:'confirmed',sigVerify,replaceRecentBlockhash:false,innerInstructions:false}]);
  if (result?.value?.err !== null) fail('simulation-rejected');
  return {slot:result.context?.slot,unitsConsumed:result.value?.unitsConsumed ?? null,fee:result.value?.fee ?? null};
}
export async function prepareLive(endpoint, intent, signer) {
  const balances = await readBalances(endpoint,signer.address,intent.recipient);
  if (balances.sourceBefore < BigInt(intent.amount)) fail('insufficient-usdc');
  const latest = await rpc(endpoint,'getLatestBlockhash',[{commitment:'confirmed'}]);
  const lifetime = {blockhash:latest?.value?.blockhash,lastValidBlockHeight:BigInt(latest?.value?.lastValidBlockHeight)};
  if (typeof lifetime.blockhash !== 'string') fail('missing-blockhash');
  const built = buildUnsignedTransaction(intent,signer,lifetime,balances.source.pubkey,balances.destination.pubkey);
  const unsignedWire = getTransactionEncoder().encode(built.unsigned);
  const simulation = await simulateWire(endpoint,unsignedWire,false);
  const feeResult = await rpc(endpoint,'getFeeForMessage',[Buffer.from(built.unsigned.messageBytes).toString('base64'),{commitment:'confirmed'}]);
  const feeLamports = feeResult?.value;
  const lamports = await rpc(endpoint,'getBalance',[signer.address,{commitment:'confirmed'}]);
  if (!Number.isSafeInteger(feeLamports) || !Number.isSafeInteger(lamports?.value)) fail('fee-query-failed');
  return {balances,lifetime,unsignedWire,simulation,feeLamports,solLamports:lamports.value,...built};
}
export async function broadcastAndConfirm(endpoint, prepared, signed, timeoutMs = 60000, onSubmitted = null) {
  const signature = await rpc(endpoint,'sendTransaction',[signed.base64,
    {encoding:'base64',skipPreflight:false,preflightCommitment:'confirmed',maxRetries:0}]);
  if (typeof signature !== 'string' || signature !== signed.signatureBase58) fail('broadcast-signature-mismatch');
  if (onSubmitted) await onSubmitted(signature);
  const deadline = Date.now()+timeoutMs;
  while (Date.now()<deadline) {
    const status = await rpc(endpoint,'getSignatureStatuses',[[signature],{searchTransactionHistory:true}]);
    const row = status?.value?.[0];
    if (row?.err) fail('on-chain-transaction-failed');
    if (row && ['confirmed','finalized'].includes(row.confirmationStatus)) return {signature,status:row.confirmationStatus,slot:row.slot};
    const height = await rpc(endpoint,'getBlockHeight',[{commitment:'confirmed'}]);
    if (BigInt(height) > BigInt(prepared.lifetime.lastValidBlockHeight)) fail('blockhash-expired-unconfirmed');
    await new Promise(resolve=>setTimeout(resolve,1000));
  }
  fail('confirmation-timeout');
}
export async function reconcile(endpoint, prepared, intent) {
  const after = await readBalances(endpoint,prepared.balances.source.owner,prepared.balances.destination.owner);
  const sourceDelta = prepared.balances.sourceBefore-after.source.amount;
  const destinationDelta = after.destination.amount-prepared.balances.destinationBefore;
  if (sourceDelta !== BigInt(intent.amount) || destinationDelta !== BigInt(intent.amount)) fail('on-chain-balance-delta-mismatch');
  return {sourceAfter:after.source.amount,destinationAfter:after.destination.amount,sourceDelta,destinationDelta};
}
