#!/usr/bin/env node
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {getTransactionEncoder} from '@solana/kit';
import {
  BoundaryError, authorize, buildUnsignedTransaction, halt, loadKeypairSigner,
  observe, prepareLive, reconcile, broadcastAndConfirm, signAndVerify,
  simulateWire, validateIntent, verifyAudit
} from './lib.mjs';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const argv = process.argv.slice(2);
const configIndex = argv.indexOf('--config');
if (configIndex < 0 || !argv[configIndex+1]) throw new Error('missing --config');
const configPath = path.resolve(argv[configIndex+1]);
const config = JSON.parse(fs.readFileSync(configPath,'utf8'));
const broadcast = argv.includes('--broadcast');
if (broadcast && config.allowBroadcast !== true) throw new Error('broadcast not enabled by config');
for (const key of ['socketPath','policyPath','auditPath','keypairPath','receiptDir']) {
  if (typeof config[key] !== 'string') throw new Error(`missing ${key}`);
  config[key] = path.resolve(config[key]);
}
if (typeof config.rpcEndpoints?.default !== 'string' || !config.rpcEndpoints.default.startsWith('https://')) throw new Error('invalid RPC map');
config.maxFeeLamports ??= 20000;
if (!Number.isSafeInteger(config.maxFeeLamports) || config.maxFeeLamports < 5000 || config.maxFeeLamports > 100000) throw new Error('invalid maxFeeLamports');
fs.mkdirSync(path.dirname(config.socketPath),{recursive:true,mode:0o700});
fs.mkdirSync(config.receiptDir,{recursive:true,mode:0o700});
fs.chmodSync(path.dirname(config.socketPath),0o700);
const signer = await loadKeypairSigner(config.keypairPath,config.expectedOwner ?? null);

function receiptWrite(intent,receipt) {
  const filename = /^[0-9a-f]{32}$/.test(intent?.nonce ?? '') ? `${intent.nonce}.json` : 'invalid-request.json';
  const tmp = path.join(config.receiptDir,`.${filename}.tmp`);
  fs.writeFileSync(tmp,JSON.stringify(receipt,null,2)+'\n',{mode:0o600});
  fs.renameSync(tmp,path.join(config.receiptDir,filename));
}
function cleanError(error) {
  return error instanceof BoundaryError ? error.message : 'signer-internal-error';
}
function latch(reason,detail) {
  try { halt(ROOT,config,reason,detail); } catch { /* Verification on the next request fails closed. */ }
}

async function execute(intent) {
  validateIntent(intent,true); // Unknown fields are forwarded to SBCL for a chained schema denial.
  const decision = authorize(ROOT,config,intent);
  if (!decision.allowed) {
    if (decision.reason !== 'halted') latch('policy-denial',decision.reason);
    return {allowed:false,reason:decision.reason,eventHash:decision.eventHash,halted:true,signed:false,broadcast:false};
  }
  const receipt = {schema:'nhi-signer-receipt-v1',allowed:true,halted:false,intent,decisionEventHash:decision.eventHash,signed:false,broadcast:false};
  try {
    if (!validateIntent(intent,false).exact) throw new BoundaryError('policy-approved-noncanonical-intent');
    if (Math.floor(Date.now()/1000) > intent.notAfter) throw new BoundaryError('stale-after-authorization');
    let prepared;
    if (broadcast) {
      prepared = await prepareLive(config.rpcEndpoints[intent.rpcId],intent,signer);
      if (prepared.feeLamports > config.maxFeeLamports) throw new BoundaryError('network-fee-cap-exceeded');
      if (prepared.solLamports < prepared.feeLamports) throw new BoundaryError('insufficient-sol-for-network-fee');
    } else {
      const lifetime = {blockhash:'11111111111111111111111111111111',lastValidBlockHeight:1n};
      const built = buildUnsignedTransaction(intent,signer,lifetime,config.drySource ?? '11111111111111111111111111111111',config.dryDestination ?? 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v');
      prepared = {...built,unsignedWire:getTransactionEncoder().encode(built.unsigned),lifetime};
    }
    receipt.blockhash = prepared.lifetime.blockhash;
    receipt.lastValidBlockHeight = String(prepared.lifetime.lastValidBlockHeight);
    receipt.unsignedSimulation = prepared.simulation ?? {skipped:'dry-run'};
    receipt.feeLamports = prepared.feeLamports ?? null;
    receipt.owner = signer.address;
    receipt.sourceTokenAccount = prepared.balances?.source.pubkey ?? config.drySource ?? '11111111111111111111111111111111';
    receipt.destinationTokenAccount = prepared.balances?.destination.pubkey ?? config.dryDestination ?? 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v';
    if (Math.floor(Date.now()/1000) > intent.notAfter) throw new BoundaryError('stale-before-signing');
    const signed = await signAndVerify(prepared.message,prepared.unsigned,signer);
    Object.assign(receipt,{signed:true,signature:signed.signatureBase58,messageHash:signed.messageHash});
    if (!broadcast) {
      receipt.audit = verifyAudit(ROOT,config);
      receiptWrite(intent,receipt);
      const response = {...receipt};
      delete response.intent;
      delete response.audit;
      if (config.testMode === true) response.transactionBase64 = signed.base64;
      return response;
    }
    const signedSimulation = await simulateWire(config.rpcEndpoints[intent.rpcId],signed.wire,true);
    receipt.signedSimulation = signedSimulation;
    if (Math.floor(Date.now()/1000) > intent.notAfter) throw new BoundaryError('stale-before-broadcast');
    let confirmation;
    try {
      confirmation = await broadcastAndConfirm(config.rpcEndpoints[intent.rpcId],prepared,signed,60000,async signature=>{
        receipt.broadcast = true;
        receipt.submittedSignature = signature;
        receiptWrite(intent,receipt);
        observe(ROOT,config,'SUBMITTED',intent,0,signed.signatureBase58,0,0);
      });
      receipt.confirmation = confirmation;
    } catch (error) {
      // Signature existence alone is not proof of confirmation or balance movement.
      receipt.broadcastOutcome = 'unknown-or-failed';
      receiptWrite(intent,receipt);
      throw error;
    }
    const deltas = await reconcile(config.rpcEndpoints[intent.rpcId],prepared,intent);
    receipt.reconciliation = Object.fromEntries(Object.entries(deltas).map(([k,v])=>[k,String(v)]));
    observe(ROOT,config,'CONFIRMED',intent,intent.amount,signed.signatureBase58,
      prepared.balances.sourceBefore.toString(),deltas.sourceAfter.toString());
    receipt.audit = verifyAudit(ROOT,config);
    receiptWrite(intent,receipt);
    return {...receipt,intent:undefined,audit:undefined};
  } catch (error) {
    Object.assign(receipt,{error:cleanError(error),halted:true});
    receiptWrite(intent,receipt);
    latch('post-approval-boundary-failure',cleanError(error));
    return {allowed:false,reason:cleanError(error),eventHash:decision.eventHash,signed:receipt.signed,broadcast:receipt.broadcast,halted:true};
  }
}

async function handle(raw) {
  let intent;
  try { intent = JSON.parse(raw); } catch { return {allowed:true===false,reason:'invalid-json',signed:false,broadcast:false}; }
  return execute(intent);
}

let queue = Promise.resolve();
try { fs.unlinkSync(config.socketPath); } catch (error) { if (error.code !== 'ENOENT') throw error; }
const server = net.createServer({allowHalfOpen:true},socket => {
  socket.setTimeout(15000,()=>socket.destroy());
  let size = 0, chunks = [], tooLarge = false;
  socket.on('data',chunk=>{ size += chunk.length; if (size>16384) {tooLarge=true;socket.destroy();} else chunks.push(chunk); });
  socket.on('end',()=>{
    if (tooLarge) return;
    socket.setTimeout(0);
    const raw = Buffer.concat(chunks).toString('utf8').trim();
    queue = queue.then(()=>handle(raw)).then(result=>{
      if (!socket.destroyed) socket.end(JSON.stringify(result)+'\n');
    }).catch(()=>{ if (!socket.destroyed) socket.end(JSON.stringify({allowed:false,reason:'signer-internal-error',halted:true})+'\n'); });
  });
  socket.on('error',()=>{});
});
await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(config.socketPath,resolve);});
fs.chmodSync(config.socketPath,0o600);
console.log(JSON.stringify({ready:true,owner:signer.address,socket:config.socketPath,broadcast}));
const shutdown = () => { server.close(()=>{try{fs.unlinkSync(config.socketPath);}catch{};process.exit(0);}); };
process.on('SIGTERM',shutdown); process.on('SIGINT',shutdown);
