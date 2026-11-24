#!/usr/bin/env node
import fs from 'node:fs';
import net from 'node:net';

function usage() { console.error('usage: client.mjs --socket PATH --intent JSON_FILE|-'); process.exit(64); }
const args = process.argv.slice(2);
const si=args.indexOf('--socket'), ii=args.indexOf('--intent');
if(si<0||ii<0||!args[si+1]||!args[ii+1]) usage();
const source=args[ii+1];
const text=source==='-'?fs.readFileSync(0,'utf8'):fs.readFileSync(source,'utf8');
if(Buffer.byteLength(text)>16384) throw new Error('intent too large');
const socket=net.createConnection(args[si+1]);
let output='';
socket.setTimeout(90000,()=>{socket.destroy();console.error('signer timeout');process.exitCode=2;});
socket.on('connect',()=>socket.end(text.trim()+'\n'));
socket.on('data',chunk=>{output+=chunk.toString('utf8');});
socket.on('end',()=>{
  const response=JSON.parse(output);
  if(response.transactionBase64 && process.env.NHI_SHOW_TRANSACTION!=='1') delete response.transactionBase64;
  console.log(JSON.stringify(response,null,2));
  if(!response.allowed) process.exitCode=2;
});
socket.on('error',error=>{console.error(`client error: ${error.code ?? 'unknown'}`);process.exitCode=3;});
