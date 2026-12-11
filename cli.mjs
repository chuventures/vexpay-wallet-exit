#!/usr/bin/env node
// VEX Pay wallet exit, command line (design D20). Sends everything in a VEX Pay Solana wallet to an
// address of yours, signed by the wallet's backup key, through any Solana RPC. No VEX Pay server.
//
//   node cli.mjs find   --phrase-file words.txt [--cluster devnet|mainnet-beta] [--rpc URL] [--program ID]
//   node cli.mjs exit   --phrase-file words.txt --to <your address> [--wallet <wallet address>] [--dry-run]
//   node cli.mjs pubkey --phrase-file words.txt          # the backup key's public address only
//
// The key: --phrase-file (your 12 words, one line), or --keypair-file (a solana-keygen JSON file or a
// base58 secret exported from Phantom), or neither: then the 12 words are read from standard input.
// Nothing secret is printed or written. The backup key pays the fees (about 0.000005 SOL per
// transaction, plus about 0.002 SOL for each of your token accounts that doesn't exist yet).
// Node 20 or newer; no npm install.

import { readFileSync } from "node:fs";
import * as x from "./exit-core.js";

const argv = process.argv.slice(2);
const cmd = argv[0];
const opt = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i > 0 ? argv[i + 1] : undefined;
};
const flag = (name) => argv.includes(`--${name}`);

function usage(msg) {
  if (msg) console.error(`error: ${msg}\n`);
  console.error(readFileSync(new URL(import.meta.url)).toString().split("\n").slice(1, 16).map((l) => l.replace(/^\/\/ ?/, "")).join("\n"));
  process.exit(msg ? 2 : 0);
}

async function readStdin() {
  if (process.stdin.isTTY) process.stderr.write("Type your 12 recovery words, then Enter (they are not shown or stored):\n");
  const chunks = [];
  for await (const c of process.stdin) {
    chunks.push(c);
    if (process.stdin.isTTY && c.includes(10)) break;
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function signer() {
  const kf = opt("keypair-file");
  if (kf) return x.signerFromRawKey(readFileSync(kf, "utf8"));
  const pf = opt("phrase-file");
  return x.signerFromPhrase(pf ? readFileSync(pf, "utf8") : await readStdin());
}

const sol = (l) => `${Number(l) / 1e9} SOL`;

async function main() {
  if (!["find", "exit", "pubkey"].includes(cmd)) usage(cmd ? `unknown command ${cmd}` : undefined);
  const cluster = opt("cluster") ?? "devnet";
  const url = opt("rpc") ?? x.RPCS[cluster];
  const program = opt("program") ?? x.PROGRAMS[cluster];
  if (!url) usage(`no RPC for cluster ${cluster}: pass --rpc`);
  if (!program) usage(`the wallet program id for ${cluster} is not published here yet: pass --program`);
  const s = await signer();
  console.log(`backup key ${s.address}`);
  if (cmd === "pubkey") return;

  const r = x.rpc(url);
  const wallets = opt("wallet") ? [opt("wallet")] : await x.findWallets(r, program, s.address);
  if (!wallets.length) throw new Error(`no wallet of program ${program} has ${s.address} as a backup key on ${url}`);
  const fee = await r.balance(s.address);
  console.log(`backup key balance ${sol(fee)} (pays the fees)`);
  for (const w of wallets) {
    const st = await x.inspect(r, program, w, s.address);
    console.log(`\nwallet ${w} ${x.explorer("address", w, cluster)}`);
    console.log(`  backup owner: ${st.isOwner ? "yes" : "NO"}   nonce ${st.nonce}   owners ${st.owners.length}`);
    console.log(`  SOL ${sol(st.lamports)} (sendable ${sol(st.solOut)}, rent kept ${sol(st.rent)})`);
    for (const t of st.tokens) console.log(`  ${t.uiAmount} of mint ${t.mint} in ${t.address}${t.state === "frozen" ? " (FROZEN by the issuer)" : ""}`);
    if (!st.tokens.length) console.log("  no tokens");
  }
  if (cmd === "find") return;

  const to = opt("to");
  if (!to) usage("exit needs --to <your address> (for example your Phantom account)");
  if (wallets.length > 1 && !opt("wallet")) usage("this key is a backup key of several wallets: pass --wallet");
  if (fee < 10_000n) throw new Error(`the backup key ${s.address} needs a little SOL for the fees (has ${sol(fee)})`);
  console.log(`\n${flag("dry-run") ? "dry run: would send" : "sending"} everything to ${to}`);
  const done = await x.exitAll(r, program, wallets[0], s, to, { dryRun: flag("dry-run"), onStatus: (m) => console.log(`  ${m}`) });
  for (const d of done) console.log(`  ok ${d.what}: ${x.explorer("tx", d.signature, cluster)}`);
  const after = await x.inspect(r, program, wallets[0], s.address);
  console.log(`\nleft in the wallet: ${after.tokens.length} token balances, ${sol(after.solOut)} sendable SOL`);
}

main().catch((e) => {
  console.error(`error: ${e.message}`);
  process.exit(1);
});
