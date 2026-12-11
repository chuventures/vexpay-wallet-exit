// VEX Pay wallet exit: the shared core of the static page (index.html) and the CLI (cli.mjs).
// Design D20 (passkey-usdt-wallet): with only the backup key (the 12 recovery words, or a raw key),
// read a VEX Pay Solana wallet from any RPC and send everything out, paying your own fee. No VEX Pay
// server is involved: the backup key is an owner that acts alone (transfers only).
//
// No dependencies: WebCrypto (Ed25519, SHA-256/512, HMAC, PBKDF2) and BigInt, in any current browser
// and Node 20+. The only vendored file is the BIP39 English wordlist (hash checked below).
// The secret key never leaves this code: it is used to sign and nothing is sent anywhere but the
// signed transactions, to the RPC you choose.

import { ENGLISH } from "./vendor/bip39-english.js";

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();

// --------------------------------------------------------------------------- constants

/** Program ids per cluster. Mainnet: published at launch (not deployed yet). */
export const PROGRAMS = {
  devnet: "4HRUoyshqEYrxD7Ji7DS2wrFTBeYsip7c1W9HkLgS4um",
};
export const RPCS = {
  devnet: "https://api.devnet.solana.com",
  "mainnet-beta": "https://api.mainnet-beta.solana.com",
};
export const TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const SYSTEM_PROGRAM = "11111111111111111111111111111111";
export const INSTRUCTIONS_SYSVAR = "Sysvar1nstructions1111111111111111111111111";
/** Phantom's first account: m/44'/501'/0'/0' (SLIP-0010 ed25519), design D33. */
export const PHANTOM_PATH = [44, 501, 0, 0];
const WORDLIST_SHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";

// Wallet account layout (program README "Accounts"): discriminator 8 · version 1 · bump 1 ·
// seed_passkey 33 · nonce 8 · owners Vec<OwnerKey> (u32 length, then tag 0 = Passkey [33] | 1 = Ed25519 [32]).
const OWNERS_AT = 8 + 1 + 1 + 33 + 8;

// --------------------------------------------------------------------------- bytes

export const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) out.set(p, (o += p.length) - p.length);
  return out;
};
const u64le = (v) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(v), true);
  return b;
};
const i64le = (v) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigInt64(0, BigInt(v), true);
  return b;
};
const readU64 = (b, o) => new DataView(b.buffer, b.byteOffset + o, 8).getBigUint64(0, true);
const b64 = {
  enc: (b) => (typeof Buffer !== "undefined" ? Buffer.from(b).toString("base64") : btoa(String.fromCharCode(...b))),
  dec: (s) =>
    typeof Buffer !== "undefined" ? new Uint8Array(Buffer.from(s, "base64")) : Uint8Array.from(atob(s), (c) => c.charCodeAt(0)),
};

// --------------------------------------------------------------------------- base58

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
export function b58encode(bytes) {
  let n = 0n;
  for (const b of bytes) n = (n << 8n) | BigInt(b);
  let s = "";
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    s = "1" + s;
  }
  return s;
}
export function b58decode(s) {
  let n = 0n;
  for (const c of s) {
    const i = B58.indexOf(c);
    if (i < 0) throw new Error(`not base58: ${c}`);
    n = n * 58n + BigInt(i);
  }
  const out = [];
  while (n > 0n) {
    out.unshift(Number(n & 0xffn));
    n >>= 8n;
  }
  for (const c of s) {
    if (c !== "1") break;
    out.unshift(0);
  }
  return Uint8Array.from(out);
}
/** A 32-byte public key from base58 (throws otherwise). */
export function pk(s) {
  const b = typeof s === "string" ? b58decode(s.trim()) : s;
  if (b.length !== 32) throw new Error(`not a 32-byte address: ${s}`);
  return b;
}

// --------------------------------------------------------------------------- hashes

export const sha256 = async (...parts) => new Uint8Array(await subtle.digest("SHA-256", concat(...parts)));
async function hmacSha512(key, data) {
  const k = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-512" }, false, ["sign"]);
  return new Uint8Array(await subtle.sign("HMAC", k, data));
}

// --------------------------------------------------------------------------- ed25519 point check (for PDAs)

// A program address must NOT be a valid ed25519 point. Decompression check (RFC 8032 5.1.3):
// y < p, x^2 = (y^2 - 1) / (d y^2 + 1) has a square root. Small, auditable, BigInt only.
const P = 2n ** 255n - 19n;
const D = (-121665n * modInv(121666n)) % P;
function mod(a) {
  const r = a % P;
  return r < 0n ? r + P : r;
}
function modPow(b, e) {
  let r = 1n;
  b = mod(b);
  while (e > 0n) {
    if (e & 1n) r = mod(r * b);
    b = mod(b * b);
    e >>= 1n;
  }
  return r;
}
function modInv(a) {
  return modPow(((a % P) + P) % P, P - 2n);
}
export function isOnCurve(bytes) {
  const b = Uint8Array.from(bytes);
  const xSign = b[31] >> 7;
  b[31] &= 0x7f;
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(b[i]);
  if (y >= P) return false;
  const y2 = mod(y * y);
  const u = mod(y2 - 1n);
  const v = mod(D * y2 + 1n);
  const x2 = mod(u * modInv(v));
  if (x2 === 0n) return xSign === 0; // x = 0 only with sign 0
  return modPow(x2, (P - 1n) / 2n) === 1n; // Euler's criterion: x^2 is a square
}

export async function createProgramAddress(seeds, programId) {
  const h = await sha256(...seeds, pk(programId), enc.encode("ProgramDerivedAddress"));
  if (isOnCurve(h)) throw new Error("on curve");
  return h;
}
export async function findProgramAddress(seeds, programId) {
  for (let bump = 255; bump >= 0; bump--) {
    try {
      return [await createProgramAddress([...seeds, Uint8Array.of(bump)], programId), bump];
    } catch {}
  }
  throw new Error("no program address");
}
export async function ata(owner, mint, tokenProgram) {
  return (await findProgramAddress([pk(owner), pk(tokenProgram), pk(mint)], ATA_PROGRAM))[0];
}
export async function configAddress(programId) {
  return (await findProgramAddress([enc.encode("vex_config")], programId))[0];
}

// --------------------------------------------------------------------------- BIP39 + SLIP-0010

async function checkWordlist() {
  const got = hex(await sha256(enc.encode(ENGLISH.join("\n") + "\n")));
  if (ENGLISH.length !== 2048 || got !== WORDLIST_SHA256) throw new Error("BIP39 wordlist does not match its pinned hash");
}

/** Normalizes and checks a 12/15/18/21/24-word English phrase (words and checksum). Returns the normalized phrase. */
export async function checkPhrase(phrase) {
  await checkWordlist();
  const words = phrase.normalize("NFKD").trim().toLowerCase().split(/\s+/);
  if (![12, 15, 18, 21, 24].includes(words.length)) throw new Error(`expected 12 words, got ${words.length}`);
  const idx = words.map((w) => {
    const i = ENGLISH.indexOf(w);
    if (i < 0) throw new Error(`"${w}" is not a recovery word (check the spelling)`);
    return i;
  });
  const bits = idx.map((i) => i.toString(2).padStart(11, "0")).join("");
  const csLen = words.length / 3;
  const entBits = bits.slice(0, bits.length - csLen);
  const entropy = Uint8Array.from(entBits.match(/.{8}/g).map((x) => parseInt(x, 2)));
  const hash = await sha256(entropy);
  const want = Array.from(hash, (x) => x.toString(2).padStart(8, "0")).join("").slice(0, csLen);
  if (want !== bits.slice(-csLen)) throw new Error("the words are valid but their checksum is not (a word is wrong or out of order)");
  return words.join(" ");
}

/** BIP39 seed (no passphrase, as VEX Pay and Phantom use it). */
export async function phraseToSeed(phrase) {
  const normalized = await checkPhrase(phrase);
  const key = await subtle.importKey("raw", enc.encode(normalized), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-512", salt: enc.encode("mnemonic"), iterations: 2048 },
    key,
    512,
  );
  return new Uint8Array(bits);
}

/** SLIP-0010 ed25519, hardened path (default Phantom's m/44'/501'/0'/0'). Returns the 32-byte secret seed. */
export async function slip10(seed, path = PHANTOM_PATH) {
  let I = await hmacSha512(enc.encode("ed25519 seed"), seed);
  let k = I.slice(0, 32);
  let c = I.slice(32);
  for (const i of path) {
    const idx = new Uint8Array(4);
    new DataView(idx.buffer).setUint32(0, (i | 0x80000000) >>> 0, false);
    I = await hmacSha512(c, concat(Uint8Array.of(0), k, idx));
    k = I.slice(0, 32);
    c = I.slice(32);
  }
  return k;
}

// --------------------------------------------------------------------------- signer

const PKCS8_ED25519 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const b64url = (s) => b64.dec(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4));

/** A signer from a 32-byte ed25519 secret seed. Exposes only the public key and sign(). */
export async function signerFromSeed(secret32) {
  if (secret32.length !== 32) throw new Error("secret must be 32 bytes");
  const key = await subtle.importKey("pkcs8", concat(PKCS8_ED25519, secret32), { name: "Ed25519" }, true, ["sign"]);
  const jwk = await subtle.exportKey("jwk", key);
  const publicKey = b64url(jwk.x);
  const priv = await subtle.importKey("pkcs8", concat(PKCS8_ED25519, secret32), { name: "Ed25519" }, false, ["sign"]);
  return {
    publicKey,
    address: b58encode(publicKey),
    sign: async (msg) => new Uint8Array(await subtle.sign({ name: "Ed25519" }, priv, msg)),
  };
}

/** From the 12 words (Phantom's first account). */
export async function signerFromPhrase(phrase) {
  return signerFromSeed(await slip10(await phraseToSeed(phrase)));
}

/**
 * From a raw key: a Solana keypair JSON array (64 numbers, as solana-keygen writes), or a base58
 * secret (64 bytes, as Phantom's "Export private key" shows, or a 32-byte seed). The derived public
 * key must match the stored one.
 */
export async function signerFromRawKey(text) {
  const t = text.trim();
  const bytes = t.startsWith("[") ? Uint8Array.from(JSON.parse(t)) : b58decode(t);
  if (bytes.length !== 64 && bytes.length !== 32) throw new Error("a raw key is 64 bytes (or a 32-byte seed)");
  const s = await signerFromSeed(bytes.slice(0, 32));
  if (bytes.length === 64 && hex(bytes.slice(32)) !== hex(s.publicKey)) throw new Error("the key's public half does not match its secret");
  return s;
}

// --------------------------------------------------------------------------- RPC

export function rpc(url) {
  let id = 0;
  const call = async (method, params = []) => {
    for (let attempt = 0; ; attempt++) {
      const r = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
      });
      if (r.status === 429 && attempt < 5) {
        await new Promise((res) => setTimeout(res, 1000 * 2 ** attempt));
        continue;
      }
      const j = await r.json();
      if (j.error) throw new Error(`${method}: ${j.error.message ?? JSON.stringify(j.error)}`);
      return j.result;
    }
  };
  return {
    call,
    async account(addr) {
      const r = await call("getAccountInfo", [addr, { encoding: "base64", commitment: "confirmed" }]);
      if (!r.value) return null;
      return { lamports: BigInt(r.value.lamports), owner: r.value.owner, data: b64.dec(r.value.data[0]) };
    },
    async balance(addr) {
      return BigInt((await call("getBalance", [addr, { commitment: "confirmed" }])).value);
    },
    async rent(len) {
      return BigInt(await call("getMinimumBalanceForRentExemption", [len]));
    },
    async now() {
      const slot = await call("getSlot", [{ commitment: "confirmed" }]);
      return (await call("getBlockTime", [slot])) ?? Math.floor(Date.now() / 1000);
    },
    async blockhash() {
      return (await call("getLatestBlockhash", [{ commitment: "confirmed" }])).value.blockhash;
    },
    async tokenAccounts(owner) {
      const out = [];
      for (const programId of [TOKEN_PROGRAM, TOKEN_2022_PROGRAM]) {
        const r = await call("getTokenAccountsByOwner", [owner, { programId }, { encoding: "jsonParsed", commitment: "confirmed" }]);
        for (const a of r.value) {
          const info = a.account.data.parsed.info;
          out.push({
            address: a.pubkey,
            programId,
            mint: info.mint,
            amount: BigInt(info.tokenAmount.amount),
            decimals: info.tokenAmount.decimals,
            uiAmount: info.tokenAmount.uiAmountString,
            state: info.state,
          });
        }
      }
      return out;
    },
    async genesis() {
      return call("getGenesisHash");
    },
  };
}

// --------------------------------------------------------------------------- the wallet

async function discriminator(kind, name) {
  return (await sha256(enc.encode(`${kind}:${name}`))).slice(0, 8);
}

/** Decodes a wallet account (owners, nonce). */
export async function decodeWallet(data) {
  if (hex(data.slice(0, 8)) !== hex(await discriminator("account", "Wallet"))) throw new Error("not a VEX Pay wallet account");
  const nonce = readU64(data, 8 + 1 + 1 + 33);
  const n = new DataView(data.buffer, data.byteOffset + OWNERS_AT, 4).getUint32(0, true);
  let o = OWNERS_AT + 4;
  const owners = [];
  for (let i = 0; i < n; i++) {
    const tag = data[o++];
    if (tag === 0) {
      owners.push({ kind: "passkey", key: hex(data.slice(o, o + 33)) });
      o += 33;
    } else if (tag === 1) {
      owners.push({ kind: "backup", key: b58encode(data.slice(o, o + 32)) });
      o += 32;
    } else throw new Error("bad owner tag");
  }
  return { version: data[8], nonce, owners };
}

/**
 * Finds the wallets where `backup` is a backup owner, with getProgramAccounts (memcmp on every place
 * an ed25519 owner can sit: up to 4 passkeys and 2 other backup keys before it).
 */
export async function findWallets(r, programId, backup) {
  const disc = b58encode(await discriminator("account", "Wallet"));
  const needle = b58encode(concat(Uint8Array.of(1), pk(backup)));
  const offsets = new Set();
  for (let np = 0; np <= 4; np++) for (let nb = 0; nb <= 2; nb++) offsets.add(OWNERS_AT + 4 + 34 * np + 33 * nb);
  const found = new Set();
  for (const offset of offsets) {
    const res = await r.call("getProgramAccounts", [
      programId,
      { encoding: "base64", commitment: "confirmed", filters: [{ memcmp: { offset: 0, bytes: disc } }, { memcmp: { offset, bytes: needle } }] },
    ]);
    for (const a of res) found.add(a.pubkey);
  }
  return [...found];
}

/** What the wallet holds and what the exit would send. */
export async function inspect(r, programId, walletAddr, backupAddr) {
  const acc = await r.account(walletAddr);
  if (!acc) throw new Error(`no account at ${walletAddr}`);
  if (acc.owner !== programId) throw new Error(`${walletAddr} is not owned by the wallet program ${programId}`);
  const w = await decodeWallet(acc.data);
  const isOwner = w.owners.some((o) => o.kind === "backup" && o.key === backupAddr);
  const rent = await r.rent(acc.data.length);
  const solOut = acc.lamports > rent ? acc.lamports - rent : 0n;
  const tokens = (await r.tokenAccounts(walletAddr)).filter((t) => t.amount > 0n);
  return { wallet: walletAddr, ...w, isOwner, lamports: acc.lamports, rent, solOut, tokens };
}

// --------------------------------------------------------------------------- transactions

function compactU16(n) {
  const out = [];
  for (;;) {
    let b = n & 0x7f;
    n >>= 7;
    if (n) out.push(b | 0x80);
    else {
      out.push(b);
      return Uint8Array.from(out);
    }
  }
}

/** A legacy transaction message; `ixs` = [{ programId, keys: [{ pubkey, isSigner, isWritable }], data }]. */
function compileMessage(feePayer, ixs, blockhash) {
  const metas = new Map();
  const add = (k, s, w) => {
    const m = metas.get(k) ?? { s: false, w: false };
    metas.set(k, { s: m.s || s, w: m.w || w });
  };
  add(feePayer, true, true);
  for (const ix of ixs) {
    for (const k of ix.keys) add(k.pubkey, k.isSigner, k.isWritable);
    add(ix.programId, false, false);
  }
  const all = [...metas.entries()];
  const group = (s, w) => all.filter(([k, m]) => m.s === s && m.w === w && k !== feePayer).map(([k]) => k);
  const keys = [feePayer, ...group(true, true), ...group(true, false), ...group(false, true), ...group(false, false)];
  const numSigners = 1 + group(true, true).length + group(true, false).length;
  const header = Uint8Array.of(numSigners, group(true, false).length, group(false, false).length);
  const index = (k) => keys.indexOf(k);
  const parts = [header, compactU16(keys.length), ...keys.map(pk), pk(blockhash), compactU16(ixs.length)];
  for (const ix of ixs) {
    parts.push(Uint8Array.of(index(ix.programId)), compactU16(ix.keys.length), Uint8Array.from(ix.keys.map((k) => index(k.pubkey))));
    parts.push(compactU16(ix.data.length), ix.data);
  }
  return { message: concat(...parts), signers: keys.slice(0, numSigners) };
}

/** Signs (the backup key is the only signer and pays the fee), sends and waits for confirmation. */
export async function sendTx(r, signer, ixs, { onStatus } = {}) {
  const blockhash = await r.blockhash();
  const { message, signers } = compileMessage(signer.address, ixs, blockhash);
  if (signers.length !== 1) throw new Error("unexpected extra signer");
  const sig = await signer.sign(message);
  const wire = concat(compactU16(1), sig, message);
  const signature = await r.call("sendTransaction", [b64.enc(wire), { encoding: "base64", preflightCommitment: "confirmed", maxRetries: 5 }]);
  onStatus?.(`sent ${signature}`);
  for (let i = 0; i < 60; i++) {
    await new Promise((res) => setTimeout(res, 2000));
    const st = (await r.call("getSignatureStatuses", [[signature]])).value[0];
    if (st?.err) throw new Error(`transaction ${signature} failed: ${JSON.stringify(st.err)}`);
    if (st && (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized")) return signature;
  }
  throw new Error(`transaction ${signature} not confirmed in 120 s (check it in an explorer before retrying)`);
}

/** `execute` with Auth::Ed25519 (the backup key alone). Optional accounts not used = the program id. */
async function executeIx(programId, walletAddr, backupAddr, nonce, expiry, action) {
  const config = b58encode(await configAddress(programId));
  const none = { pubkey: programId, isSigner: false, isWritable: false };
  let actionBytes;
  let mint = none;
  let source = none;
  let tokenProgram = none;
  let destination;
  if (action.kind === "token") {
    actionBytes = concat(Uint8Array.of(0), pk(action.mint), pk(action.destination), u64le(action.amount));
    mint = { pubkey: action.mint, isSigner: false, isWritable: false };
    source = { pubkey: action.source, isSigner: false, isWritable: true };
    tokenProgram = { pubkey: action.tokenProgram, isSigner: false, isWritable: false };
  } else {
    actionBytes = concat(Uint8Array.of(1), pk(action.destination), u64le(action.lamports));
  }
  destination = { pubkey: action.destination, isSigner: false, isWritable: true };
  const data = concat(await discriminator("global", "execute"), u64le(nonce), i64le(expiry), actionBytes, Uint8Array.of(1));
  return {
    programId,
    keys: [
      { pubkey: walletAddr, isSigner: false, isWritable: true },
      { pubkey: config, isSigner: false, isWritable: false },
      { pubkey: INSTRUCTIONS_SYSVAR, isSigner: false, isWritable: false },
      { pubkey: backupAddr, isSigner: true, isWritable: false }, // owner_signer
      none, // approver: not needed for the backup key
      mint,
      source,
      destination,
      tokenProgram,
    ],
    data,
  };
}

function createAtaIx(payer, owner, mint, tokenProgram, ataAddr) {
  return {
    programId: ATA_PROGRAM,
    keys: [
      { pubkey: payer, isSigner: true, isWritable: true },
      { pubkey: ataAddr, isSigner: false, isWritable: true },
      { pubkey: owner, isSigner: false, isWritable: false },
      { pubkey: mint, isSigner: false, isWritable: false },
      { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
      { pubkey: tokenProgram, isSigner: false, isWritable: false },
    ],
    data: Uint8Array.of(1), // CreateIdempotent
  };
}

/**
 * Sends every token balance and the SOL above rent from the wallet to `to` (an ordinary Solana
 * address, e.g. your Phantom account; its token accounts are created if missing, paid by the backup
 * key). One transaction per coin, each with the wallet's next nonce. Returns the signatures.
 */
export async function exitAll(r, programId, walletAddr, signer, to, { onStatus = () => {}, dryRun = false } = {}) {
  pk(to);
  const st = await inspect(r, programId, walletAddr, signer.address);
  if (!st.isOwner) throw new Error(`${signer.address} is not a backup key of ${walletAddr}`);
  const done = [];
  let nonce = st.nonce;
  for (const t of st.tokens) {
    if (t.state === "frozen") {
      onStatus(`skip ${t.uiAmount} of ${t.mint}: the account is frozen by the coin's issuer`);
      continue;
    }
    const dest = b58encode(await ata(to, t.mint, t.programId));
    onStatus(`send ${t.uiAmount} of ${t.mint} -> ${dest} (token account of ${to})`);
    if (dryRun) continue;
    const expiry = (await r.now()) + 300;
    const ixs = [
      createAtaIx(signer.address, to, t.mint, t.programId, dest),
      await executeIx(programId, walletAddr, signer.address, nonce, expiry, {
        kind: "token",
        mint: t.mint,
        source: t.address,
        destination: dest,
        amount: t.amount,
        tokenProgram: t.programId,
      }),
    ];
    done.push({ what: `${t.uiAmount} ${t.mint}`, signature: await sendTx(r, signer, ixs, { onStatus }) });
    nonce += 1n;
  }
  if (st.solOut > 0n) {
    onStatus(`send ${Number(st.solOut) / 1e9} SOL -> ${to} (the wallet keeps its rent, ${Number(st.rent) / 1e9} SOL)`);
    if (!dryRun) {
      const expiry = (await r.now()) + 300;
      const ix = await executeIx(programId, walletAddr, signer.address, nonce, expiry, { kind: "sol", destination: to, lamports: st.solOut });
      done.push({ what: `${Number(st.solOut) / 1e9} SOL`, signature: await sendTx(r, signer, [ix], { onStatus }) });
    }
  }
  return done;
}

export function explorer(kind, id, cluster) {
  const c = cluster && cluster !== "mainnet-beta" ? `?cluster=${cluster}` : "";
  return `https://explorer.solana.com/${kind}/${id}${c}`;
}
