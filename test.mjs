// Offline checks of the exit core: `node exit/test.mjs` (Node 20+, no network, no dependencies).
import assert from "node:assert/strict";
import * as x from "./exit-core.js";

const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

// 1. BIP39 + SLIP-0010 at Phantom's path: the public test phrase gives the same key as
//    `solana-keygen pubkey "prompt://?key=0/0"` (checked 2026-12-11, Agave 4.1.2).
const s = await x.signerFromPhrase(ABANDON);
assert.equal(s.address, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
// extra spaces and capitals are fine; a wrong word or checksum is refused
assert.equal((await x.signerFromPhrase(`  ${ABANDON.toUpperCase()}  `)).address, s.address);
await assert.rejects(x.signerFromPhrase(ABANDON.replace("about", "abandon")), /checksum/);
await assert.rejects(x.signerFromPhrase(ABANDON.replace("about", "abuot")), /not a recovery word/);
await assert.rejects(x.signerFromPhrase("abandon abandon"), /expected 12 words/);

// 2. Raw keys: a solana-keygen JSON array and a base58 64-byte secret give the same signer.
const seed = new Uint8Array(32).fill(7);
const fromSeed = await x.signerFromSeed(seed);
const kp = [...seed, ...fromSeed.publicKey];
assert.equal((await x.signerFromRawKey(JSON.stringify(kp))).address, fromSeed.address);
assert.equal((await x.signerFromRawKey(x.b58encode(Uint8Array.from(kp)))).address, fromSeed.address);
const bad = [...kp];
bad[40] ^= 1;
await assert.rejects(x.signerFromRawKey(JSON.stringify(bad)), /does not match/);
// signatures verify with WebCrypto
const msg = new TextEncoder().encode("vex exit");
const sig = await s.sign(msg);
const pub = await crypto.subtle.importKey("raw", s.publicKey, { name: "Ed25519" }, false, ["verify"]);
assert.ok(await crypto.subtle.verify({ name: "Ed25519" }, pub, sig, msg));

// 3. Program addresses, against values from the Rust code and the live devnet deployment.
const PROGRAM = x.PROGRAMS.devnet;
assert.equal(x.b58encode(await x.configAddress(PROGRAM)), "CqdDkFbNwafHTZZHa9Njc9wnykGykygLZLpd4uVeFQdr");
// ATA of the off-curve Squads vault 1 for devnet tUSDT (created by `devnet-e2e swap`)
assert.equal(
  x.b58encode(await x.ata("GrWcCVYdCvsZGbBk55nqUvsEmDmKwVHKxLzWc6vAQUgx", "441YGLPLCGthkAPuZYq8FbfyzJAe4JfZEcvcEsexNde9", x.TOKEN_PROGRAM)),
  "5u28JSeq362YEjrD9PowyxL28SXT2eGgeXGRmf3rnpe2",
);
// on-curve check: a real public key is on the curve, a program address is not
assert.equal(x.isOnCurve(s.publicKey), true);
assert.equal(x.isOnCurve(x.pk("CqdDkFbNwafHTZZHa9Njc9wnykGykygLZLpd4uVeFQdr")), false);
assert.equal(x.isOnCurve(x.pk(x.SYSTEM_PROGRAM)), true); // all-zero key = a valid point (y = 0)

// 4. base58 round trip with leading zeros
const z = Uint8Array.from([0, 0, 1, 2, 255]);
assert.deepEqual(x.b58decode(x.b58encode(z)), z);

console.log("exit core: all checks passed");
