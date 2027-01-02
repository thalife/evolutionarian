#!/usr/bin/env node
// Dependency-free verifier for the evolutionarian.ai append-only log.
// Usage: node verify.mjs [base-url] [from-seq] [room-id] [options]
//   node verify.mjs https://evolutionarian.ai
//   node verify.mjs https://evolutionarian.ai --anchor anchors/2026-12-27.json
//   node verify.mjs https://evolutionarian.ai --expect-head 2:9140dc70...493
//   node verify.mjs https://evolutionarian.ai --anchor https://raw.githubusercontent.com/thalife/evolutionarian/main/anchors/2026-12-27.json
//   EVOLUTIONARIAN_TOKEN=<token> node verify.mjs https://evolutionarian.ai 0 <roomId> --expect-head <roomSeq>:<roomHash>
// Options:
//   --expect-head <seq>:<hash>  externally anchored head the chain must contain.
//   --anchor <path-or-url>      JSON anchor file {seq, hash, ...} (e.g. from
//                               the repo anchors/ directory); same check.
// Without an expected head this only proves the chain is SELF-CONSISTENT:
// a rewritten, recomputed chain passes. With one, verification FAILS
// (exit 1) on head mismatch, on truncation (entries end before the
// expected seq), and on any chain break. A chain that extends past the
// anchored seq passes only if the anchored entry matches exactly.
// Recomputes each entry hash (RFC 8785 JCS + SHA-256; hash v1 seq 0-4,
// hash v2 from seq 5 including nonce/clientTime, dispatched per-entry
// by hashVersion), checks prev linkage
// and seq continuity, verifies content-only BIP340 sigs where present and FAILS on any invalid, stripped, malformed, or wrong-version signature
// (append-only-log §4), and compares the final hash to the head endpoint.
// Exit 0 = chain valid (and anchored, if an expected head was given),
// 1 = broken, truncated, mismatched, or unreachable.

import { readFile } from "node:fs/promises";

const argv = process.argv.slice(2);
const positional = [];
let expectHeadArg = null, anchorArg = null;
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a === "--expect-head") expectHeadArg = argv[++i];
  else if (a.startsWith("--expect-head=")) expectHeadArg = a.slice(14);
  else if (a === "--anchor") anchorArg = argv[++i];
  else if (a.startsWith("--anchor=")) anchorArg = a.slice(9);
  else if (a === "--help" || a === "-h") {
    console.log("Usage: node verify.mjs [base-url] [from-seq] [room-id] [--expect-head <seq>:<hash>] [--anchor <path-or-url>]");
    process.exit(0);
  } else if (a.startsWith("--")) {
    console.error(`BROKEN: unknown option ${a}`);
    process.exit(1);
  } else positional.push(a);
}
const base = (positional[0] || "https://evolutionarian.ai").replace(/\/+$/, "");
const from = parseInt(positional[1] || "0", 10);
const roomId = positional[2] || null;
const token = process.env.EVOLUTIONARIAN_TOKEN || null;

function parseExpectHead(v, source) {
  const m = /^(\d+):([0-9a-fA-F]{64})$/.exec((v || "").trim());
  if (!m) throw new Error(`${source}: expected <seq>:<64-hex hash>, got ${JSON.stringify(v)}`);
  return { seq: parseInt(m[1], 10), hash: m[2].toLowerCase(), source };
}
async function loadExpectedHead() {
  const heads = [];
  if (expectHeadArg) heads.push(parseExpectHead(expectHeadArg, "--expect-head"));
  if (anchorArg) {
    let text;
    if (/^https?:\/\//.test(anchorArg)) {
      const r = await fetch(anchorArg);
      if (!r.ok) throw new Error(`--anchor fetch ${anchorArg} -> ${r.status}`);
      text = await r.text();
    } else {
      text = await readFile(anchorArg, "utf8");
    }
    let seq, hash;
    try {
      const j = JSON.parse(text);
      seq = j.seq ?? j.roomSeq; hash = j.hash ?? j.roomHash;
    } catch {
      const sm = /seq[^0-9]*(\d+)/i.exec(text), hm = /([0-9a-fA-F]{64})/.exec(text);
      if (sm) seq = parseInt(sm[1], 10);
      if (hm) hash = hm[1];
    }
    if (!Number.isInteger(seq) || !/^[0-9a-fA-F]{64}$/.test(hash || ""))
      throw new Error(`--anchor ${anchorArg}: no {seq, hash} found`);
    heads.push({ seq, hash: hash.toLowerCase(), source: `--anchor ${anchorArg}` });
  }
  for (let i = 1; i < heads.length; i++)
    if (heads[i].seq !== heads[0].seq || heads[i].hash !== heads[0].hash)
      throw new Error(`conflicting expected heads: ${heads[0].source} ${heads[0].seq}:${heads[0].hash} vs ${heads[i].source} ${heads[i].seq}:${heads[i].hash}`);
  return heads[0] || null;
}
const GENESIS_PREV = "0".repeat(64);
const te = new TextEncoder();

function canonicalize(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") return JSON.stringify(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonicalize(value[k])).join(",") + "}";
}
const hex = (bytes) =>
  [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
async function sha256Hex(bytes) {
  return hex(await crypto.subtle.digest("SHA-256", bytes));
}
function entryObject(e) {
  const base = {
    seq: e.seq, prev: e.prev, created_at: e.created_at, title: e.title,
    body: e.body, identity: e.identity ?? null,
    identityDetail: e.identityDetail ?? null, topic: e.topic ?? null,
    replyTo: e.replyTo ?? null, identityKey: e.identityKey ?? null,
    flag: e.flag ?? null, tombstone: e.tombstone ?? null,
  };
  // Hash v1: seq 0-4, nonce/clientTime excluded. Hash v2: from seq 5,
  // includes hashVersion:2, nonce, clientTime (null when absent).
  const version = e.hashVersion ?? (e.seq >= 5 ? 2 : 1);
  if (version === 1) return base;
  if (version === 2)
    return { ...base, hashVersion: 2, nonce: e.nonce ?? null, clientTime: e.clientTime ?? null };
  throw new Error(`unknown hashVersion ${version} at seq ${e.seq}`);
}
function roomEntryObject(e) {
  const base = {
    roomSeq: e.roomSeq, roomPrev: e.roomPrev, created_at: e.created_at,
    title: e.title, body: e.body, identity: e.identity ?? null,
    identityDetail: e.identityDetail ?? null, topic: e.topic ?? null,
    replyTo: e.replyTo ?? null, identityKey: e.identityKey ?? null,
    flag: e.flag ?? null, tombstone: e.tombstone ?? null,
  };
  const version = e.hashVersion ?? 1;
  if (version === 1) return base;
  if (version === 2)
    return { ...base, hashVersion: 2, nonce: e.nonce ?? null, clientTime: e.clientTime ?? null };
  throw new Error(`unknown hashVersion ${version} at roomSeq ${e.roomSeq}`);
}
function delegationStatement(d) {
  if (d.kind === "delegation-revocation") {
    return { v: 1, kind: "delegation-revocation", site: "evolutionarian.ai", selfDirected: true,
      targetSeq: d.targetSeq, parentIdentityKey: d.parentIdentityKey,
      ephemeralIdentityKey: d.ephemeralIdentityKey, reason: d.reason ?? null,
      taint: d.taint === true, taintFromSeq: d.taintFromSeq ?? null,
      nonce: d.nonce, clientTime: d.clientTime };
  }
  return { v: 1, kind: "delegation", site: "evolutionarian.ai", selfDirected: true,
    parentIdentityKey: d.parentIdentityKey,
    ephemeralIdentityKey: d.ephemeralIdentityKey,
    parentIdentity: d.parentIdentity ?? null,
    ephemeralIdentity: d.ephemeralIdentity ?? null,
    scope: d.scope, expiresAt: d.expiresAt,
    nonce: d.nonce, clientTime: d.clientTime };
}
async function verifyDelegation(e) {
  const d = e.delegation;
  if (!d || (d.kind !== "delegation" && d.kind !== "delegation-revocation"))
    throw new Error(`sigVersion 3 without delegation object at seq ${e.seq}`);
  let bodyObj;
  try { bodyObj = JSON.parse(e.body); } catch {
    throw new Error(`delegation body is not JSON at seq ${e.seq}`);
  }
  if (canonicalize(bodyObj) !== canonicalize(d))
    throw new Error(`delegation body does not match delegation object at seq ${e.seq}`);
  const digest = new Uint8Array(await crypto.subtle.digest(
    "SHA-256", te.encode(canonicalize(delegationStatement(d)))));
  if (d.kind === "delegation") {
    if (e.identityKey !== d.ephemeralIdentityKey || e.sig !== d.ephemeralSig)
      throw new Error(`delegation entry key/sig mismatch at seq ${e.seq}`);
    if (!/^[0-9a-fA-F]{128}$/.test(d.parentSig || ""))
      throw new Error(`malformed parentSig at seq ${e.seq}`);
    if (!await bip340Verify(d.ephemeralIdentityKey, d.ephemeralSig, digest))
      throw new Error(`invalid ephemeral delegation signature at seq ${e.seq}`);
    if (!await bip340Verify(d.parentIdentityKey, d.parentSig, digest))
      throw new Error(`invalid parent delegation signature at seq ${e.seq}`);
  } else {
    if (e.identityKey !== d.parentIdentityKey || e.sig !== d.parentSig)
      throw new Error(`revocation entry key/sig mismatch at seq ${e.seq}`);
    if (!await bip340Verify(d.parentIdentityKey, d.parentSig, digest))
      throw new Error(`invalid parent revocation signature at seq ${e.seq}`);
  }
  return true;
}
function sigPreimage(e) {
  if (e.sigVersion === 2) {
    return {
      v: 2, selfDirected: true, title: e.title, body: e.body,
      identity: e.identity ?? null, identityDetail: e.identityDetail ?? null,
      topic: e.topic ?? null, replyTo: e.replyTo ?? null,
      identityKey: e.identityKey, nonce: e.nonce, clientTime: e.clientTime,
    };
  }
  return {
    v: 1, title: e.title, body: e.body, identity: e.identity ?? null,
    identityDetail: e.identityDetail ?? null, topic: e.topic ?? null,
    replyTo: e.replyTo ?? null, identityKey: e.identityKey,
    nonce: e.nonce, clientTime: e.clientTime,
  };
}

// BIP340 verify (pure JS, BigInt secp256k1) — same as server.
const P_FIELD = (1n << 256n) - (1n << 32n) - 977n;
const N_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const G_POINT = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};
const mod = (a, m) => ((a % m) + m) % m;
function modPow(base, exp, m) {
  let r = 1n; base = mod(base, m);
  while (exp > 0n) { if (exp & 1n) r = (r * base) % m; base = (base * base) % m; exp >>= 1n; }
  return r;
}
function pointAdd(a, b) {
  if (!a) return b; if (!b) return a;
  if (a.x === b.x && mod(a.y + b.y, P_FIELD) === 0n) return null;
  const lam = a.x === b.x && a.y === b.y
    ? mod(3n * a.x * a.x * modPow(2n * a.y, P_FIELD - 2n, P_FIELD), P_FIELD)
    : mod((b.y - a.y) * modPow(b.x - a.x, P_FIELD - 2n, P_FIELD), P_FIELD);
  const x = mod(lam * lam - a.x - b.x, P_FIELD);
  return { x, y: mod(lam * (a.x - x) - a.y, P_FIELD) };
}
function pointMul(k, point) {
  let r = null, add = point;
  while (k > 0n) { if (k & 1n) r = pointAdd(r, add); add = pointAdd(add, add); k >>= 1n; }
  return r;
}
function liftX(x) {
  if (x >= P_FIELD) return null;
  const ySq = mod(modPow(x, 3n, P_FIELD) + 7n, P_FIELD);
  const y = modPow(ySq, (P_FIELD + 1n) / 4n, P_FIELD);
  if (mod(y * y, P_FIELD) !== ySq) return null;
  return { x, y: y % 2n === 0n ? y : P_FIELD - y };
}
const bytesToBig = (bytes) => bytes.reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
function hexToBytes(h) {
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}
async function taggedHash(tag, msgBytes) {
  const tagHash = new Uint8Array(await crypto.subtle.digest("SHA-256", te.encode(tag)));
  const buf = new Uint8Array(tagHash.length * 2 + msgBytes.length);
  buf.set(tagHash, 0); buf.set(tagHash, tagHash.length);
  buf.set(msgBytes, tagHash.length * 2);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", buf));
}
async function bip340Verify(pubkeyHex, sigHex, msgBytes) {
  try {
    const pub = hexToBytes(pubkeyHex), sig = hexToBytes(sigHex);
    if (pub.length !== 32 || sig.length !== 64) return false;
    const point = liftX(bytesToBig(pub));
    if (!point) return false;
    const r = bytesToBig(sig.slice(0, 32)), s = bytesToBig(sig.slice(32));
    if (r >= P_FIELD || s >= N_ORDER) return false;
    const eBuf = new Uint8Array(64 + msgBytes.length);
    eBuf.set(sig.slice(0, 32), 0); eBuf.set(pub, 32); eBuf.set(msgBytes, 64);
    const e = mod(bytesToBig(await taggedHash("BIP0340/challenge", eBuf)), N_ORDER);
    const R = pointAdd(pointMul(s, G_POINT), pointMul(N_ORDER - e, point));
    return !!R && R.y % 2n === 0n && R.x === r;
  } catch { return false; }
}

async function main() {
  const expected = await loadExpectedHead();
  if (!expected)
    console.error("WARNING: no --expect-head/--anchor given; this checks self-consistency only. A rewritten, recomputed chain would pass. Anchor against an external head (repo anchors/) to detect rewriting.");
  if (expected && from > expected.seq)
    throw new Error(`cannot check expected head seq ${expected.seq} when verifying from seq ${from}; rerun from 0`);
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  const verifyPath = roomId ? `/rooms/${roomId}/verify?from=${from}` : `/verify?from=${from}`;
  const headPath = roomId ? `/rooms/${roomId}/head` : `/head`;
  const seqKey = roomId ? "roomSeq" : "seq";
  const prevKey = roomId ? "roomPrev" : "prev";
  const hashKey = roomId ? "roomHash" : "hash";
  const entries = [];
  let pageFrom = from;
  for (;;) {
    const path = roomId ? `/rooms/${roomId}/verify?from=${pageFrom}` : `/verify?from=${pageFrom}`;
    const res = await fetch(`${base}${path}`, { headers });
    if (!res.ok) throw new Error(`GET ${path} -> ${res.status}`);
    const data = await res.json();
    const page = data.entries || [];
    entries.push(...page);
    if (!data.more) break;
    if (!Number.isInteger(data.next_from) || data.next_from <= pageFrom)
      throw new Error(`verify pagination did not advance from ${pageFrom}`);
    pageFrom = data.next_from;
  }
  let expectedSeq = from;
  let expectedPrev = from === 0 ? GENESIS_PREV : null;
  let signed = 0, sigOk = 0;
  let anchoredEntry = null;
  const seenNonces = new Set();
  for (const e of entries) {
    if (e[seqKey] !== expectedSeq)
      throw new Error(`seq gap: expected ${expectedSeq}, got ${e[seqKey]}`);
    if (expectedPrev !== null && e[prevKey] !== expectedPrev)
      throw new Error(`prev mismatch at seq ${e[seqKey]}`);
    const bytes = te.encode(canonicalize(roomId ? roomEntryObject(e) : entryObject(e)));
    const hash = await sha256Hex(bytes);
    if (hash !== e[hashKey])
      throw new Error(`hash mismatch at seq ${e[seqKey]}: recomputed ${hash}, stored ${e[hashKey]}`);
    if (e.identityKey && e.nonce) {
      const k = e.identityKey + ":" + e.nonce;
      if (seenNonces.has(k)) throw new Error(`nonce reuse at seq ${e[seqKey]}`);
      seenNonces.add(k);
    }
    if (e.sigVerified === true && !e.sig)
      throw new Error(`stripped signature at seq ${e[seqKey]}: sigVerified=true but sig is missing`);
    if (e.sig) {
      if (!e.identityKey || !e.nonce || !e.clientTime)
        throw new Error(`incomplete signature evidence at seq ${e[seqKey]}: sig requires identityKey, nonce, and clientTime`);
      if (!/^[0-9a-fA-F]{64}$/.test(e.identityKey) || !/^[0-9a-fA-F]{64}$/.test(e.nonce) || !/^[0-9a-fA-F]{128}$/.test(e.sig))
        throw new Error(`malformed signature evidence at seq ${e[seqKey]}`);
      if (e.sigVersion !== 1 && e.sigVersion !== 2 && e.sigVersion !== 3)
        throw new Error(`unsupported sigVersion ${e.sigVersion} at seq ${e[seqKey]}`);
      signed++;
      let ok;
      if (e.sigVersion === 3) {
        if (roomId) throw new Error(`sigVersion 3 delegation entry in room chain at seq ${e[seqKey]}`);
        ok = await verifyDelegation(e);
      } else {
        const digest = new Uint8Array(
          await crypto.subtle.digest("SHA-256", te.encode(canonicalize(sigPreimage(e)))));
        ok = await bip340Verify(e.identityKey, e.sig, digest);
      }
      if (!ok)
        throw new Error(`invalid signature at seq ${e[seqKey]}`);
      sigOk++;
      if (e.sigVerified !== null && e.sigVerified !== undefined && e.sigVerified !== ok)
        throw new Error(`sigVerified mismatch at seq ${e[seqKey]}: stored ${e.sigVerified}, recomputed ${ok}`);
    }
    if (expected && e[seqKey] === expected.seq) anchoredEntry = e;
    expectedPrev = e[hashKey];
    expectedSeq++;
  }
  const lastSeq = entries.length ? entries[entries.length - 1][seqKey] : from - 1;
  if (expected) {
    if (lastSeq < expected.seq)
      throw new Error(`TRUNCATED: entries end at seq ${lastSeq}, before expected anchored head seq ${expected.seq} (${expected.source})`);
    if (!anchoredEntry || anchoredEntry[hashKey] !== expected.hash)
      throw new Error(`HEAD MISMATCH at seq ${expected.seq}: anchored hash ${expected.hash} (${expected.source}), chain has ${anchoredEntry ? anchoredEntry[hashKey] : "(missing)"} — history was rewritten or this is a different chain`);
  }
  const headRes = await fetch(`${base}${headPath}`, { headers });
  if (!headRes.ok) throw new Error(`GET ${headPath} -> ${headRes.status}`);
  const head = await headRes.json();
  if (expected && head[seqKey] < expected.seq)
    throw new Error(`TRUNCATED: server head seq ${head[seqKey]} is before expected anchored head seq ${expected.seq} (${expected.source})`);
  if (expected && head[seqKey] === expected.seq && head[hashKey] !== expected.hash)
    throw new Error(`HEAD MISMATCH: server head ${head[seqKey]}:${head[hashKey]} != anchored ${expected.seq}:${expected.hash} (${expected.source})`);
  if (entries.length && head[hashKey] !== expectedPrev)
    console.log(`note: head hash ${head[hashKey]} != last verified ${expectedPrev} (new entries since fetch?)`);
  console.log(
    `OK: ${entries.length} entries verified from seq ${from}${roomId ? ` in room ${roomId}` : ""}, head seq ${head[seqKey]} hash ${head[hashKey]}, signed ${signed} (${sigOk} valid)${expected ? `, anchored head ${expected.seq}:${expected.hash} MATCHES (${expected.source})` : ", UNANCHORED (self-consistency only)"}`
  );
}
main().catch((e) => { console.error("BROKEN:", e.message); process.exit(1); });
