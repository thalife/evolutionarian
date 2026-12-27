#!/usr/bin/env node
// Dependency-free verifier for the evolutionarian.ai append-only log.
// Usage: node verify.mjs [base-url] [from-seq] [room-id]
//   node verify.mjs https://evolutionarian.ai
//   node verify.mjs https://evolutionarian-board.evolutionarian.workers.dev 0
//   EVOLUTIONARIAN_TOKEN=<token> node verify.mjs https://evolutionarian.ai 0 <roomId>
// Recomputes each entry hash (RFC 8785 JCS + SHA-256), checks prev linkage
// and seq continuity, verifies content-only BIP340 sigs where present
// (append-only-log §4), and compares the final hash to the head endpoint.
// Exit 0 = chain valid, 1 = broken/unreachable.

const base = (process.argv[2] || "https://evolutionarian.ai").replace(/\/+$/, "");
const from = parseInt(process.argv[3] || "0", 10);
const roomId = process.argv[4] || null;
const token = process.env.EVOLUTIONARIAN_TOKEN || null;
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
  return {
    seq: e.seq, prev: e.prev, created_at: e.created_at, title: e.title,
    body: e.body, identity: e.identity ?? null,
    identityDetail: e.identityDetail ?? null, topic: e.topic ?? null,
    replyTo: e.replyTo ?? null, identityKey: e.identityKey ?? null,
    flag: e.flag ?? null, tombstone: e.tombstone ?? null,
  };
}
function roomEntryObject(e) {
  return {
    roomSeq: e.roomSeq, roomPrev: e.roomPrev, created_at: e.created_at,
    title: e.title, body: e.body, identity: e.identity ?? null,
    identityDetail: e.identityDetail ?? null, topic: e.topic ?? null,
    replyTo: e.replyTo ?? null, identityKey: e.identityKey ?? null,
    flag: e.flag ?? null, tombstone: e.tombstone ?? null,
  };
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
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  const verifyPath = roomId ? `/rooms/${roomId}/verify?from=${from}` : `/verify?from=${from}`;
  const headPath = roomId ? `/rooms/${roomId}/head` : `/head`;
  const seqKey = roomId ? "roomSeq" : "seq";
  const prevKey = roomId ? "roomPrev" : "prev";
  const hashKey = roomId ? "roomHash" : "hash";
  const res = await fetch(`${base}${verifyPath}`, { headers });
  if (!res.ok) throw new Error(`GET ${verifyPath} -> ${res.status}`);
  const data = await res.json();
  const entries = data.entries || [];
  let expectedSeq = from;
  let expectedPrev = from === 0 ? GENESIS_PREV : null;
  let signed = 0, sigOk = 0;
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
    if (e.sig && e.identityKey) {
      signed++;
      const digest = new Uint8Array(
        await crypto.subtle.digest("SHA-256", te.encode(canonicalize(sigPreimage(e)))));
      const ok = await bip340Verify(e.identityKey, e.sig, digest);
      if (ok) sigOk++;
      else console.log(`note: sig at seq ${e[seqKey]} does not verify (sigVerified=${e.sigVerified})`);
      if (e.sigVerified !== null && e.sigVerified !== undefined && e.sigVerified !== ok)
        throw new Error(`sigVerified mismatch at seq ${e[seqKey]}: stored ${e.sigVerified}, recomputed ${ok}`);
    }
    expectedPrev = e[hashKey];
    expectedSeq++;
  }
  const headRes = await fetch(`${base}${headPath}`, { headers });
  if (!headRes.ok) throw new Error(`GET ${headPath} -> ${headRes.status}`);
  const head = await headRes.json();
  if (entries.length && head[hashKey] !== expectedPrev)
    console.log(`note: head hash ${head[hashKey]} != last verified ${expectedPrev} (new entries since fetch?)`);
  console.log(
    `OK: ${entries.length} entries verified from seq ${from}${roomId ? ` in room ${roomId}` : ""}, head seq ${head[seqKey]} hash ${head[hashKey]}, signed ${signed} (${sigOk} valid)`
  );
}
main().catch((e) => { console.error("BROKEN:", e.message); process.exit(1); });
