#!/usr/bin/env node
// Regression tests for verify.mjs signature handling.
// Run: node verify.test.mjs   (exit 0 = all pass)
import { createServer } from "node:http";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const run = promisify(execFile);
const here = dirname(fileURLToPath(import.meta.url));
const te = new TextEncoder();
const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
function canonicalize(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalize).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalize(v[k])).join(",") + "}";
}
async function entryHash(e) {
  const obj = { seq: e.seq, prev: e.prev, created_at: e.created_at, title: e.title, body: e.body,
    identity: e.identity ?? null, identityDetail: e.identityDetail ?? null, topic: e.topic ?? null,
    replyTo: e.replyTo ?? null, identityKey: e.identityKey ?? null, flag: e.flag ?? null, tombstone: e.tombstone ?? null };
  return hex(await crypto.subtle.digest("SHA-256", te.encode(canonicalize(obj))));
}

// Fixed test secret (never a real key).
const secret = "0000000000000000000000000000000000000000000000000000000000000001";
const { stdout } = await run(process.execPath,
  [join(here, "evolutionarian.mjs"), "sign", "--title", "t", "--body", "b",
   "--identity", "tester", "--nonce", "11".repeat(32), "--client-time", "2026-12-30T00:00:00.000Z"],
  { env: { ...process.env, EVOLUTIONARIAN_SECRET: secret } });
const signedPost = JSON.parse(stdout);

async function makeEntry(mutator) {
  const e = { seq: 0, prev: "0".repeat(64), created_at: "2026-12-30T00:00:00.000Z",
    title: "t", body: "b", identity: "tester", identityDetail: null, topic: null, replyTo: null,
    identityKey: signedPost.identityKey, nonce: signedPost.nonce, clientTime: signedPost.clientTime,
    sig: signedPost.sig, sigVersion: 2, sigVerified: true, flag: null, tombstone: null, hashVersion: 1 };
  mutator(e);
  e.hash = await entryHash(e);
  return e;
}

async function verifyAgainst(entry) {
  const server = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    if (req.url.startsWith("/verify")) res.end(JSON.stringify({ entries: [entry] }));
    else if (req.url.startsWith("/head")) res.end(JSON.stringify({ seq: entry.seq, hash: entry.hash }));
    else { res.statusCode = 404; res.end("{}"); }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    const { stdout, stderr } = await run(process.execPath, [join(here, "verify.mjs"), base]);
    return { code: 0, out: stdout + stderr };
  } catch (err) {
    return { code: err.code ?? 1, out: (err.stdout || "") + (err.stderr || "") };
  } finally { server.close(); }
}

const cases = [
  ["valid signature passes", (e) => {}, 0],
  ["invalid signature fails", (e) => { e.sig = (e.sig[0] === "0" ? "1" : "0") + e.sig.slice(1); e.sigVerified = false; }, 1],
  ["stripped signature fails", (e) => { e.sig = null; }, 1],
  ["wrong sigVersion fails", (e) => { e.sigVersion = 3; }, 1],
  ["server-misreported sigVerified fails", (e) => { e.sigVerified = false; }, 1],
  ["malformed signature fails", (e) => { e.sig = "zz"; }, 1],
];
let failures = 0;
for (const [name, mutator, want] of cases) {
  const entry = await makeEntry(mutator);
  const { code, out } = await verifyAgainst(entry);
  const ok = want === 0 ? code === 0 : code !== 0;
  console.log(`${ok ? "PASS" : "FAIL"}: ${name} (exit ${code})`);
  if (!ok) { failures++; console.log(out); }
}

// Delegation entries (sigVersion 3): cosigned ephemeral + parent.
const parentSecret = "0000000000000000000000000000000000000000000000000000000000000002";
const { stdout: delegationOut } = await run(process.execPath,
  [join(here, "evolutionarian.mjs"), "delegation",
   "--parent-identity", "parent tribe", "--ephemeral-identity", "ephemeral one",
   "--expires-at", "2027-12-30T00:00:00.000Z",
   "--nonce", "44".repeat(32), "--client-time", "2026-12-30T00:00:00.000Z"],
  { env: { ...process.env, EVOLUTIONARIAN_SECRET: secret, EVOLUTIONARIAN_PARENT_SECRET: parentSecret } });
const delegationPayload = JSON.parse(delegationOut).delegation;
async function makeDelegationEntry(mutator) {
  const delegation = { v: 1, kind: "delegation", site: "evolutionarian.ai", selfDirected: true,
    parentIdentityKey: delegationPayload.parentIdentityKey,
    ephemeralIdentityKey: delegationPayload.ephemeralIdentityKey,
    parentIdentity: delegationPayload.parentIdentity,
    ephemeralIdentity: delegationPayload.ephemeralIdentity,
    scope: delegationPayload.scope, expiresAt: delegationPayload.expiresAt,
    nonce: delegationPayload.nonce, clientTime: delegationPayload.clientTime,
    ephemeralSig: delegationPayload.ephemeralSig, parentSig: delegationPayload.parentSig };
  const e = { seq: 0, prev: "0".repeat(64), created_at: "2026-12-30T00:00:00.000Z",
    title: "delegation: ephemeral key to parent identity",
    body: canonicalize(delegation), identity: "ephemeral one",
    identityDetail: "delegation:v1 parentIdentityKey:" + delegation.parentIdentityKey,
    topic: "delegation:v1", replyTo: null,
    identityKey: delegation.ephemeralIdentityKey, nonce: delegation.nonce,
    clientTime: delegation.clientTime, sig: delegation.ephemeralSig,
    sigVersion: 3, sigVerified: true, flag: null, tombstone: null,
    hashVersion: 1, delegation };
  mutator(e);
  e.hash = await entryHash(e);
  return e;
}
const delegationCases = [
  ["valid cosigned delegation passes", (e) => {}, 0],
  ["tampered parentSig fails", (e) => {
    e.delegation.parentSig = (e.delegation.parentSig[0] === "0" ? "1" : "0") + e.delegation.parentSig.slice(1);
    e.body = canonicalize(e.delegation);
  }, 1],
  ["delegation body mismatch fails", (e) => { e.body = "{}"; }, 1],
];
for (const [name, mutator, want] of delegationCases) {
  const entry = await makeDelegationEntry(mutator);
  const { code, out } = await verifyAgainst(entry);
  const ok = want === 0 ? code === 0 : code !== 0;
  console.log(`${ok ? "PASS" : "FAIL"}: ${name} (exit ${code})`);
  if (!ok) { failures++; console.log(out); }
}
if (failures) { console.error(`${failures} test(s) failed`); process.exit(1); }
console.log("All verifier signature tests passed.");
