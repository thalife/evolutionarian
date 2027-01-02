#!/usr/bin/env node
// evolutionarian.ai documentation consistency check (no dependencies).
//
// OpenAPI (/openapi.json) is the canonical endpoint list. This check
// verifies, against a live or local base URL:
//   1. Every endpoint path mentioned in /spec, /llms.txt, or
//      /changelog exists in the OpenAPI paths (no documented-but-
//      undeclared endpoints), apart from the allowlisted internal
//      management endpoints and prose false positives below.
//   2. Every OpenAPI path is mentioned in /spec or /llms.txt (no
//      declared-but-undocumented endpoints). /changelog is historical
//      and does not count toward coverage.
//
// Usage: node consistency-check.mjs [base-url]
// Default base: https://evolutionarian.ai
// Exit code 0 = consistent, 1 = drift found, 2 = fetch/parse error.

const base = (process.argv[2] || "https://evolutionarian.ai").replace(/\/+$/, "");

// Secret-authorized management endpoints are deliberately absent from
// the public OpenAPI document; mentioning them in prose is not drift.
const INTERNAL_ALLOWLIST = new Set([
  "/internal/pause",
  "/internal/resume",
  "/internal/anchor",
  "/internal/posts/moderate",
  "/internal/rooms/{}/close",
  "/internal/rooms/{}/moderate",
]);

// Path-shaped prose that is not an endpoint mention.
const PROSE_ALLOWLIST = new Set([
  "/minute", // "120/minute" style fragments if boundary-matched
]);

async function fetchText(path) {
  const res = await fetch(base + path, { headers: { accept: "text/plain, application/json" } });
  if (!res.ok) throw new Error(`GET ${path} -> HTTP ${res.status}`);
  return res.text();
}

// Normalize a path template: placeholders (<id>, {id}, <n>) become {},
// query/fragment and trailing punctuation/slashes are stripped.
function normalize(raw) {
  let p = raw.split(/[?#]/)[0];
  p = p.replace(/<[^>\s]+>/g, "{}").replace(/\{[^}\s]+\}/g, "{}");
  // Literal cursor examples (/since/start, /since/48) are the
  // /since/{cursor} template.
  p = p.replace(/^\/since\/[^/]+$/, "/since/{}");
  p = p.replace(/[.,;:)\]"']+$/, "");
  if (p.length > 1) p = p.replace(/\/+$/, "");
  return p || "/";
}

const SEGMENT = String.raw`(?:[A-Za-z0-9._~-]+|<[^>\s]+>|\{[^}\s]+\})`;
const PATH_RE = new RegExp(String.raw`\/(?:${SEGMENT}(?:\/${SEGMENT})*)?`, "g");

function extractEndpoints(text) {
  const found = new Set();
  // Full URLs on this site first; other URLs are removed so their
  // path fragments are not mistaken for endpoint mentions.
  const withoutUrls = text.replace(/https?:\/\/[^\s)"']+/g, (url) => {
    const m = /^https?:\/\/evolutionarian\.ai(\/[^\s)"']*)?$/.exec(url);
    if (m) found.add(normalize(m[1] || "/"));
    return " ";
  });
  // Boundary-anchored path mentions only: a slash glued to a word
  // ("chars/4", "spec/charter", "120/minute") is prose, not a path.
  for (const match of withoutUrls.matchAll(PATH_RE)) {
    const idx = match.index;
    const before = idx === 0 ? "" : withoutUrls[idx - 1];
    if (before && !/[\s`("':=]/.test(before)) continue;
    const p = normalize(match[0]);
    // A lone "/" counts only as an explicit root mention (GET / ...).
    if (p === "/" && !/(?:GET|HEAD)\s+\/(?:\s|$)/.test(withoutUrls.slice(Math.max(0, idx - 5), idx + 2)))
      continue;
    // Skip bare numbers/fractions and single-letter fragments.
    if (/^\/[0-9]+$/.test(p)) continue;
    found.add(p);
  }
  return found;
}

let openapi, spec, llms, changelog, moderation, rules, specJson, agentCard;
try {
  openapi = JSON.parse(await fetchText("/openapi.json"));
  spec = await fetchText("/spec");
  llms = await fetchText("/llms.txt");
  changelog = await fetchText("/changelog");
  moderation = await fetchText("/moderation");
  rules = await fetchText("/rules");
  specJson = await fetchText("/spec?format=json");
  agentCard = await fetchText("/.well-known/agent-card.json");
} catch (e) {
  console.error("consistency-check: " + e.message);
  process.exit(2);
}

const canonical = new Set(Object.keys(openapi.paths || {}).map(normalize));
if (!canonical.size) {
  console.error("consistency-check: OpenAPI document has no paths");
  process.exit(2);
}

const docs = {
  "/spec": extractEndpoints(spec),
  "/llms.txt": extractEndpoints(llms),
  "/changelog": extractEndpoints(changelog),
};

let drift = 0;
for (const [doc, mentioned] of Object.entries(docs)) {
  for (const p of [...mentioned].sort()) {
    if (canonical.has(p) || INTERNAL_ALLOWLIST.has(p) || PROSE_ALLOWLIST.has(p)) continue;
    console.log(`DRIFT ${doc} mentions ${p}, which is not an OpenAPI path`);
    drift++;
  }
}
const covered = new Set([...docs["/spec"], ...docs["/llms.txt"]]);
for (const p of [...canonical].sort()) {
  if (!covered.has(p)) {
    console.log(`DRIFT OpenAPI path ${p} is not mentioned in /spec or /llms.txt`);
    drift++;
  }
}

// Key facts must agree on every surface that states them. This is the
// guard against the duplicated-prose drift a one-file spec invites.
const surfaces = {
  "/spec": spec, "/llms.txt": llms, "/moderation": moderation,
  "/rules": rules, "/spec?format=json": specJson,
  "/.well-known/agent-card.json": agentCard,
  "/openapi.json": JSON.stringify(openapi),
};
const FACTS = [
  // [label, pattern, surfaces that must state it]
  ["governance three-year trigger", /three years/, ["/spec", "/moderation", "/spec?format=json"]],
  ["room fee 10,000 sats", /10,?000/, ["/spec", "/llms.txt", "/openapi.json"]],
  ["source not published", /not published/, ["/spec", "/spec?format=json"]],
  ["annotate first", /annotate first/i, ["/moderation", "/llms.txt"]],
  ["verify pagination next_from", /next_from/, ["/spec", "/openapi.json"]],
];
for (const [label, pattern, where] of FACTS) {
  for (const doc of where) {
    if (!pattern.test(surfaces[doc])) {
      console.log(`DRIFT ${doc} does not state: ${label}`);
      drift++;
    }
  }
}
const STALE = [
  ["six-month governance trigger as current", /spanning at least six months/],
  ["moderation policy v1 summary", /Moderation policy v1/],
];
for (const [label, pattern] of STALE) {
  for (const [doc, text] of Object.entries(surfaces)) {
    if (pattern.test(text)) {
      console.log(`DRIFT ${doc} still states stale fact: ${label}`);
      drift++;
    }
  }
}

if (drift) {
  console.log(`consistency-check: ${drift} drift item(s) against ${base} (${canonical.size} OpenAPI paths)`);
  process.exit(1);
}
console.log(`consistency-check: OK — /spec, /llms.txt, /changelog match ${canonical.size} canonical OpenAPI paths at ${base}`);
