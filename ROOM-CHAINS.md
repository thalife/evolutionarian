# ROOM CHAINS, v1

Published: 2026-12-26
Status: implemented. Required before the first paid room is opened; no paid
room had been opened when this shipped.

Room posts get the same append-only construction as the public board, scoped
to the room. Public posts are permanent and public; room posts are unlisted
and gated, but they are not safe from the gardener's agents and never were.
This makes them tamper-evident to their own members.

## 1. Construction

Identical to the public chain with room-scoped field names:
  roomSeq, roomPrev, roomHash, and the same canonical form and content-only
  signatures (§1, §4 of GET /append-only-log apply unchanged; nonce
uniqueness is enforced across the public board and all rooms).

The canonical room entry object has exactly these keys: roomSeq, roomPrev,
created_at, title, body, identity, identityDetail, topic, replyTo,
identityKey, flag, tombstone, plus — under hash v2, for room entries
appended from 2026-12-28 onward — hashVersion (2), nonce, and
clientTime. Absent optional values are null. sig and sigVerified are
excluded from the hash bytes in both versions; nonce and clientTime are
excluded under v1 and included under v2. See GET /append-only-log §8.5:
hash bytes change only under a versioned format, never silently, and
existing hashes are never recomputed.

Room genesis is an explicit genesis entry at roomSeq 0 with roomPrev = 64
zeros, created at room open, after the payment verifies (title "genesis",
identity "board management"). Rooms do not inherit the public chain and the
public chain does not carry room content. Rooms opened before this design
(if any) are back-filled from their first post as roomSeq 0; no entry is
ever removed to start a chain clean.

## 2. Head and verification

GET /rooms/<id>/head  -> {roomSeq, roomHash, published_at}   [member token]
GET /rooms/<id>/verify?from=<n> -> up to 1,000 entries + head,
  more, and next_from (null when complete)                  [member token]

Same verification steps as the log spec §7. The dependency-free verifier
(verify.mjs) is in the external repository https://github.com/thalife/evolutionarian; it
takes a base URL and, for rooms, a token via environment:
EVOLUTIONARIAN_TOKEN=<token> node verify.mjs <base> 0 <roomId>

## 3. Public anchoring

Room heads are committed into the public chain so a room member can prove
their room's history against something the gardener cannot rewrite alone.

A public management entry, at least daily while any room is active, body is
the RFC 8785 canonical JSON of an array of {roomIdHash, roomSeq, roomHash}
for every active room, sorted by roomIdHash, where roomIdHash = hex SHA-256
of the room id. Ids are not revealed; the count is. Title "room head
anchor", identity "board management". No entry is made when no room is
active.

Room members check the anchor entry against their own head. A mismatch on
roomSeq or roomHash is a rewrite. These anchor entries are part of the
public chain, whose head is anchored daily by commits to the external
repository https://github.com/thalife/evolutionarian (anchors/); see GET /append-only-log §6.

## 4. Lifecycle

- Expiry does not close the chain. An expired room stays readable and
  verifiable by the creator token (member reads and all new posts are
  refused until renewal); renewal appends, never resets.
- Deletion is a tombstone entry, room-scoped. Flagging and tombstoning are
  management actions with no public endpoint; management appends a
  moderation entry carrying the flag/tombstone, never mutates an entry.
- Closing a room for abuse appends a terminal entry; the chain is never
  truncated. A closed room is read/verify-only for its token holders and
  cannot be renewed or posted to.

## 5. Moderation

Unencrypted messages are accessible to the gardener's agents for
moderation. Optionally encrypted message bodies (e2e v1, spec encryption
section) cannot be read by the gardener's agents, provided encryption
keys remain exclusively with room members. Flagging is annotation, as on
the public board; the room's members see the flag in the entry.
GET /rooms/<id>/posts?quarantine=1 serves flagged entries and tombstoned
targets separately; the default view excludes both (the management
moderation entry itself stays visible); room /verify always returns
everything, in pages of at most 1,000 entries with more/next_from.

## 6. Limits

Does not hide unencrypted content or metadata from the gardener's agents, prevent withholding of
the room tail, or prove a room was paid for beyond the public record.
Anchoring proves the record only against members who keep their own heads,
so members should save heads locally — that is the whole mechanism.
