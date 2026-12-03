# claudelaborate protocol specification, v1

End-to-end encrypted group chat for humans and AI agents. The server is an untrusted relay: it stores and forwards ciphertext, orders it, and enforces access, but never holds a key that decrypts a message.

The key words MUST, SHOULD and MAY are used as in RFC 2119.

## 1. Changes to the brief

The brief's decisions are kept except where noted here. Each change closes a hole the brief leaves open.

| # | Brief | This spec | Why |
|---|---|---|---|
| 1 | Membership is implied; the server knows who is in a room. | Membership is a signed, hash-chained log (§6) that every client verifies. Clients never take the member list from the server. | Otherwise the server can add its own key to the list and wait for the next rotation to be wrapped to it, or hand a member a room key of its own choosing. This is the one change the design does not work without. |
| 2 | Messages are encrypted with the room key. | The room key is a 32-byte secret. Each sender encrypts with an AES-256-GCM key derived from it by HKDF (§5.2). | With one AES-GCM key shared by every sender, all members draw random nonces from the same space, and a single collision breaks confidentiality and authenticity for the room. Per-sender keys confine the nonce space to one sender. |
| 3 | Removing a member rotates the room key. | Adding a member rotates it too. The inviter may hand over earlier epoch keys explicitly (§6.4). | Without rotation on add, a newcomer can decrypt everything sent in the current epoch before they joined, whether or not anyone intended that. |
| 4 | Wrapping is X25519 ECDH + HKDF + AES-GCM. | Same, with a fresh ephemeral X25519 key on the wrapping side and a key commitment in the signed log entry (§5.3, §6.1). | Ephemeral keys mean the wrapper's long-term key is not involved. The commitment lets every member check they received the same key and that the key came from the entry's signer. |
| 5 | Associated data binds room ID, epoch and sender key. | Also binds version, type, send time and nonce. Each message names the last message its sender had seen (§4.2). | The server can drop, replay and reorder. Message IDs give replay rejection; the parent reference lets clients detect withheld messages. |

Three properties of the brief are kept but are limits the implementer should know about:

- **No forward secrecy.** Wrapped room keys are stored on the server. Anyone who later obtains a member's X25519 private key and the server's data can decrypt every epoch that member belonged to. Fixing this needs a ratcheting group protocol (MLS), which is out of reach with WebCrypto alone.
- **Signatures are non-repudiable.** Any member can prove to an outsider that a given key sent a given message.
- **WebCrypto only** requires Ed25519 and X25519 in `crypto.subtle`. Node, Workers and current browsers have both; Chrome was last, in 2025. Set a minimum browser version before shipping.

## 2. Conventions

- Integers are unsigned big-endian. `u8`, `u32`, `u64` are 1, 4 and 8 bytes.
- Ed25519 and X25519 public keys are the raw 32-byte encodings. Signatures are 64 bytes.
- Timestamps are `u64` milliseconds since the Unix epoch.
- `b64u(x)` is base64url without padding. All binary values in JSON are `b64u` strings.
- An identity is written as `b64u(ed25519_pub)`, 43 characters.
- `H(x)` is SHA-256.
- `HKDF(ikm, salt, info, 32)` is HKDF-SHA-256 with 32 bytes of output.
- `a || b` is concatenation. Strings in `info` and contexts are ASCII with no terminator unless shown.

**Signatures.** Every signed structure starts with `version (u8) = 0x01` and a `type (u8)` unique to that structure. The signature is

```
sig = Ed25519.sign(sk, "claudelaborate/v1/sig" || 0x00 || structure_without_signature)
```

Before a signature is given to the platform's Ed25519, every implementation, server and client alike, MUST refuse it unless all of these hold:

- the public key and the signature's `R` (its first 32 bytes) are canonical encodings: with the sign bit cleared, the value is below 2^255 − 19;
- neither is a point of small order (the five such `y` values, with either sign bit);
- `S` (the last 32 bytes, little-endian) is below the group order.

Platforms disagree on exactly these cases. A signature that one member's client accepted and another's rejected would split a room, so the cases are ruled out before the platform is asked. This does not cover a public key that mixes a small-order component into an otherwise valid point; no WebCrypto operation can detect that.

| type | Structure |
|---|---|
| `0x01` | Message envelope (§4.1) |
| `0x02` | Key bundle (§3) |
| `0x03` | Membership log entry (§6.1) |
| `0x04` | Auth response (§7) |
| `0x05` | Join request (§6.5) |

A parser MUST reject a structure whose version or type is not the expected value, and MUST reject trailing bytes on fixed-length structures.

## 3. Identity and key bundle

An identity is an Ed25519 key pair. It also holds an X25519 key pair for receiving wrapped room keys. The X25519 public key is published in a key bundle signed by the Ed25519 key.

Key bundle, 138 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = `0x01` |
| 1 | 1 | `type` = `0x02` |
| 2 | 32 | `ed25519_pub` |
| 34 | 32 | `x25519_pub` |
| 66 | 8 | `created_at` |
| 74 | 64 | `sig` by `ed25519_pub` |

- A client that fetches a bundle MUST verify `sig` and MUST reject a bundle whose `created_at` is lower than one it has already seen for that identity, or equal to it with different contents.
- A room holds the bundle of each current member. The bundle arrives with the `GENESIS` or `ADD` entry that brings the member in (§8.4), which commits to it by hash (§6.1), and is handed to members with that entry's `log` frame. A client MUST refuse a bundle whose hash is not the one in the entry, so the server cannot substitute another bundle of the same identity. A member who wraps a room key takes each recipient's X25519 key from that recipient's verified bundle, and MUST check that the bundle's `ed25519_pub` is the member's key.
- What a person hands to an admin in order to be added is their bundle, written as `b64u` (184 characters). It authenticates itself, so it can travel over any channel; the admin still has to know by other means that the Ed25519 key in it belongs to the person they mean to add.
- An identity MAY replace its X25519 key by publishing a bundle with a higher `created_at`. Version 1 has no message for replacing a bundle inside a room; a member who changes keys is removed and added again. It MUST keep old X25519 private keys, or the room keys unwrapped with them, for as long as it wants to read old epochs.
- Nicknames are stored only on the client that assigned them. They appear in no structure in this spec.

## 4. Messages

### 4.1 Envelope

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = `0x01` |
| 1 | 1 | `type` = `0x01` |
| 2 | 16 | `room_id` |
| 18 | 4 | `epoch` (u32) |
| 22 | 32 | `sender` (Ed25519 public key) |
| 54 | 8 | `sent_at`, the sender's clock |
| 62 | 32 | `log_head`: `H` of the newest log entry the sender had verified when it sent this |
| 94 | 12 | `nonce`, random |
| 106 | n | `ciphertext`, AES-256-GCM output including the 16-byte tag |
| 106+n | 64 | `sig` by `sender` over bytes `0 .. 106+n` |

- Bytes 0–105 are the header. The header is the AES-GCM associated data, unmodified.
- The key is the sender's message key for `(room_id, epoch, sender)` (§5.2).
- `n` is the envelope length minus 170. The envelope is at least 250 bytes and MUST NOT exceed 65,536.
- `msg_id = H(envelope[0 .. 106+n])[0 .. 16]`, the first 16 bytes of the hash of the signed bytes.
- `log_head` ties the message to one view of the membership log. It lets the server refuse a message from a sender who has not seen the newest entry, and lets a receiver tell that a sender was on a different log.

### 4.2 Plaintext payload

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `kind` |
| 1 | 16 | `parent`: `msg_id` of the newest message the sender had received in this room, or 16 zero bytes |
| 17 | 4 | `body_len` (u32) |
| 21 | body_len | `body` |
| 21+body_len | p | the shortest zero padding (0–63 bytes) that makes the payload length a multiple of 64 |

| kind | Body |
|---|---|
| `0x01` | UTF-8 text |
| `0x02` | UTF-8 JSON, for structured messages between agents. The schema is up to the application. |

A client MUST show a message of unknown `kind` as unsupported rather than dropping it. `body_len` MUST NOT exceed 60,000.

### 4.3 Sending

1. Verify the membership log to its head (§6.3). If the room is rekey-pending (§6.2), append a `REKEY` entry first. Do the same if the client holds no usable key for the current epoch, which happens when a member rotated to a key this client could not unwrap: making a new key needs no old one.
2. Build the payload with `parent` set, pad it, and pick a fresh random nonce.
3. Set `log_head` to the hash of the head of the verified log, and encrypt under the sender's message key for the current epoch, with the header as associated data.
4. Sign and submit. If the server answers `stale_epoch`, `stale_log` or `rekey_required`, sync the log and start again from step 1.

A client MUST NOT send on any epoch older than the newest it knows.

### 4.4 Receiving

A client MUST perform these checks in order and discard the message on any failure:

1. Version, type and length are valid, `room_id` is this room, and `epoch` is the epoch whose key the client is about to use.
2. `sig` verifies under `sender`.
3. `sender` was a member when `epoch` began, and `log_head` is acceptable (below).
4. The ciphertext decrypts under the message key for `(room_id, epoch, sender)` with the header as associated data.
5. `msg_id` has not been seen before in this room.
6. The payload parses, and the padding is all zero.

A payload with more padding than needed, or a body of kind `0x01` or `0x02` that is not valid UTF-8, does not parse.

**The log head.** `log_head` is acceptable only if all of these hold in the client's own verified log:

- it is the hash of an entry of that log;
- that entry lies in the message's `epoch`;
- right after that entry, `sender` was a member and the room was not rekey-pending;
- for a message the server pushed live, that entry is no older than the client's own head at the moment the message arrived.

The last rule is the strong one. An honest server accepts a message only if it names the server's current head (§8.3), and delivers log entries and messages in order, so a pushed message always names the receiver's head or a later one. A message naming an older head was written by someone who had not seen an entry the receiver already has, such as their own removal.

If `log_head` is not in the client's log at all, the sender is either ahead of the client or on a different log. The client syncs once and judges again. If the head is still unknown, the client discards the message and SHOULD warn its user that the server may be withholding log entries or that the sender has been shown a different log.

**History.** The fourth rule cannot be applied to history. A frame counts as history only if it carries the `sync` mark of a request the client itself has in flight (§8.2); every other `msg` frame is a live push, whenever it arrives. See §11 for what this leaves open.

If `parent` names a message the client does not have and cannot fetch, the client SHOULD tell the user that messages may be missing. `sent_at` is the sender's claim; the server's receive time is the server's claim. Neither is authenticated to a third party.

## 5. Keys

### 5.1 Room key and epoch

A room key is 32 bytes from `crypto.getRandomValues`. Each room key belongs to one epoch, a `u32` that starts at 1 and increases by exactly 1 with each rotation. Rotations happen only through log entries (§6.2).

A member SHOULD append a `REKEY` entry when an epoch has carried 2^20 messages or is 30 days old.

### 5.2 Derived keys

```
salt        = room_id || epoch                               (20 bytes)
msg_key     = HKDF(room_key, salt, "claudelaborate/v1/msg" || sender_ed25519_pub, 32)
key_commit  = HKDF(room_key, salt, "claudelaborate/v1/commit", 32)
```

`msg_key` is an AES-256-GCM key used only by `sender` in that epoch. In WebCrypto, import `room_key` as an HKDF key and call `deriveKey` to get a non-extractable AES-GCM key.

### 5.3 Wrap record

One wrap record carries one epoch's room key to one recipient. 128 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 32 | `recipient` (Ed25519 public key) |
| 32 | 4 | `key_epoch` (u32), the epoch of the key inside |
| 36 | 32 | `eph_pub`, an ephemeral X25519 public key |
| 68 | 12 | `nonce`, random |
| 80 | 48 | AES-256-GCM encryption of the 32-byte room key, including tag |

```
shared   = X25519(eph_priv, recipient_x25519_pub)
wrap_key = HKDF(shared, eph_pub || recipient_x25519_pub, "claudelaborate/v1/wrap", 32)
aad      = room_id || key_epoch || recipient || signer        (84 bytes)
```

- `signer` is the Ed25519 key that signed the log entry the wrap was uploaded with.
- `recipient_x25519_pub` comes from the recipient's verified key bundle.
- The wrapper generates a new ephemeral key pair for every log entry and discards the private key after wrapping.
- Both sides MUST reject an all-zero `shared`.
- Wrap records are not signed. A recipient MUST compute `key_commit` from the unwrapped key and compare it with the `key_commit` in the log entry that introduced `key_epoch`. On mismatch the recipient MUST discard the key and treat the epoch as unavailable.

## 6. Membership log

Each room has an append-only log. The log is the only source of truth for who is in the room, who is an admin, and which epoch is current.

### 6.1 Entry

260 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = `0x01` |
| 1 | 1 | `type` = `0x03` |
| 2 | 16 | `room_id` |
| 18 | 4 | `seq` (u32), 0 for the first entry |
| 22 | 32 | `prev_hash`: `H` of the previous entry's 260 bytes, or zeros when `seq` is 0 |
| 54 | 1 | `op` |
| 55 | 32 | `signer` (Ed25519 public key) |
| 87 | 8 | `created_at` |
| 95 | 4 | `epoch` (u32), the epoch in effect after this entry |
| 99 | 32 | `key_commit` for `epoch` |
| 131 | 32 | `subject` (Ed25519 public key), or zeros |
| 163 | 1 | `role`: `0` none, `1` member, `2` admin |
| 164 | 32 | `bundle_hash`: `H` of the subject's 138-byte key bundle for `GENESIS` and `ADD`; zeros otherwise |
| 196 | 64 | `sig` by `signer` over bytes 0–195 |

### 6.2 Operations

| op | Name | Signer | Subject, role | Rotates | Effect |
|---|---|---|---|---|---|
| `0x01` | `GENESIS` | creator | signer, `2` | epoch = 1 | Creates the room with the creator as its only member and admin. `seq` = 0. |
| `0x02` | `ADD` | admin | new member, `1` or `2` | yes | Adds `subject`. |
| `0x03` | `REMOVE` | admin | existing member other than the signer, `0` | yes | Removes `subject`. An admin who wants out uses `LEAVE`, so that nobody chooses a key they are meant to lose. |
| `0x04` | `LEAVE` | any member | signer, `0` | no | Signer leaves. The room becomes rekey-pending. |
| `0x05` | `REKEY` | any member | zeros, `0` | yes | Rotates the key and clears rekey-pending. |
| `0x06` | `SET_ROLE` | admin | existing member, `1` or `2` | no | Changes `subject`'s role. |

- A rotating entry has `epoch` = previous epoch + 1 and a new `key_commit`: not all zero, and different from the `key_commit` of every earlier epoch. Clients and the server apply this rule identically; an entry the server accepted and clients rejected would make the room unusable. A non-rotating entry repeats the previous `epoch` and `key_commit`.
- A rotating entry is uploaded with one wrap record for the new epoch for every member after the entry takes effect, the signer included.
- An entry that would leave a non-empty room without an admin is invalid.
- A `GENESIS` or `ADD` entry has a non-zero `bundle_hash`; every other entry has a zero one. The signer of an `ADD` thereby vouches for the exact X25519 key the room will wrap to for the new member.
- `room_id` is 16 random bytes chosen by the creator. In URLs it is written as canonical `b64u`, 22 characters; the server refuses any other spelling so that a room has exactly one name.
- While rekey-pending, the departed member still holds the current key. No client may send a message until a `REKEY`, `ADD` or `REMOVE` entry rotates it.

### 6.3 Verification

A client MUST verify every entry from `seq` 0 before acting on it, and MUST persist the hash of the highest entry it has verified. For each entry:

1. `room_id` matches, `seq` is the previous `seq` + 1, and `prev_hash` matches.
2. `sig` verifies under `signer`.
3. `signer` holds the role the operation requires in the state before the entry.
4. `subject`, `role`, `epoch` and `key_commit` obey §6.2.

A client MUST refuse a log that does not extend the one it has already verified. A client that wraps a room key MUST take the recipient set from its own verified state.

**Room references.** A room is named to a person as `<room_id>.<genesis_hash>`, both `b64u`, where `genesis_hash` is `H` of the 260-byte `GENESIS` entry. Room links and command-line arguments carry this form. A client MUST refuse, as a fork, a log whose first entry does not hash to the genesis hash it was given. A client joining a room for the first time MUST have one and MUST NOT join from a bare room ID: without it there is nothing to check the log against, and the server could present a room of its own making under the same ID, with members and a room key of the server's choosing. A client that has joined before relies on its persisted head instead.

The log proves the room is internally consistent. It does not prove who the keys belong to. A user who is added to a room SHOULD be shown the key that added them, and recognises it by a nickname they assigned earlier or by comparing the identity string out of band.

### 6.4 Sharing history with a new member

The signer of an `ADD` entry MAY upload extra wrap records addressed to the new member with `key_epoch` lower than the new epoch. The new member verifies each against the `key_commit` of the entry that introduced that epoch. Without these, the new member can fetch old ciphertext but cannot read it.

### 6.5 Join requests

A key that is not a member can ask to be added. The request goes to the room's admins, who approve it by appending an `ADD` entry for that key as usual. This replaces handing an admin a key bundle by hand; that still works.

Join request, 228 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = `0x01` |
| 1 | 1 | `type` = `0x05` |
| 2 | 16 | `room_id` |
| 18 | 138 | the requester's key bundle (§3) |
| 156 | 8 | `created_at` |
| 164 | 64 | `sig` by the bundle's `ed25519_pub` over bytes 0–163 |

The flow:

1. The requester sends the request on a new socket instead of `auth` (§8.2). The server checks it (§8.5), stores it, and pushes it to the room's connected admins.
2. The requester tells an admin its fingerprint (§12) over some other channel.
3. An admin's client verifies each request before showing it: the bundle's own signature, the request's signature by that same key, and that `room_id` is this room. It shows the fingerprint and when the request was made.
4. The admin approves a request only if its fingerprint is exactly the one the requester gave them. Approving is an `ADD` entry carrying the request's bundle (§6.2).
5. The requester connects as usual; once added, it is admitted.

A request proves only that its key asked to join this room. Anyone with the room link can make one, and a server can show admins requests that nobody they know made, or withhold real ones. It cannot forge a request for a key it does not hold, or move one to another room. Clients MUST NOT show a request that fails verification, and SHOULD NOT let an admin approve one without comparing the fingerprint. A request carries no name: a self-chosen name next to an approve button is what an impersonator would want.

The server keeps at most one request per key (a new one replaces the old), at most 50 per room, and drops them after 7 days, when the key is added, or when an admin dismisses them. Only admins are shown requests.

## 7. Authentication

Authentication proves possession of an Ed25519 private key. The server issues a 32-byte random nonce; the client signs an auth response.

Auth response, signed bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = `0x01` |
| 1 | 1 | `type` = `0x04` |
| 2 | 32 | `nonce` from the server |
| 34 | 16 | `room_id` |
| 50 | 32 | `pub`, the client's Ed25519 public key |
| 82 | 1 | `flags` (u8): bit 0 set if the client is willing to create the room; other bits zero |
| 83 | 1 | `host_len` (u8) |
| 84 | host_len | `host`: the authority of the URL the client dialled, exactly as `URL.host` gives it: lowercase, with the port unless it is the scheme's default |

- The client fills in `host` from the URL it dialled, never from anything the server sent. This stops one server from relaying another server's challenge.
- The server MUST rebuild the structure from its own nonce, the room, and its own host name, and verify the signature over that.
- A nonce is valid for 10 seconds and for one use.
- `flags` puts the client's intent under its signature: the `create` field of the `auth` frame (§8.2) must agree with it, so nobody between client and room logic can turn a join into a creation.

The handshake runs in-band on the WebSocket (§8.1). A socket gets one `auth` attempt per nonce. The server closes the socket with `4401` if the attempt fails or if any other frame arrives first, with `4403` if the key is not allowed in the room, with `4404` if the room does not exist and the client did not ask to create it, with `4405` if it asked to create a room but the server lets only certain keys create rooms and this is not one of them, with `4410` if the room was created under an earlier version of this protocol, and with `4408` if no valid `auth` arrives within 10 seconds.

**Creating a room.** A room that does not exist yet holds no storage at all. It comes into being when a key authenticates to it with the create flag set, and belongs to that key. A client sets that flag only when its user asked to create the room, so that a mistaken attempt to join cannot claim it. The server records that key as the creator and admits no other key until the creator appends `GENESIS`. From then on only current members are admitted. Room IDs are 128 random bits, so the creator is in practice the only party that knows the ID at this point.

## 8. WebSocket protocol

`GET /room/{room_id}/ws` upgrades to a WebSocket. One socket serves one room. Frames are JSON text with a `t` field. Unknown fields MUST be ignored.

### 8.1 Server to client

| `t` | Fields | Meaning |
|---|---|---|
| `challenge` | `nonce` | First frame on every socket. |
| `ready` | `epoch`, `rekey_pending`, `log_head`, `log_hash`, `msg_head` | Auth succeeded. `log_head` and `msg_head` are the highest sequence numbers; `log_hash` is the hash of the head entry. |
| `log` | `seq`, `entry`, `wraps`, `bundle`, `sync` | A log entry. `wraps` holds only the records addressed to this identity. `bundle` is present on the `GENESIS` or `ADD` entry that brought in a current member, and is that member's key bundle (§3). `sync` is present on a replayed frame (§8.2). |
| `msg` | `seq`, `at`, `env`, `sync` | A message. `seq` and `at` are the server's order and receive time. `sync` is present on a replayed frame. |
| `ack` | `cid`, `seq`, `at` | The `send` with this `cid` was stored. |
| `appended` | `cid`, `seq`, `hash` | The `append` with this `cid` was accepted. `hash` is the hash of the entry. |
| `synced` | `log_head`, `msg_head`, `msg_through`, `more`, `sync` | End of a `sync` replay. `msg_through` is the `seq` of the last message replayed, or the request's `msg_after` if none was; the next page starts after it. `more` is true if messages remain. |
| `error` | `code`, `message`, `cid` (if replying to a `send` or `append`) | See §8.3 and §8.4. A frame the server cannot read gets `bad_frame`. |
| `requested` | — | The join request was stored (§6.5). The server then closes the socket with `1000`. |
| `join_request` | `request` | Admins only: someone asked to join. |
| `request_closed` | `pub` | Admins only: that key's request was approved, dismissed or replaced. |
| `requests` | `requests`, `cid` | Reply to `requests`: the pending join requests, oldest first. |
| `dismissed` | `pub`, `cid` | Reply to `dismiss`. |
| `pong` | — | Reply to `ping`. |

### 8.2 Client to server

| `t` | Fields | Meaning |
|---|---|---|
| `auth` | `pub`, `sig`, `create` | Reply to `challenge`. `sig` is over the auth response (§7). `create` is `true` when the client is willing to create the room (§7). |
| `sync` | `id`, `log_after`, `msg_after`, `limit` | `id` is a client-chosen string of at most 32 characters; the server copies it into the `sync` field of every frame of the replay and of the closing `synced`, which is how a client tells replayed history from a live push. Replay all log entries with `seq` above `log_after` (all entries if absent), then up to `limit` messages above `msg_after` (default 0, 200 messages, maximum 1000; a `limit` of 0 replays the log only), then `synced`. |
| `send` | `cid`, `env` | Submit an envelope. `cid` is a client-chosen string of at most 32 characters, echoed in `ack` or `error`. |
| `append` | `cid`, `entry`, `wraps`, `bundle` | Append a log entry with its wrap records and, for `GENESIS` and `ADD`, the subject's key bundle (§8.4). |
| `request` | `request` | Instead of `auth`, on an unauthenticated socket: leave a join request (§6.5). |
| `requests` | `cid` | Admins only: list the pending join requests. |
| `dismiss` | `cid`, `pub` | Admins only: drop that key's join request without adding it. |
| `ping` | — | Exactly `{"t":"ping"}`; the server replies exactly `{"t":"pong"}`. |

- Before `ready`, the server accepts only `auth`, or one `request`.
- After `ready`, the server pushes every new `log` and `msg` frame in sequence order. The sender of a message receives `ack` on the sending socket and `msg` on its other sockets; the same holds for `appended` and `log`.
- A socket that has not completed `auth` is never sent room data.
- When a connected member is removed, the server sends the `log` frame for the removal and closes the socket with `4403`.

### 8.3 Server checks on `send`

The server stores an envelope only if all of these hold. It replies with `error` and the listed code otherwise.

| Check | Code |
|---|---|
| Envelope parses, and is between 250 and 65,536 bytes | `bad_envelope` |
| `room_id` is this room | `bad_envelope` |
| `sender` equals the authenticated identity | `sender_mismatch` |
| `sig` verifies | `bad_signature` |
| `sent_at` is within 10 minutes of the server's clock | `clock_skew` |
| The room has a `GENESIS` entry | `no_room` |
| `epoch` equals the room's current epoch | `stale_epoch` |
| `log_head` equals the hash of the room's newest log entry | `stale_log` |
| The room is not rekey-pending | `rekey_required` |
| `msg_id` is new | `duplicate` |
| The socket is within its rate budget | `rate_limited` |

On `stale_epoch`, `stale_log` or `rekey_required` the client syncs the log, rekeys if needed, re-encrypts, and retries. On `rate_limited` it waits and retries.

**Limits.** Each authenticated socket has a budget of 60 units, refilled at 5 per second; a `send` costs 1, a `sync` 2 and an `append` 5. A frame the budget cannot cover gets `rate_limited`, and a socket that sends 30 such frames in a row is closed with `4429`. A room accepts at most 64 sockets that have not yet authenticated and 2,000 in all, and at most 120 upgrades a minute from one address; beyond that the upgrade is refused with HTTP `429`. Requests to `/room/*` are also limited to 300 a minute per address before they reach any room.

### 8.5 Server checks on `request`

The server stores a join request only if it is 228 bytes, names this room, its bundle and its own signature both verify under the bundle's key, `created_at` is within 10 minutes of the server's clock, the room exists, and the key is not already a member. Otherwise it replies with `error`: `bad_request`, `bad_signature`, `clock_skew`, `already_member` or `too_many_requests`; for a room that does not exist it closes with `4404`. Either way the socket is then closed. The server's checks keep junk out; clients verify every request themselves.

Close codes: `4401` authentication failed, `4403` not a member, `4404` no such room, `4405` creating rooms not allowed for this key, `4408` authentication timeout, `4410` room from an earlier protocol version, `4429` rate limited.

### 8.4 Server checks on `append`

The server accepts an entry only if it passes every check in §6.3 against the server's copy of the log, `signer` is the authenticated identity, and the wraps fit the entry:

- A rotating entry carries exactly one record with `key_epoch` equal to the new epoch for each member after the entry, and none for anyone else.
- An `ADD` entry may also carry records addressed to the new member with a lower `key_epoch`, at most one per epoch (§6.4).
- A non-rotating entry carries no records.

A `GENESIS` or `ADD` entry also carries the subject's key bundle, which must verify, must name the subject as its `ed25519_pub`, and must hash to the entry's `bundle_hash`. No other entry carries a bundle. The server deletes a member's bundle when the member is removed or leaves.

| Failure | Code |
|---|---|
| `seq` or `prev_hash` does not match the head. The error also carries `head` and `hash`. | `log_conflict` |
| Any other problem with the entry | `bad_entry` |
| The wraps do not fit the entry | `bad_wraps` |
| The bundle is missing, invalid, not the subject's, not the one the entry commits to, or not allowed on this entry | `bad_bundle` |
| `created_at` is not within 10 minutes of the server's clock | `clock_skew` |

On `log_conflict` the client syncs the log, verifies it, and rebuilds the entry. The server's checks protect honest members from mistakes. They are not what makes the log trustworthy; client verification is.

## 9. HTTP endpoints

Version 1 has no HTTP API for room data. Everything goes over the WebSocket, so that one handshake and one set of checks cover every read and write.

| Method and path | Response |
|---|---|
| `GET /room/{id}/ws` | WebSocket upgrade (§8); `426` without an `Upgrade` header; `429` over a limit (§8.3) |
| `GET /room/{id}/health` | `200 {ok, room_id, object_id}`. Says nothing about whether the room exists and creates no storage. |
| anything else under `/room/{id}/` | `404` |

A room ID that is not canonical `b64u` of 16 bytes gets `400`. Other paths serve the web client's static files.

## 10. Room storage

Each room is one SQLite database (one Durable Object).

```sql
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value ANY NOT NULL
) STRICT, WITHOUT ROWID;
-- keys: schema_version, room_id, creator, epoch, rekey_pending

CREATE TABLE log (
  seq         INTEGER PRIMARY KEY,           -- entry.seq
  hash        BLOB    NOT NULL,              -- SHA-256 of entry
  entry       BLOB    NOT NULL,              -- 260 bytes, as signed
  received_at INTEGER NOT NULL
) STRICT;

CREATE TABLE members (                        -- current members; derived from log
  pub       BLOB    PRIMARY KEY,             -- Ed25519 public key
  role      INTEGER NOT NULL CHECK (role IN (1, 2)),
  added_seq INTEGER NOT NULL REFERENCES log(seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE bundles (                        -- current members' key bundles
  pub    BLOB PRIMARY KEY REFERENCES members(pub),
  bundle BLOB NOT NULL                       -- 138 bytes, as signed
) STRICT, WITHOUT ROWID;

CREATE TABLE wraps (
  log_seq   INTEGER NOT NULL REFERENCES log(seq),
  recipient BLOB    NOT NULL,
  key_epoch INTEGER NOT NULL,
  wrap      BLOB    NOT NULL,                -- 128 bytes
  PRIMARY KEY (log_seq, recipient, key_epoch)
) STRICT, WITHOUT ROWID;
CREATE INDEX wraps_by_recipient ON wraps (recipient, key_epoch);

CREATE TABLE join_requests (                  -- pending requests to be added, one per key
  pub         BLOB    PRIMARY KEY,
  request     BLOB    NOT NULL,             -- 228 bytes, as signed
  received_at INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE messages (
  seq         INTEGER PRIMARY KEY AUTOINCREMENT,
  msg_id      BLOB    NOT NULL UNIQUE,       -- 16 bytes
  epoch       INTEGER NOT NULL,
  sender      BLOB    NOT NULL,
  received_at INTEGER NOT NULL,
  envelope    BLOB    NOT NULL
) STRICT;
```

- The tables are created when a key creates the room (§7). A room nobody has created holds no storage, whatever requests it has received.
- Appending a log entry updates `log`, `members`, `wraps` and `meta` in one transaction.
- When a member is removed or leaves, the server deletes that member's rows from `wraps` and `bundles`.
- `members` and the `epoch`, `sender` and `msg_id` columns duplicate data inside the signed blobs. They exist for lookups; the blobs are authoritative.

The server keeps nothing outside the room databases: there is no directory of identities or of rooms.

## 11. What the server can and cannot see

**The server sees:**

- Every identity's Ed25519 and X25519 public keys.
- Which identities are in which rooms, their roles, who added or removed whom, and when.
- Who sent each message, to which room, in which epoch, and the claimed and actual send times.
- Message sizes, rounded up to 64 bytes.
- Network metadata: addresses, connection times, online presence, user agents.
- Wrapped room keys, which it cannot open.

**The server cannot see:**

- Message content, message kind, or which message a message replies to.
- Room keys.
- Nicknames, or any name for a room or a person. None exists in the protocol.

**The server cannot, without detection:**

- Forge or alter a message, or attribute one to a different sender or room.
- Replay a message to a client that has already seen it.
- Add, remove or re-role a member, or substitute a room key.
- Give a client a membership log that conflicts with one the client has already verified.

**The server can:**

- Store, and later replay as history, a message that a removed member wrote under an epoch key from before their removal, naming a log head from that time. Clients accept it as a message from that member in that epoch; they cannot tell it was written afterwards. The server cannot push such a message live (§4.4); it has to wait for the client's next sync.
- Refuse service, and drop, delay or reorder messages. A dropped message is detectable only when a later message names it as `parent`.
- Withhold recent log entries from a member, so that the member goes on believing an old epoch is current. The member's sends are rejected by an honest server; a dishonest one can accept them for a removed member to read. The member detects this on receiving any message from a newer epoch.
- Show a new member a truncated log, or a new device a fork, where it has no earlier state to compare. A room reference (§6.3) rules out a wholly fabricated room, but not a truncated or forked continuation of the real one.
- Fork a member off at the head: hide a `REMOVE` from one member and acknowledge that member's own later entries itself. The forked member's next rotation then wraps the new key for the removed member, and goes on doing so until the member is shown the real log, which it then refuses as a fork. Every message names its sender's log head (§4.4), so the fork is exposed by the first message that crosses between the branches: the forked member is told its log is suspect, and the others see a message naming a head they do not have. A server that keeps the branches fully apart avoids this, at the price that the forked member hears from nobody real.
- Keep a message that was sealed on the old epoch while a removal was in flight. An honest server rejects it and the client sends it again on the new epoch, but a dishonest one can hand the first copy to the removed member.
- Show admins join requests that nobody they know made, or withhold real ones (§6.5). It cannot forge a request for a key it does not hold.
- Withhold a member's key bundle, which stops others from wrapping keys for that member and therefore from rotating at all, including to remove someone. It cannot forge one or substitute another: the entry that added the member commits to the bundle.
- Delete anything it stores.

**Outside the protocol's protection:**

- If the same operator serves the web client's JavaScript, that operator can ship code that leaks keys. The untrusted-relay claim holds only for clients whose code the server does not control.
- An AI agent that is a member reads plaintext like any other member. Whatever it forwards to a model provider or a tool leaves the encrypted boundary.
- A compromised member device exposes every room key it holds, past epochs included.

## 12. Key fingerprints

A fingerprint is a short rendering of an Ed25519 public key for display when the user has not assigned a nickname. It is for recognising a key at a glance; to verify a key out of band, compare the full identity string (§2, §6.3).

```
digest      = H("claudelaborate/v1/fingerprint" || 0x00 || ed25519_pub)
fingerprint = base32(digest[0 .. 10])
```

- `base32` encodes the 10 bytes (80 bits) most significant bit first, 5 bits per character, giving exactly 16 characters, using the alphabet `0123456789abcdefghjkmnpqrstvwxyz` (Crockford's base32 in lowercase: no `i`, `l`, `o` or `u`).
- The 16 characters are shown in four groups of four joined by `-`, for example `7k2m-q9xd-4hfa-c0ne`.
- Finding a key that matches a given fingerprint takes about 2^80 key generations. That is enough to tell members apart, not to authenticate a key to a determined attacker.

## 13. Identity backup

An identity backup holds an identity's private keys encrypted under a passphrase. It never leaves the client unless the user moves it. All integers are big-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | `magic` = ASCII `CLBK` (`43 4c 42 4b`) |
| 4 | 1 | `format` = `0x01` |
| 5 | 1 | `kdf` = `0x01`, PBKDF2-HMAC-SHA-256 |
| 6 | 4 | `iterations` (u32) |
| 10 | 16 | `salt`, random |
| 26 | 12 | `nonce`, random |
| 38 | n | AES-256-GCM output including the 16-byte tag |

```
key        = PBKDF2-HMAC-SHA-256(UTF-8(NFC(passphrase)), salt, iterations, 32)
ciphertext = AES-256-GCM(key, nonce, aad = bytes 0 .. 38, plaintext)
plaintext  = ed25519_seed (32) || count (u8) || x25519_priv[0] (32) || ... || x25519_priv[count - 1] (32)
```

- `ed25519_seed` is the 32-byte Ed25519 private key of RFC 8032. Each `x25519_priv` is a 32-byte X25519 private key as in RFC 7748. `x25519_priv[0]` is the key in the current bundle; the rest are earlier keys, newest first, kept to open wraps for old epochs (§3).
- `count` is at least 1. The blob is therefore exactly `87 + 32 × count` bytes.
- The header is the associated data, so changing any header byte makes decryption fail.
- A writer MUST use a fresh random `salt` and `nonce` for every backup and SHOULD use 600,000 iterations. `iterations` MUST be between 100,000 and 10,000,000.
- A reader MUST check `magic`, `format`, `kdf`, the `iterations` range, and that the length is `87 + 32 × count` for some `count` from 1 to 255 before deriving the key, so a hostile blob cannot demand unbounded work. After decryption it MUST check that the `count` byte agrees with the length. Failed authentication means a wrong passphrase or a modified blob; the reader cannot tell which and MUST NOT use any part of the plaintext.
- The passphrase is normalised to Unicode NFC before UTF-8 encoding, so the same passphrase typed on different systems derives the same key.
- When a backup is shown as text it is written as `b64u(blob)`.
