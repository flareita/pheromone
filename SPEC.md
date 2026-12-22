# pheromone protocol, version 1.0

pheromone lets nodes find each other by gossip, reach each other behind NAT
and open encrypted sessions by name or fingerprint. The application on top
chooses what the sessions carry. Every primitive that protects
confidentiality or identity is hybrid, a classical algorithm and a
post-quantum one, both needed. An attacker must break both.

All integers are big endian. Strings are UTF-8 prefixed by a `u16` length.
Byte strings are prefixed by a `u32` length.

## 1. Goals

* A small library with no async runtime. One thread reads every router link.
* One TCP port for everything (default 11011, configurable). It is above
  1024 so no root is needed and it is unassigned by IANA.
* Post-quantum key exchange, authenticated nodes, negotiated cipher.
* Sessions for any application. It picks a service number and its own
  message types, the protocol carries them.
* Separate networks. Nodes of different networks never talk.
* No central server. Nodes learn about each other by gossip.
* Nodes behind NAT, even carrier grade NAT, can be reached without a relay.
* People see names and countries. A node's address reaches only the routers
  it talks to and the nodes it accepted a session with, never the rest of
  the colony.

Non goals: anonymity (routers see addresses and so does whoever you accept
a session with), relaying session data, sessions of more than two nodes.

## 2. Identity

Every node owns two key pairs, created on first start and stored in
`identity.key` (mode 0600 where the system supports it) as their two 32-byte
seeds:

* an **Ed25519** key pair (32-byte public key, 64-byte signatures)
* an **ML-DSA-65** key pair, FIPS 204 (1952-byte public key, 3309-byte
  signatures)

From the two public keys:

* **Key**: `SHA-256(Ed25519 public key || ML-DSA public key)`, 32 bytes. It
  names the node everywhere a key is sent or stored: Call, Connect, links,
  `known_nodes`.
* **Node ID**: the first 16 bytes of the key.
* **Fingerprint**: the node ID in hex, grouped by four, for humans to compare,
  for example `3f9a 07c2 e1b4 55d0 9a1e 0c33 7f20 b6a8`.

A **signature** is the pair of an Ed25519 signature and an ML-DSA-65
signature over the same message, the ML-DSA one with the context string
`antwire` in every network. It is valid only when both are. The key exchange protects
sessions recorded today from a quantum computer tomorrow. The hybrid
signature protects identities. The public keys travel in every record and
a quantum computer that recovers an Ed25519 private key from its public key
still cannot sign as that node.

A node that started with an older version keeps its Ed25519 seed and gets a
new ML-DSA seed. Its key and fingerprint change once.

### Names

A name is one word of 3 to 16 characters from `a-z`, `0-9` and `-`, not
starting or ending with `-`. Only ASCII is allowed so no name can imitate
another with look-alike letters.

A name is claimed with a small proof of work, done once and kept in
`name.claim`:

```
SHA-256(net " v1 name " || key || name || nonce u64)
```

must start with 24 zero bits, a few seconds of CPU. This makes taking
thousands of names expensive.

The first key seen with a name owns it. Each node remembers owners and
refuses records that use a name owned by another key. A name nobody
announced for 30 days is free again. A session from a key that does not own
the name it claims is shown with a `?` after the name. A peer whose
handshake carries an invalid name is refused.

This is first come, first served as seen by each node. A new node trusts its
neighbours about who came first. The fingerprint stays the only full proof.

### Country

An ISO 3166-1 alpha-2 code or nothing, chosen by the application. Nodes
never geolocate each other.

### Trust (TOFU)

`known_nodes` maps a name to the key it had at the first session. Addresses
are never stored.

* Connecting by name: the expected key comes from the signed record and is
  checked during the handshake.
* Connecting by fingerprint: the node ID picks the record among the known
  ones, by the first 16 bytes of its key. The rest goes as by name, with
  the name of that record. 128 bits cannot be matched by another key.
* Connecting to a bare address (for bootstrapping): the application is
  shown the peer and confirms.
* A name that answers with a different key than before: the connection stops
  with a loud warning.

### Copies of one identity

An identity should run in one place at a time. A node reports another copy
online for 30 minutes after the last sign of it, which is any of:

* a handshake it started is answered by its own key
* a connection arrives with its own key
* a record of its own key arrives that is newer than the last one it signed
  and names other endpoints (only once it signed one: a node that is not
  listed, or has not signed yet, sees only records of earlier runs)

A connection to itself, as when a seed names the node, is no copy. The node
remembers the X25519 key of every hello it is sending. A hello that arrives
with one of them is refused, both ends of the handshake end without a
warning and the address is never dialled again.

### Networks

Every node belongs to one network, named by the application with 1 to 32
characters from `a-z`, `0-9`, `-` and `.`. The name never travels. It goes
into the labels of the key schedule, of the Auth and record signatures and
of the name claim, written `net` below. The labels of the network `antwire`
are those of antwire 1.0. Nodes of different networks fail the handshake at
the first encrypted frame and drop each other's records. This way a network
never carries the gossip of another. The magic, the version, the rekey
label and the ML-DSA context stay the same in every network.

## 3. Connection and handshake

One TCP connection carries one session. A node
may hold any number of connections at the same time. The initiator sends
Open right after the handshake to say what the session is for.

```
initiator                                   responder
    | Hello                                     |
    |------------------------------------------>|
    |                                HelloReply |
    |<------------------------------------------|
    |                  Auth (encrypted, responder)
    |<------------------------------------------|
    | Auth (encrypted, initiator)               |
    |------------------------------------------>|
    | Open                                      |
    |------------------------------------------>|
```

The drafts before 1.0 used version `1` and cannot talk to this one. A node
closes a connection whose Hello carries another version.

Hello and HelloReply travel in plaintext, each preceded by its length as a
`u32` (at most 4096 bytes). Connecting and the whole handshake must finish
within 15 seconds.

**Hello** (plaintext)

| Field | Type | Notes |
|---|---|---|
| magic | 4 bytes | `AWIR` |
| version | u8 | `2` |
| x25519 | 32 bytes | ephemeral public key |
| mlkem | 1184 bytes | ML-KEM-768 encapsulation key, ephemeral |
| nonce | 32 bytes | random |
| ciphers | string | comma separated list, preferred first |

**HelloReply** (plaintext)

| Field | Type | Notes |
|---|---|---|
| magic | 4 bytes | `AWIR` |
| version | u8 | `2` |
| x25519 | 32 bytes | ephemeral public key |
| mlkem_ct | 1088 bytes | ML-KEM-768 ciphertext |
| nonce | 32 bytes | random |
| cipher | string | the chosen cipher |

The responder picks the first cipher of the initiator's list that also
appears in its own list. No match closes the connection.

**Key schedule**

```
T   = SHA-256(Hello || HelloReply)                transcript hash
IKM = X25519 shared secret || ML-KEM shared secret
PRK = HKDF-Extract(salt = T, IKM)
k_i = HKDF-Expand(PRK, net " v1 i2r", 32)       initiator to responder
k_r = HKDF-Expand(PRK, net " v1 r2i", 32)       responder to initiator
```

Both shared secrets go into the key so an attacker must break both X25519
and ML-KEM. The cipher list sits inside the transcript so a downgrade is
caught by the signatures below.

**Auth** (plaintext of the first encrypted frame of each side, no type byte)

| Field | Type | Notes |
|---|---|---|
| Ed25519 public key | 32 bytes | |
| ML-DSA public key | 1952 bytes | |
| name | string | a valid name, see Names |
| signature | 64 + 3309 bytes | hybrid, over `net " v1 auth " || role || T` |

`role` is the byte `r` for the responder and `i` for the initiator. The
responder authenticates first so the initiator can check the key before it
reveals its own.

## 4. Frames

After the handshake every message travels in a frame:

| Field | Type | Notes |
|---|---|---|
| length | u32 | length of the ciphertext, at most 65 536 + 16 |
| ciphertext | bytes | AEAD output, the tag included |

* AEAD: the negotiated cipher in GCM mode, 96-bit nonce made of 4 zero bytes
  and a 64-bit counter that starts at 0 for each direction.
* Associated data: the 4 length bytes.
* Rekey: after 2^20 frames in one direction both sides replace the key with
  `HKDF-Expand(key, "antwire v1 rekey", 32)` and reset the counter. No
  message is needed.
* Any failure (bad tag, oversize frame, counter out of step) closes the
  connection.

### Ciphers

| Name | Block cipher | Mode |
|---|---|---|
| `aes256-gcm` | AES-256 | GCM |
| `twofish-gcm` | Twofish, 256-bit key | GCM |
| `serpent-gcm` | Serpent, 256-bit key | GCM |

All three are 128-bit block ciphers so the same GCM code serves them.


## 5. Messages

The plaintext of a frame is one byte of type followed by the payload.

| Type | Name | Payload |
|---|---|---|
| 0x01 | Open | service u8, cols u16, rows u16, token u64. cols and rows are 80 and 25 in an application session as in antwire 1.0, 0 otherwise. Nobody reads them |
| 0x02 | Close | reason string |
| 0x03 | Ping | empty, answered with Pong |
| 0x04 | Pong | empty |
| 0x10 to 0x3f | application | its own payload, see below |
| 0x40 | PeersRequest | cursor u64, 0 for everything |
| 0x41 | Peers | observed address string, cursor u64, more u8, count u16, records |
| 0x42 | Announce | one record (the sender's own) |
| 0x43 | Probe | port u16 |
| 0x44 | ProbeResult | ok u8 |
| 0x50 | Call | target key 32 bytes, service u8, token u64, caller record bytes, candidates |
| 0x51 | Ring | service u8, token u64, caller record bytes. From the target's router to the target |
| 0x52 | RingAnswer | token u64, yes u8, candidates. From the target to its router |
| 0x53 | RingCancel | token u64. The caller gave up |
| 0x54 | Connect | token u64, peer key 32 bytes, addresses. From each router to its own side |
| 0x55 | CallFailed | token u64, reason string |
| 0x60 to 0xff | application | its own payload, see below |

Candidates and addresses are a `u8` count of `ip:port` strings, at most 8.

The types 0x10 to 0x3f and 0x60 to 0xff belong to the application. Their
payload is opaque to the protocol and takes at most 65 535 bytes. The other
types are reserved. A node ignores a reserved type it does not know so
newer nodes can talk to older ones. The application never sends a reserved
type and the protocol never sends an application one.

The service in Open says what the session is for. The services 3 (gossip),
4 (link) and 5 (call) belong to the protocol. Every other one from 1 to 255
belongs to the application. A node where nobody takes sessions answers Open
with Close and the reason `not available`.

## 6. Gossip and reachability

### Roles

There are two kinds of node and the network decides which one a node is.

* **Routers** can be reached from the internet: a public address, a port
  forwarded by hand or one opened with UPnP, NAT-PMP or PCP. Every node that
  passes the probe (see Reachability) is a router. Routers publish their
  address, carry gossip, vouch for the presence of the users linked to them
  and introduce nodes to each other. They never carry session data.
* **Users** are the nodes behind NAT. Their address never appears in a
  record. They keep links to routers and are reached through them.

A node changes role when its reachability changes, for example a laptop
moving between networks. It signs a new record at once.

### Records

Records are binary.

| Field | Type | Notes |
|---|---|---|
| Ed25519 public key | 32 bytes | |
| ML-DSA public key | 1952 bytes | |
| name | string | see Names |
| country | 2 bytes | ISO code in ASCII or two zero bytes |
| flags | u8 | bit 2: offline. The other bits belong to the application |
| endpoints | u8 count, endpoints | at most 4, see below |
| linked | u16 count, 16 bytes each | routers only: Node IDs of the users with a live link, at most 1000 |
| issued | u64 | Unix time, strictly newer than the node's previous record |
| expires | u64 | at most 6 hours after `issued` |
| pow | u64 | the name claim nonce |
| signature | 64 + 3309 bytes | hybrid, over `net " v1 record " ||` all fields above |

An endpoint is a type byte followed by its data:

| Type | Data | Meaning |
|---|---|---|
| 4 | 4 bytes IPv4, u16 port | a router's IPv4 address |
| 6 | 16 bytes IPv6, u16 port | a router's IPv6 address |
| 1 | 32 bytes key | a router this node is linked to (`via`) |

A user lists only `via` endpoints. A router lists its addresses. A router
reachable in one address family only also keeps a link to a router of the
other family and lists it as `via`. Nodes of that family reach it there.

A user record with three routers takes about 5.4 KB, nearly all of it the
ML-DSA key and signature. That is why a user signs a new one only when
something changes and why Peers sends only what the asker misses. A Peers
answer is split over several frames with the `more` flag when it does not
fit in one.

### Presence

* A **router** signs a new record every 5 minutes. When its links change it
  signs one at once, at most once a minute. It is online while its newest record is less than
  20 minutes old and does not have the offline flag.
* A **user** signs a new record only when something changes (routers,
  flags, name) and at the latest 1 hour before it expires. It is online
  while its record is valid, does not have the offline flag and at least
  one router named in its `via` endpoints is online and lists the user's
  Node ID in `linked`.

Only the routers a user named in its own signed record can vouch for it. A
router could lie about a user it serves. It could already drop that
user's calls anyway, which means this gives it no new power.

A node that quits signs a last record with the offline flag. A user gives it
to its routers over the links. A router gives it to a few other routers and
to its address book. Each waits at most 3 seconds. From there the record
spreads like any other so nobody keeps offering a node that left.

### Gossip

* A record is accepted only if the signature, name, country and claim are
  valid, it has not expired and `issued` is at most 10 minutes in the future.
* A newer record for the same key replaces the old one.
* Each node keeps at most 1000 records and drops the oldest first. Records
  and name owners are saved in `ants.cache` at the end of a round when
  something changed, at most once an hour when only times did.
* A record already held, byte for byte, is not checked again.
* A record with addresses is shared only after confirming it. It is
  confirmed when it comes from the node itself during a handshake and we
  dialled one of its addresses or it connected from the IP of one of them.
  A false address pointing at a victim does not spread. A record with only
  `via` endpoints holds no address and is shared as soon as its signature
  is valid.

**Incremental Peers.** A router keeps the records it shares in a log ordered
by arrival, already encoded. PeersRequest carries the cursor of the last
Peers the asker got from that router. Peers carries only what arrived after
it, a new cursor and a `more` flag when the answer continues in the next
frame. The cursor is opaque to the asker: an unknown one gets the full set.
The log keeps its place across restarts. `ants.cache` saves the epoch, the
last sequence number and the place of each record, and after a restart the
sequence goes on from far past the saved one so the changes lost since the
last save are never skipped. A cursor past the last change, from a log that
was lost, gets the full set like an unknown one. Answering is a copy of a
slice of the log, nothing is encoded or signed again.

**Users** gossip over their links, never with a new connection:

* every minute a PeersRequest over one link, taking them in turn
* Announce over every link when their record changes

**Routers** gossip among themselves: every minute a gossip session (Open
kind 3) with up to 3 random routers. Each side sends Announce with its own
record and PeersRequest with its cursor for the other.

**A node without links**, at start or after losing them, opens gossip
sessions to routers from its address book. Only when fewer than 3 of them
answered does it also contact the seeds.

* Peers carries the address the asker was seen from.
* The address book, saved in `hosts.cache`, keeps the key, the address and
  the last cursor of every router a gossip reached. After a restart a node
  asks only for what it missed. An entry lives 30 days after its last
  answer so a node that was off for days finds the colony without the
  seeds. It holds at most 256 entries and drops the oldest first. It is
  never shared.

### Reachability

Nodes listen on IPv4 and IPv6 on the same port. At start every node tries
to open its port:

* It asks the local gateway to forward the port for TCP over IPv4, with
  PCP first, then NAT-PMP, then UPnP IGD. It asks for 2 hours and renews at
  half. A gateway that refuses or does not answer is asked again after 10
  minutes. The mapping is removed when the node quits. `upnp = no` turns
  this off. None of them helps behind carrier grade NAT. IPv6 has no NAT,
  only the probe tells whether a firewall is in the way.
* It learns its public address from the address a router saw (Peers) and
  sends Probe with its port, the external one when the gateway forwards a
  different port. A new mapping makes it probe again. The router connects back to that IP and port,
  never elsewhere, completes a handshake with the same key and answers
  ProbeResult. Probes run again every 30 minutes or when the seen address
  changes.
* A handshake it starts that comes back to itself (see Copies of one
  identity) passes the probe for that address when the address is public
  and the port is the one others reach it at. The first router of a
  colony, whose only seed names itself, has nobody else to probe it. A
  probe by another node that failed in the last 30 minutes wins, because
  it saw the way in from outside. Loopback and private addresses never
  count.

A node that passes the probe in a family is a router and publishes that
address. A node that fails it in both families says so in its log. It
keeps running as a user.

A user's candidates are the addresses of its interfaces on its listening
port, which help inside the same network. A port mapped by its gateway that
did not pass the probe is one too. A user gives them
only to its own router when it calls or answers. Routers pass them only to
the other side of a session that was accepted.

### Links

A user opens a link (Open kind 4) to up to 3 random confirmed routers. At
least one of them is in each address family the user has, when such a
router is known. It sends Ping every 60 seconds, which also keeps its NAT
mapping open. A link silent for 150 seconds is replaced. A link becomes a
`via` endpoint only after the router answered its first Ping.

A router accepts at most 1000 links and raises its limit of open files to
the most the system allows. A router that refused a link with `too many
links` is left aside for 10 minutes.

### Opening a session by name

The target is a name or a fingerprint (32 hex digits, spaces ignored)
that picks the record whose key starts with that node ID. Every session
between two nodes opens the same way, whatever its service. Nobody connects
to the other side before it said yes.

1. The caller sends Call to one of its own routers with the target key,
   the service, a random token, its own record and its candidates.
   A user sends it over a link. A router, which has no links, opens a call
   session (Open kind 5) to one of the target's routers instead and plays
   both router parts below itself. Before sending Call the caller is
   already waiting for connections with the token.
2. The caller's router adds the address it sees the caller come from to the
   candidates. When the target is not linked to it, it opens a call session
   to one of the routers in the target's record, IPv6 first. When the
   target is a router it opens the call session to the target itself. It forwards Call there.
3. The target's router sends Ring over the link with the service, the token
   and the caller's record. A target that is a router rings itself. Never
   an address.
4. The application of the target decides from the caller's name, key and
   service. A call for a service of the protocol is declined. The target
   answers RingAnswer with the token, yes or no and on yes its candidates.
5. On no or without an answer within 60 seconds the caller gets CallFailed
   `not available`. It learns neither the reason nor any address.
6. On yes each router sends Connect to its own side. Each side gets the
   other's key and addresses: the candidates the other gave and the address
   its router sees it come from, IPv6 first. Only now does each side learn
   where the other is.
7. Both sides try every address at once, retrying for 10 seconds. They dial
   the candidates and router addresses from any local port. They dial the
   seen address from the local port of their link, which opens a path
   through NATs that keep that port (hole punching). The first handshake
   with the expected key wins. The caller sends Open with the token on the
   first connection it gets and closes the others. On a connection it
   opened itself the target first sends its own Open with the token as a
   greeting. The target keeps the connection on which the caller's Open
   arrives and lets in only a session from the expected key with a
   pending token.
8. When nothing connects the caller is told `no direct connection
   possible`. This happens when both sides sit behind NATs that change
   port for every destination (symmetric NAT) and neither has a candidate
   the other can reach.

A caller that gives up sends RingCancel. The routers pass it on and the
question disappears. A router passes at most 10 Calls a minute from one
key.

Routers only pass these short messages. Session data never goes through
them and no fallback carries it.

### Limits

A node refuses what would let one peer take all its threads or memory:

* more than 256 incoming connections in their handshake or first frame
* more than 64 frames in one gossip session
* more than 32 calls ringing at once
* a second PeersRequest on a link before the first is answered
* more than 10 Calls a minute from one key, on a router
