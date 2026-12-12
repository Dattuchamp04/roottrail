# How the security layer works

Three separate problems, three separate answers. They are easy to confuse, so it
is worth being precise about which one each mechanism solves.

| Problem | Mechanism | What it does **not** do |
|---|---|---|
| The answer may be forged | DNSSEC | does not hide the question |
| Anyone on the path can read the question | DoT / DoH | does not prove the answer is genuine |
| The name itself may belong to malware | DGA scoring | proves nothing; it is evidence |

---

## 1. DNSSEC — is this answer genuine?

Plain DNS believes whatever arrives first and matches the question. A resolver
sends a query with a 16-bit transaction ID and waits; anything that comes back
with the right ID, port and question is accepted. An attacker who can guess or
race those fields can insert their own answer, and it is then cached and served
to everyone behind that resolver.

RootTrail already makes that race hard — a random transaction ID, a random
source port per query, strict reply matching, bailiwick checks on glue. But hard
is not impossible, and none of it helps if the attacker is on the path.

DNSSEC changes the question from *did this arrive plausibly?* to *is this
signed by the zone that owns it?*

### The three record types

```
DNSKEY    the zone's public key, published in the zone itself
RRSIG     a signature over one RRset, made with the matching private key
DS        a hash of a child zone's DNSKEY, published by the PARENT
```

The DS record is the hinge. A zone cannot vouch for itself — anyone can
generate a key pair and sign their own data. The parent publishes a DS record
naming the child's key, and the parent's own data is signed by *its* parent.
Trust flows down the same tree that delegation does, and it ends at one key
that is configured rather than proved: the trust anchor.

```
trust anchor (configured out of band)
     ├─ verifies ──> .          DNSKEY
     │                └─ signs ──> in.        DS  ──identifies──> in.        DNSKEY
     │                                             └─ signs ──> bnmit.in.  DS
     │                                                            └─identifies─> bnmit.in. DNSKEY
     └────────────────────────────────────────────── signs ──> www.bnmit.in. A
```

On the real Internet the anchor is the IANA root key, shipped with the resolver
software. Here `ZoneSigner` writes it to `dnssec/root.anchor`.

### Canonical form, and why it matters

A signature covers bytes, so both signer and verifier have to agree on exactly
which bytes. [RFC 4034 §6](https://www.rfc-editor.org/rfc/rfc4034#section-6)
specifies this:

- names are **lower-cased** and written **uncompressed** — a compression pointer
  depends on where the record sits in a message, which the signer cannot know
- the RRs of a set are sorted by their RDATA, compared as **unsigned** bytes
- each RR contributes `owner | type | class | original TTL | rdlength | rdata`,
  using the **original** TTL rather than the one left after caching

RootTrail gets the uncompressed form for free: `canonicalRdata()` calls the
normal writer with a *fresh* compression map, so there is nothing for a pointer
to point back to.

The signature input is the RRSIG's own RDATA minus the signature field, followed
by every RR in canonical order.

### Validating a CNAME chain

An answer often holds more than one RRset. `library.bnmit.in` is a CNAME to
`cdn.example.com`, so the reply contains two sets signed by **two different
zones**. Each one is validated against its own chain:

```
library.bnmit.in. CNAME   verified with bnmit.in. key
   . DS vouches for com. key
   com. DS vouches for example.com. key
cdn.example.com. A        verified with example.com. key
```

Validating only the first set and setting `AD` would be a lie, and an easy bug
to write.

### DS queries go to the parent

A DS record for `bnmit.in.` lives in the `in.` zone, not in `bnmit.in.`. Asking
`bnmit.in.`'s own servers for it returns nothing. Two things follow:

- the resolver starts a DS lookup one level up the tree
  (`Resolver.queryAuthoritative`)
- a zone answers a DS query at a delegation point **authoritatively** instead of
  returning a referral ([RFC 4035
  §3.1.4.1](https://www.rfc-editor.org/rfc/rfc4035#section-3.1.4.1))

### Secure, insecure, bogus

| Verdict | Meaning | What the client gets |
|---|---|---|
| `SECURE` | a signature chained to the anchor and verified | the answer, with `AD` set |
| `INSECURE` | the zone publishes no signatures, or the parent no DS | the answer, no `AD` |
| `BOGUS` | signatures exist and do not verify | `SERVFAIL`, answer discarded |

The distinction between `INSECURE` and `BOGUS` is the one that is easy to get
wrong. A missing DS means the branch was never signed — that is most of the
Internet, and it is not an attack. A *failed* signature is.

### What is missing

NSEC and NSEC3 prove that a name does **not** exist, by signing the gaps between
the names that do. Without them, `NXDOMAIN` here is `INSECURE`: the resolver
cannot tell "nothing is there" from "somebody removed the answer". That is a real
hole in a real resolver, and it is the honest first thing to say about this one.

---

## 2. DoT and DoH — who can read the question?

DNSSEC signs; it does not encrypt. Every name is still in clear text on the
wire, and the reply tells an observer which sites a machine is about to visit.

Both encrypted transports carry the **identical** wire-format message:

| | Port | Framing |
|---|---|---|
| DoT ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)) | 853 (8853 here) | the TCP 2-byte length prefix, inside TLS |
| DoH ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)) | 443 (8443 here) | `GET ?dns=<base64url>` or `POST application/dns-message` |

The difference is what a network operator sees. DoT has its own port, so it can
be recognised and blocked. DoH is on 443 among everything else, which is a
feature or a problem depending on who you ask.

A DoH response sets `cache-control: max-age` from the smallest TTL in the reply,
so an HTTP cache in between cannot outlive the DNS data it holds.

### The Nagle finding

The first measurement of a reused DoT session gave a 44 ms median against a
1.9 ms minimum. A bimodal distribution like that is not noise.

It is the classic interaction between Nagle's algorithm and delayed ACK. The
server writes a small reply; Nagle holds it back hoping to coalesce more data;
the client's TCP delays its ACK hoping to piggyback it on a response that is not
coming. Both wait for the other until the delayed-ACK timer fires, roughly 40 ms
later. `setTcpNoDelay(true)` on both ends:

| | before | after |
|---|---|---|
| DoT, reused session | 44.174 ms | **0.626 ms** |
| DoT, new session | 63.795 ms | **16.063 ms** |

The same interaction, with the same signature, turned up independently in a mail
server built alongside this project. It is worth recognising on sight.

---

## 3. DGA scoring — does this name look generated?

A blocklist can only hold names somebody already knows are bad. Malware sidesteps
that with a domain-generation algorithm: both the malware and its operator derive
a few hundred fresh names a day from a shared seed, the operator registers one,
and the infected host tries them all until something answers. Tomorrow's names
are on no list yet.

Two signals, because neither is sufficient alone.

**Per-name statistics.** Human-chosen labels inherit the letter patterns of a
language; generated ones do not.

| Feature | Signal |
|---|---|
| bigram log-probability | the strongest one — `qx`, `vk`, `zp` are rare in real names |
| Shannon entropy | a generator uses its alphabet evenly; real names repeat letters |
| longest consonant run | `kqxvbm` — six in a row is rare |
| vowel ratio | real labels sit near a third vowels |
| digit ratio | a long hex-looking label is a tell |

The bigram model is built from 76,000 English words plus common web and brand
labels, so `stackoverflow` and `flipkart` score as ordinary. Digits are folded to
a single class rather than stripped — stripping them is a bug that makes
`6e096a111be53` score like the word "eabe".

**Per-client behaviour.** A DGA host produces a stream of NXDOMAIN answers that
an ordinary machine never produces. The resolver counts failures per client
address over a 60-second window and raises an alert at 20 when half of them also
scored as generated.

Keyed by **address**, never `address:port`. A client rotating source ports — which
a resolver's own upstream queries do by design — would otherwise look like
hundreds of separate hosts that each failed once.

### Why nothing is blocked

A score is evidence, logged beside the query. At the chosen threshold the
detector misses one generated name in five, and a production resolver that
silently dropped names on a statistical guess would break real domains for real
users. The thresholds and the full sweep are printed by `java -cp out
roottrail.Dga` so they can be argued with rather than taken on faith.
