# RootTrail

**A DNS server, validating recursive resolver and cache written from scratch in Java — on raw UDP/TCP sockets, with no libraries.**

Plain DNS, DNSSEC validation, DNS-over-TLS, DNS-over-HTTPS and a statistical detector for algorithmically generated domains — all of it built on `DatagramSocket` and `ServerSocket`, with no DNS library anywhere in the tree.

RootTrail boots a miniature Internet naming hierarchy on a single laptop — a root server, TLD registries and authoritative name servers, each on its own IP address — plus a caching recursive resolver that walks that hierarchy on behalf of clients.

It implements the real [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035) wire format, including domain-name compression. That means **`dig`, `nslookup`, Python's `dnspython` and your browser all talk to it unmodified.**

![RootTrail dashboard](docs/figures/dash_full.png)

---

## What it does

Ask it for `exam.vtu.ac.in` with a cold cache and watch the query walk the tree, hop by hop:

```
query  127.0.0.1:55231        exam.vtu.ac.in. A
   hop 1  ROOT         127.0.0.10      UDP     REFERRAL -> in.              7.44 ms
   hop 2  in.          127.0.0.20      UDP     REFERRAL -> ac.in.           1.41 ms
   hop 3  ac.in.       127.0.0.22      UDP     REFERRAL -> vtu.ac.in.       1.53 ms
   hop 4  vtu.ac.in.   127.0.0.32      UDP     ANSWER 10.50.0.80            4.47 ms
   = NOERROR  10.50.0.80  RESOLVED  23.69 ms
```

Ask again and the whole thing collapses to a single line — no network traffic at all:

```
query  127.0.0.1:48006        exam.vtu.ac.in. A
   = NOERROR  10.50.0.80  CACHE HIT  0.14 ms
```

| | |
|---|---|
| ![cold](docs/figures/dash_trail_cold.png) | ![cached](docs/figures/dash_trail_cached.png) |

---

## Can this answer be believed?

Plain DNS trusts whatever arrives first and matches the question. That is why cache poisoning works. DNSSEC fixes it by having each zone sign its records, so a resolver can check them against a chain of keys that starts at a single root key it trusts outright.

RootTrail implements that chain, and ships a switch that proves it:

```bash
java -cp out roottrail.MiniInternet zones --tamper=www.bnmit.in
```

`--tamper` changes a record **after** the zone was signed — exactly what an attacker achieves by poisoning a cache. The signature no longer matches the data.

![DNSSEC tamper demo](docs/figures/term_dnssec_tamper.png)

Same forged record, two outcomes. With validation on, the resolver walks `anchor → . → in. → bnmit.in.`, finds the signature does not verify, drops the answer and returns `SERVFAIL`. With `--no-dnssec`, it hands over `6.6.6.6`.

The chain is four separate checks, and the resolver prints each one:

| Step | What is proved |
|---|---|
| trust anchor ↔ root `DNSKEY` | the root key is the one we were configured with |
| root signs `DS` for `in.` | the root vouches for the `.in` registry's key |
| `in.` signs `DS` for `bnmit.in.` | the registry vouches for the zone's key |
| `bnmit.in.` signs `www.bnmit.in. A` | the zone vouches for the answer itself |

The `AD` flag is set only for clients that asked for DNSSEC ([RFC 4035 §3.2.3](https://www.rfc-editor.org/rfc/rfc4035#section-3.2.3)) — claiming it to a client that would not understand it is worse than staying quiet.

The full write-up — canonical form, CNAME chains across zones, why DS queries go to the parent, and what NSEC would add — is in **[docs/SECURITY.md](docs/SECURITY.md)**.

---

## Nobody needs to see what you asked

DNSSEC proves an answer is genuine. It does not hide the question — every name is still in clear text on the wire. Encrypting the transport is what hides it, and RootTrail speaks both standard ways:

```bash
./dig.sh www.bnmit.in +tls      # DNS over TLS   (RFC 7858, port 8853)
./dig.sh www.bnmit.in +https    # DNS over HTTPS (RFC 8484, /dns-query)
```

Both carry the identical wire-format message, so the resolver logic is untouched — only the pipe changes. They work with real third-party clients too:

```bash
# DoH, straight from curl
curl --cacert dnssec/roottrail.pem \
     -H 'content-type: application/dns-message' \
     --data-binary @query.bin \
     https://roottrail.local:8443/dns-query
```

---

## Features

- **Full RFC 1035 codec** — header flags, all four sections, and domain-name compression pointers (read *and* write)
- **Authoritative name servers** loaded from BIND-style zone files, answering with answers, referrals + glue, CNAMEs, `NXDOMAIN` and `NODATA`
- **Recursive resolver** performing true iterative resolution from the root, following referrals, chasing CNAMEs across zones, and resolving glue-less delegations
- **TTL cache** with positive *and* negative caching ([RFC 2308](https://www.rfc-editor.org/rfc/rfc2308)), starting each lookup from the closest cached zone cut
- **UDP and TCP** on the same port, with automatic TCP fallback when a reply exceeds the 512-byte UDP limit (`TC=1`)
- **Anti-spoofing** — random transaction IDs, a random source port per query, strict reply matching, and bailiwick checks on glue
- **Concurrent** — 20,000+ queries/second via a thread pool
- **A live web dashboard** that animates each resolution hop by hop, shows TTLs counting down, the plain-vs-encrypted transport mix, and DNSSEC and threat verdicts per query
- **DNSSEC validation** ([RFC 4033](https://www.rfc-editor.org/rfc/rfc4033)/[4034](https://www.rfc-editor.org/rfc/rfc4034)/[4035](https://www.rfc-editor.org/rfc/rfc4035)) — `DNSKEY`, `RRSIG`, `DS`, canonical form and RRset ordering (§6), key tags (Appendix B), RSASHA256 verification, a chain walked from a root trust anchor, and `SERVFAIL` on anything bogus
- **EDNS(0)** ([RFC 6891](https://www.rfc-editor.org/rfc/rfc6891)) — the `OPT` pseudo-record, the DO bit, and UDP replies past the 512-byte limit
- **Encrypted transports** — DNS-over-TLS ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858)) and DNS-over-HTTPS ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484)), both GET and POST forms, on TLS 1.3
- **DGA threat scoring** — a bigram language model plus entropy, consonant-run, vowel and digit features, backed by per-client NXDOMAIN burst detection
- **`rt-dig`**, a `dig`-compatible CLI with `+trace`, `+norec`, `+tcp`, `+short`, `+tls`, `+https` and `+dnssec`

---

## Quickstart

Requires **JDK 17+**. No dependencies, no build tool.

```bash
git clone https://github.com/Dattuchamp04/roottrail.git
cd roottrail
./run-demo.sh                 # Windows: run-demo.bat
```

The first run generates the DNSSEC keys and the TLS certificate, then boots seven authoritative servers and the resolver. Or in a container:

```bash
docker compose up --build
```

Then open **http://127.0.0.1:8053/** and try the preset queries.

From another terminal:

```bash
./dig.sh www.bnmit.in                    # a normal lookup
./dig.sh exam.vtu.ac.in +trace           # the client walks the tree itself
./dig.sh bigtxt.bnmit.in TXT             # 832 bytes: UDP truncated -> retried over TCP
./dig.sh nosuchhost.bnmit.in             # NXDOMAIN + negative caching
./dig.sh @127.0.0.10 www.bnmit.in +norec # ask the ROOT directly: you get a referral

nslookup -port=1053 www.bnmit.in. 127.0.0.1   # your OS's own tool works too

./dig.sh www.bnmit.in +dnssec            # watch the chain validate, AD flag set
./dig.sh www.bnmit.in +tls               # encrypted, DNS over TLS
./dig.sh www.bnmit.in +https             # encrypted, DNS over HTTPS
java -cp out roottrail.Dga               # the threat detector's calibration table
java -cp out roottrail.Bench 15 --transports   # what each transport costs
```

**Point it at the real Internet** instead of the simulated one:

```bash
java -cp out roottrail.Resolver --internet
./dig.sh www.google.com
```

Full setup instructions, including VS Code launch configurations, are in [docs/SETUP.md](docs/SETUP.md).

---

## How it works

The namespace is a tree, and authority is delegated down it. No server knows every name — each one knows only its own zone, plus who to ask next.

![Namespace](docs/figures/fig_2_3_namespace.png)

A client sends the resolver **one recursive query** (`RD=1`). The resolver then performs **iterative queries** (`RD=0`) down the tree, following referrals until it reaches a server that is authoritative for the name:

![Resolution sequence](docs/figures/fig_2_4_sequence.png)

Everything learned along the way — the answer, the NS records and the glue — is cached with its own TTL. So when a short-TTL answer expires but its NS records have not, the next lookup starts partway down the tree instead of at the root.

<details>
<summary><b>Architecture and resolver flowchart</b></summary>

![Architecture](docs/figures/fig_2_1_architecture.png)

![Flowchart](docs/figures/fig_2_5_flowchart.png)

</details>

---

## Results

Measured with the included harness (`roottrail.Bench`). Raw CSVs are in [`results/`](results/).

**Caching.** With emulated WAN latency (root 25 ms, TLD 35 ms, authoritative 45 ms):

| Query | Hops | Cold | Cached | Speed-up |
|---|---|---|---|---|
| `www.bnmit.in` A | 3 | 111.4 ms | 0.050 ms | 2,228× |
| `exam.vtu.ac.in` A | 4 | 147.5 ms | 0.043 ms | 3,430× |
| `library.bnmit.in` A (cross-zone CNAME) | 6 | 221.1 ms | 0.044 ms | 5,024× |

![Cold vs cached](docs/figures/fig_4_coldwarm_wan.png)

**Throughput.** 53,368 queries, **zero errors**, peaking at **20,451 queries/second** at 64 concurrent clients.

![Load](docs/figures/fig_4_load.png)

**TTL expiry.** A record with a 20-second TTL counts down and is evicted — and the re-resolution takes only **one** hop, because the zone's NS records are still cached:

![TTL](docs/figures/fig_4_ttl.png)

**Transports.** Measured warm inside one JVM, so these are the transport's own costs and not the JVM's TLS class loading:

![Transport cost](docs/figures/fig_4_transports.png)

The surprise is the last bar. **An open DoT session answers faster than plain UDP** — 0.626 ms against 1.655 ms — because UDP pays for socket setup on every query while the TLS session is already there. Encryption is not what costs; the handshake is, and a real client pays it once.

Getting there took a bug fix worth recording. The first run showed a 44 ms *median* on a reused DoT session against a 1.9 ms *minimum* — the signature of Nagle's algorithm waiting to coalesce a small reply while the peer's delayed ACK waits for that reply. `setTcpNoDelay(true)` on both ends took it from 44.174 ms to 0.626 ms, a 70× improvement, and the DoT handshake from 63.8 ms to 16.1 ms.

**Threat detection.** The DGA scorer, calibrated over 200 generated names and 57 real labels:

| Threshold | Detection | False positives | Precision |
|---|---|---|---|
| 50 | 86.5 % | 1.8 % | 99.4 % |
| **55** | **80.5 %** | **0.0 %** | **100 %** |
| 65 | 68.0 % | 0.0 % | 100 % |

55 is the knee — the most detection that still costs nothing in false positives. Run `java -cp out roottrail.Dga` for the full sweep and worked examples. Nothing is blocked on a score; it is logged as evidence beside the query, because a resolver that silently drops names on a statistical guess is worse than one that does not try.

**Interoperability.** Verified against independent implementations, not just itself: `dnspython` parses every reply correctly, including compressed names, multi-string TXT records, IPv6 addresses and the EDNS(0) `OPT` record; `curl` completes the DoH exchange in both GET and POST forms with TLS verified against the pinned certificate; Python's `ssl` module completes a DoT session over TLS 1.3.

![Interop](docs/figures/term_interop.png)

---

## Project structure

```
src/roottrail/
  DnsMessage.java     RFC 1035 codec: header bits, 4 sections, name compression, truncation
  RRType.java         A, AAAA, NS, CNAME, SOA, PTR, MX, TXT, OPT, DNSKEY, DS, RRSIG codecs
  Zone.java           zone-file parser + the authoritative algorithm (RFC 1034 §4.3.2)
  AuthServer.java     authoritative name server, UDP + TCP, one per zone
  MiniInternet.java   boots every zone in ./zones as its own server on its own IP
  Resolver.java       the recursive resolver: iterative engine, upstream transport, listeners
  DnsCache.java       TTL cache, negative caching, eviction
  DnsSec.java         canonical form, key tags, DS digests, RSASHA256 sign and verify
  Validator.java      walks the chain of trust from the root anchor down to the answer
  ZoneKey.java        per-zone key material
  ZoneSigner.java     one-time setup: keys, DS records in each parent, trust anchor
  Edns.java           EDNS(0): the OPT pseudo-record, DO bit, larger UDP replies
  Crypto.java         the self-signed TLS certificate DoT and DoH run on
  Encrypted.java      the DoT and DoH listeners
  Secure.java         client side of both, used by rt-dig +tls and +https
  Dga.java            threat scoring: bigram model, entropy, NXDOMAIN burst detection
  Dig.java            rt-dig client (+trace, +norec, +tcp, +short, +tls, +https, +dnssec)
  Bench.java          the measurement harness
zones/*.zone          BIND-style zone files — edit to add your own domains
model/bigrams.txt     the language model behind the DGA detector
Dockerfile            builds and runs the whole system in one container
```

Each simulated name server binds its own loopback address (`127.0.0.10`, `127.0.0.20`, …) on a shared port, mirroring the real Internet where every name server owns a public IP on port 53. This matters for correctness: a DNS referral carries IP addresses only, never port numbers.

---

## Background

Built as a Computer Networks activity at BNM Institute of Technology, Bengaluru (VTU).

The security layer — DNSSEC, EDNS(0), DoT, DoH and the threat detector — was added afterwards, and the commit history keeps the two apart.

**Honest limitations.** NSEC and NSEC3 are not implemented, so a name that does not exist is reported as `INSECURE` rather than *provably* absent — the resolver cannot distinguish "this zone says nothing is here" from "somebody removed the answer". Only RSASHA256 (algorithm 8) is supported; ECDSA and Ed25519 are not. The resolver validates signatures itself but does not pass `RRSIG` records on to DO clients. The TLS certificate is self-signed and must be pinned. DoH runs on HTTP/1.1, so each query pays for its own connection; HTTP/2 multiplexing is what real DoH clients use to avoid that, and the measured 67.8 ms is the cost of not having it.

## License

MIT — see [LICENSE](LICENSE).
