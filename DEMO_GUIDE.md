# RootTrail — Demo & Viva Guide

**One-line pitch:** *"I built DNS, the Internet's phone book, from scratch: the root server, the TLD servers, the authoritative servers and a caching recursive resolver, all on raw Java sockets. It speaks the real protocol, so Windows' own `nslookup` talks to it."*

---

## Before you walk in (do this the night before)

- [ ] `java -version` shows 17+; VS Code opens the folder and shows **Java: Ready**
- [ ] Run **▶ RootTrail DEMO with WAN delays** once, open the dashboard, and resolve 2–3 names, so you know it works on *your* laptop
- [ ] Stop it. Then start it fresh in class, so the cache is empty and the first lookup shows the full walk
- [ ] Arrange the screen: **dashboard on the left, the two VS Code terminals on the right**
- [ ] Have `README.md` and `src/roottrail/Resolver.java` open in tabs (for code questions)
- [ ] Increase the VS Code terminal font (`Ctrl+=`) so the back row can read it

---

## The 7-minute demo

### 1. Set the stage (30 s)
**Show:** the Mini-Internet terminal with 7 servers listed.

> "Every time you open a website, your computer asks DNS for the IP address. That one question can travel through 3–4 different servers worldwide. I rebuilt that whole system. This terminal is a miniature Internet: a root server, the `.in` and `.com` registries, the `ac.in` academic registry, and authoritative servers for bnmit.in, vtu.ac.in and example.com. Each has its own IP address, like the real ones. The real root server *a.root-servers.net* is 198.41.0.4; mine is 127.0.0.10."

### 2. The cold lookup, the main moment (1 min)
**Do:** in the dashboard, click the **exam.vtu.ac.in · 4 levels + CNAME** chip.
**Show:** the trail animating across the screen, and the server terminal logging each hop.

> "The cache is empty, so my resolver starts at the root. Root doesn't know the answer, but it knows who handles `.in`: that's a **referral**. `.in` refers us to `ac.in`, `ac.in` refers us to `vtu.ac.in`, and only that server is **authoritative**. It returns a CNAME, exam points to results, plus the final IP. Four servers, each queried over UDP with recursion turned off. That's **iterative resolution**."

### 3. The cache (45 s)
**Do:** click *Resolve* again on the same name.

> "Same question again: zero network traffic. It's answered from my TTL cache in microseconds instead of milliseconds."

**Point at** the KPI tiles *Avg resolved* vs *Avg from cache* and the **speed-up ×** (about 2000× with WAN delays).

> "That's why your second visit to a website feels instant."

### 4. TTL, the cache expiring on its own (45 s)
**Do:** click **results.bnmit.in · 20 s TTL**. Point to the cache table on the right, where the TTL bar counts down live.

> "Every record carries a Time-To-Live chosen by the domain owner. This one is 20 seconds. Watch it count down. At zero the entry is evicted and the next query goes back to the network. Notice it then needs only **one** hop, not three, because I still have the `bnmit.in` name-server record cached for an hour."

### 5. UDP vs TCP (45 s)
**Do:** click **bigtxt.bnmit.in TXT · TCP fallback**. Show the server terminal line `[TC=1: 832 B > 512 B, retry over TCP]`.

> "DNS uses UDP because it's one small question and one small answer: no handshake, fast. But classic DNS over UDP is capped at **512 bytes**. This record is 832 bytes, so the server sets the **TC (truncated) bit**. My resolver sees it and repeats the query over **TCP**, with a 2-byte length prefix because TCP is a stream. Both protocols, same port, exactly as RFC 1035 says."

### 6. Errors and security (45 s)
**Do:** click **nosuchhost.bnmit.in**, then click it again; then click **ads.example.com**.

> "A non-existent name gets NXDOMAIN, and I cache *that* too. That's negative caching, RFC 2308, so a typo doesn't hammer the servers. The second click comes from cache. And this one is on my blocklist, so it never leaves the machine and gets the sinkhole 0.0.0.0. That's how ad blockers like Pi-hole work."

> "For security, every upstream query uses a **random transaction ID and a random source port**, and replies that don't match are dropped. That's the defence against DNS cache poisoning, the Kaminsky attack of 2008."

### 7. It's the real protocol (45 s), the credibility moment
**Do:** in a VS Code terminal:
```
nslookup -port=1053 www.bnmit.in. 127.0.0.1
.\dig.bat exam.vtu.ac.in +trace
```
> "That's Windows' own nslookup, which I didn't write, talking to my server. It works because I implemented the exact byte format, including name compression. And `+trace` makes my client walk the tree itself, the way the real `dig` tool does."

### 8. Close (30 s)
**Show:** the load-test chart in the report (~20,000 queries/second, zero errors at 64 concurrent clients).

> "It handles around 20,000 queries a second with a thread pool, and it can switch to the real Internet's 13 root servers with one flag. Everything is JDK only: DatagramSocket, ServerSocket and Socket, no libraries."

---

## Viva questions with crisp answers

| Question | Answer | Where in code |
|---|---|---|
| **Why does DNS use UDP?** | One request, one reply, usually < 512 B. No 3-way handshake means half the round trips and no per-connection state on the server, so it scales to millions of clients. | `Resolver.ask()` |
| **When does DNS use TCP?** | When an answer is larger than 512 B the server sets TC=1 and the client retries over TCP; also for zone transfers. TCP messages carry a 2-byte length prefix because TCP is a byte stream with no message boundaries. | `Resolver.askTcp()`, `AuthServer.tcpLoop()` |
| **Recursive vs iterative?** | The client sends *one recursive* query (RD=1) to the resolver. The resolver performs *iterative* queries (RD=0) to root, TLD and authoritative servers, following referrals itself. | `Resolver.resolveInto()` |
| **What is a referral?** | A reply with no answer and AA=0, carrying NS records in the AUTHORITY section ("ask these servers instead") and their IPs in ADDITIONAL. | `Zone.resolve()`, step 2 |
| **What is glue and why is it needed?** | The IP of a name server whose name lies *inside* the zone it serves. Without it you'd need `ns1.bnmit.in` to find `bnmit.in`, a circular dependency. | `Zone.addGlue()` |
| **What is the bailiwick check?** | Only accept glue for names the referring server is actually responsible for. Otherwise a malicious server could inject a fake IP for any domain. | `resolveInto()`, step 3c |
| **AA flag?** | Authoritative Answer: set only by the server that owns the zone. Cached answers from a resolver have AA=0. | `Zone.resolve()` |
| **What is TTL?** | Seconds a record may be cached, set by the zone owner. RootTrail rewrites the TTL in each cached answer to the *remaining* time. | `DnsCache.getRecords()` |
| **Negative caching?** | Caching "this name doesn't exist" for the SOA minimum (RFC 2308), so repeated typos don't reach the servers. | `DnsCache.putNegative()` |
| **NXDOMAIN vs NODATA?** | NXDOMAIN: the name doesn't exist. NODATA: the name exists but not with that record type (e.g. AAAA missing). Both return SOA for the negative TTL. | `Zone.resolve()` |
| **What is name compression?** | A repeated domain suffix is replaced by a 2-byte pointer (top bits `11` + 14-bit offset) to its first occurrence, which saves bytes so more fits in 512 B. | `DnsMessage.writeName()` / `readName()` |
| **How do you stop cache poisoning?** | Random 16-bit transaction ID + random source port (a new socket per query), plus a check that the reply's ID *and* question match. Mismatches are dropped and counted. | `Resolver.ask()`, `matches()` |
| **How is concurrency handled?** | A fixed thread pool: one UDP receive loop hands each datagram to a worker; TCP connections are accepted and served by the pool. The cache is a `ConcurrentHashMap`. | `Resolver.serve()` |
| **Why give each server its own 127.0.0.x IP?** | Referrals carry IP addresses only, never ports, so to behave like the real Internet (everyone on port 53) each server needs its own address. All of `127.0.0.0/8` is loopback. | `Net.java` |
| **What happens if a server is down?** | Each query times out (1.5 s) and the resolver tries the next server in the NS set. If all fail it returns SERVFAIL. | `resolveInto()` loop |
| **CNAME pointing to another zone?** | The resolver adds the CNAME to the answer and *restarts* resolution for the target from the closest known zone cut (`library.bnmit.in` → `cdn.example.com`: 6 hops). | `resolveInto()`, step 3b |
| **Which OSI/TCP-IP layer?** | DNS is an application-layer protocol; RootTrail uses the transport layer (UDP and TCP) through the socket API. | — |
| **Difference from a normal file-transfer or chat project?** | Those invent their own message format. RootTrail implements a real Internet standard byte for byte and interoperates with tools it has never seen. | — |
| **What stops an attacker forging an answer?** | DNSSEC. Each zone signs its records; the resolver checks every signature against a chain that starts at one root key it trusts outright. `--tamper` changes a record after signing: validating, it returns SERVFAIL; with `--no-dnssec`, it serves the forged address. | `DnsSec.java`, `Validator.java` |
| **What is a DS record for?** | A zone can't vouch for itself — anyone can sign their own data. The *parent* publishes a hash of the child's key, so trust flows down the same tree delegation does. | `DnsSec.makeDs()` |
| **Why must names be lower-cased and uncompressed when signing?** | A signature covers bytes, so signer and verifier must agree on exactly which bytes. A compression pointer depends on where the record sits in a message, which the signer can't know (RFC 4034 §6). | `DnsSec.canonicalRdata()` |
| **INSECURE vs BOGUS?** | INSECURE: the zone publishes no signatures — that's most of the Internet, and it isn't an attack. BOGUS: signatures exist and don't verify. Only BOGUS gets SERVFAIL. | `Validator.validate()` |
| **DNSSEC encrypts DNS, right?** | No — it signs, it doesn't hide. Every name is still clear text on the wire. DoT (RFC 7858) and DoH (RFC 8484) encrypt the channel; they're separate problems with separate answers. | `Encrypted.java` |
| **What does EDNS(0) solve?** | The 1987 header has no spare bits and caps a UDP reply at 512 bytes. EDNS(0) adds an OPT pseudo-record carrying a larger buffer size and the DO bit that asks for signatures. | `Edns.java` |
| **Why is encrypted DNS faster than UDP in your results?** | On a *reused* DoT session, 0.626 ms vs UDP's 1.655 ms — UDP pays socket setup every query while the TLS session is already open. Encryption isn't the cost; the handshake is, and a real client pays it once. | `Bench.transports()` |
| **You found a 44 ms stall. How?** | The median was 44 ms but the minimum was 1.9 ms — bimodal, so not noise. It was Nagle's algorithm holding a small reply while the peer's delayed ACK waited for it. `setTcpNoDelay(true)` took it to 0.626 ms, a 70× fix. | `Encrypted.handleDot()` |
| **How do you catch malware domains that aren't on any blocklist?** | A blocklist only holds names already known bad. Malware generates fresh ones daily. Two statistical signals instead: a bigram language model scoring how "generated" a name looks, and per-client NXDOMAIN bursts. | `Dga.java` |
| **Why not just block low-scoring names?** | At the chosen threshold it misses 1 in 5, and silently dropping real domains on a statistical guess is worse than not trying. The score is logged as evidence, not enforced. | `Dga.java` |
| **What would you add next?** | NSEC/NSEC3 for *proof* that a name doesn't exist — without it NXDOMAIN is INSECURE, not provably absent. Then ECDSA and Ed25519 algorithms, HTTP/2 for DoH, and prefetching popular names before their TTL expires. | — |

---

## If something goes wrong in class

- **"Address already in use"**: an old run is alive. Press ■, close all terminals, and start again.
- **Dashboard won't load**: the resolver terminal must show `live dashboard : http://127.0.0.1:8053/`.
- **A query hangs**: the Mini-Internet terminal isn't running. Start config 1 first, then 2.
- **Fallback plan**: the report has screenshots of every step (`docs/figures/`). You can present from those.
