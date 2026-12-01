# cl-tor

A from-scratch **Tor client in Common Lisp.**

The goal is a real, usable Tor client — connect to the live Tor network, build
3-hop circuits, expose a local **SOCKS5** proxy so any program can route through
it, **dial v3 `.onion` services**, and **run your own** — implemented clean-room in
Lisp, with **nothing wrapping C-tor or Arti**. It runs on SBCL today and is written
to stay portable toward
[modus](https://github.com/ynniv/modus) (the bare-metal Lisp OS), where the same
protocol core can sit on the native TCP/TLS/crypto stack instead of SBCL's.

Same recipe as its siblings [cl-nostr](../cl-nostr) and
[cl-consensus](../cl-consensus): implement the protocol from the spec, prove each
layer against official vectors, then validate against the live network.

## ⚠️ Status & disclaimer

**Functional, but research/educational — do not rely on it for anonymity.**
End to end it builds signature-validated circuits with a persistent guard, full
link-cert validation, family/subnet path constraints, and flow control. But it
is a young clean-room implementation that has not been audited or
side-channel-hardened, and anonymity is a correctness property such code can't
yet guarantee. No warranty (see [LICENSE](LICENSE)).

## Status

- **Crypto suite** ✅ — SHA-1/256/3, HMAC-SHA256, HKDF, AES-128-CTR, X25519,
  Ed25519, over `natrium` (pure Lisp). Verified: X25519 vs **RFC 7748**, HKDF vs **RFC 5869**.
- **ntor handshake** ✅ — `ntor-curve25519-sha256-1`: client + server, KEY_SEED/
  AUTH, HKDF expansion to the per-hop keys (Df/Db/Kf/Kb). Full client↔server
  key agreement + AUTH accept/reject.
- **Directory** ✅ — fetch + inflate the microdesc consensus; **validate its
  signatures** against the hardcoded authority v3 identities (from-scratch RSA:
  modexp + DER + PKCS#1) requiring a majority quorum; parse relays + fetch
  microdescriptors (ntor key, Ed25519 id, exit policy); **bandwidth-weighted,
  exit-policy-aware** path selection. *Live: validates the real consensus
  (≥5/9 sigs) and rejects a tampered one.*
- **Link handshake** ✅ — TLS to a relay ORPort; VERSIONS negotiation; CERTS/
  NETINFO; Ed25519 cert chain validated and bound to the TLS cert + consensus
  identity. *Live: completes a v5 handshake with a real guard, validated.*
- **Circuits** ✅ — CREATE2 + EXTEND2 with per-hop AES-128-CTR + SHA-1 onion
  crypto (recognized/digest). *Live: builds real 3-hop circuits on the Tor
  network — the unforgeable ntor KAT.*
- **Streams + SOCKS5** ✅ — RELAY_BEGIN/DATA/END streams with **SENDME flow
  control** (authenticated v1 circuit + stream); a local SOCKS5 proxy (host names
  resolved at the exit — no DNS leak), full-duplex in one readiness loop per
  connection.  Each connection is a thread of its own, started on a named function, that
  owns its link and circuit and asks the **directory owner** for relays over a channel
  (`bobbin`; `src/dirsvc.lisp`): threads share nothing, so `run-proxy` runs on any
  thread of SBCL or modus.  On modus a non-main thread's heap is 16 MB, which the
  consensus does not fit, so there the main thread serves the directory
  (`make-directory`, `serve-directory`, `run-proxy :directory`) while the proxy accepts
  elsewhere.  `inspect/proxy-live-test.lisp` (live network) checks both shapes.
  A CONNECT to a `.onion` name goes to the onion service (introduce + rendezvous,
  `connect-onion`) instead of an exit — on modus too: `connect-onion` asks the directory
  owner for the time period, the responsible HSDirs and its relays, and builds every
  circuit on the connection's own thread; a failure answers Tor's extended reply `0xF2`.
  *Live: `curl` through it reports `{"IsTor":true}`; 10 MB downloads complete and
  the daemon stays up.*
- **Hardening** ✅ — entry-guard **persistence** (one stable guard, saved to
  `~/.cl-tor/guard`); **path constraints** (no two hops share a nickname, /16, or
  relay family); **RSA identity cross-cert** validation in the link CERTS cell
  (certs 2/7, matched to the consensus RSA fingerprint); TLS 1.2 link pinning;
  crash-safe daemon. *Live: real relays pass full cert validation.*
- **Onion services (v3 client)** ✅ — dial `.onion` addresses end to end:
  Ed25519 key **blinding**, the **HSDir** hash ring (time period + shared-random),
  fetch + **two-layer decrypt** of the descriptor (SHAKE256 KDF, SHA3-256 MAC,
  AES-256-CTR), the **hs-ntor** handshake, `ESTABLISH_RENDEZVOUS` + `INTRODUCE1`,
  and the rendezvous splice (a SHA3-256/AES-256 service hop). *Live: `connect-onion`
  reaches DuckDuckGo's onion and pulls back a real HTTP response.*
- **Onion services (v3 host)** ✅ — *be* a `.onion`, not just dial one: from-scratch
  **Ed25519 signing** (standard + blinded-key), **build/sign/encrypt** the descriptor,
  `ESTABLISH_INTRO` at real intro points, **publish** to the responsible HSDirs, and
  serve inbound `INTRODUCE2` → `RENDEZVOUS1` → an end-to-end stream. The enc-key
  cross-cert (curve25519→ed25519) is byte-verified against real descriptors, so the
  service is valid for **any** Tor client. *Live: `run-service` publishes to the real
  HSDirs and our own client connects back end to end; validated against stock Tor.*
  The service belongs to the directory's owner (`start-service`, then `service-step`
  every so often; `run-service` / `serve-service` do the stepping); each intro point,
  each rendezvous and each publish is a thread of its own on a named function, reporting
  back by message — so it runs on modus as on SBCL.  An inbound stream is spliced to a
  local TCP `:target` (Tor's `HiddenServicePort`) or handed to a `:handler` function on
  its rendezvous thread.

**Offline, end to end.** `bin/test` runs `inspect/onion-local-test.lisp` (on `$LISP`,
so `LISP=modus bin/test` for modus) against `inspect/fake-tor-net.lisp`: a directory
authority and nine relays on 127.0.0.1 speaking the real protocol (ntor, relay crypto,
EXTEND2, BEGIN_DIR, intro points, rendezvous joins) over plain TCP
(`link:*plain-links*`, `link:*dial-host*`).  The proxy reaches an exit, an onion
service comes up and publishes, and two `.onion` connections through the proxy reach its
local backend — the same checks on both Lisps.  `inspect/tor-transport-local-test.lisp`, also
run by `bin/test`, dials over cl-transport's `:tor` (cl-tor-transport)
from worker threads, which borrow a slot of the directory the owner shared
(`dsvc:share-directory`) — an exit target and the .onion, one at a time and at once.

## Roadmap

The protocol is built bottom-up; each phase is independently testable, and the
**live network is the unforgeable oracle** (a real CREATE2 only succeeds if ntor
is byte-exact).

1. **Crypto + ntor** ✅ — *done, vector-verified.*
2. **Cells + link handshake** ✅ — *done, live-validated.*
3. **Circuits** ✅ — *done; builds real 3-hop circuits on the live network.*
4. **Directory** ✅ — *done; consensus signatures validated, bandwidth-weighted
   exit-policy-aware selection.*
5. **Streams + SOCKS5** ✅ — *done; `curl` through it reports Tor is in use.*
6. **Hardening** ✅ — SENDME, guard persistence, path constraints (/16 +
   nickname + family), RSA identity cross-cert validation, TLS-1.2 pinning,
   crash-safety.
7. **Onion services (v3 client)** ✅ — key blinding, HSDir ring, descriptor
   decrypt, hs-ntor, INTRODUCE1/rendezvous; `.onion` dialing verified live.
8. **Onion services (v3 host)** ✅ — Ed25519 signing (incl. blinded-key), descriptor
   build/sign/encrypt, ESTABLISH_INTRO, HSDir publish, INTRODUCE2/RENDEZVOUS1; run
   your own `.onion`, validated against stock Tor.

## Layout

```
cl-tor.asd              ASDF system
cl-tor-transport.asd    optional cl-transport backend (dial over Tor / .onion)
src/
  packages              package layout
  util                  bytes / hex / big-endian cell framing
  crypto                the Tor cipher suite over natrium
  ntor                  ntor-curve25519-sha256-1 handshake + key derivation
  directory             consensus fetch + signature validation + path selection
  cell                  fixed/variable cell framing
  link                  TLS link handshake + cert-chain validation
  relay-crypto          per-hop onion crypto (AES-CTR + running digest)
  circuit               CREATE2 / EXTEND2 + relay cell send/recv
  stream                RELAY_BEGIN/DATA/END streams
  dirsvc                the directory owner + DIR-ASK (threads share no directory state)
  socks                 local SOCKS5 proxy onto fresh circuits
  hs-dir                v3 onion HSDir hash ring (time period, SRV, indices)
  hs-desc               v3 descriptor two-layer decrypt + intro points
  hs-intro              hs-ntor + INTRODUCE1 + rendezvous -> connect-onion (client)
  hs-service            build/sign/encrypt the descriptor (service)
  hs-host               ESTABLISH_INTRO + publish + INTRODUCE2/RENDEZVOUS1 -> run-service
  cli                   the cl-tor command: MAIN returns an exit code
inspect/
  offline-test.lisp     crypto + ntor + directory + relay gate
  cli-test.lisp         the command's arguments and usage, in the image
  fake-tor-net.lisp     a Tor network on 127.0.0.1 (directory + 9 relays), for:
  onion-local-test.lisp proxy, onion client and hosting end to end, offline
  tor-transport-local-test.lisp  cl-transport's :tor from worker threads, offline
  onion-local.lisp      runs those two, each in its own process beside a fake network
  *-live-test.lisp      against the real Tor network (by hand; not in bin/test)
bin/
  cl-tor                the SOCKS5 proxy
  test                  every offline test above
```

## Dependencies

SBCL + the org's `natrium` (crypto), `cram` (inflate), `seal` (TLS),
`cl-transport` (sockets) and `bobbin` (channels between threads), plus Quicklisp's
`bordeaux-threads`.  Sibling checkouts beside this one are found by `bin/test` and
`bin/cl-tor`.  The crypto is isolated in `src/crypto.lisp`; natrium and cram are pure
Lisp and run on modus too.

## Quick start

Run the tests (offline; about 15 seconds):

```sh
bin/test
# cl-tor: every test passed
```

Run the proxy and route a request through Tor:

```sh
bin/cl-tor 9050                         # SOCKS5 on 127.0.0.1:9050; bin/cl-tor --help
curl --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip
# => {"IsTor":true,"IP":"185.220.101.22"}
```

Each connection builds its own fresh 3-hop circuit from the live consensus.

Both are Lisp files that run on `$LISP` (default `sbcl`): `LISP=modus bin/test`.  In a
running image, `(cl-tor.cli:main '("--help"))` is the same command without a process.
The tests against the live network need it, so they stay out of `bin/test`:
`$LISP --script inspect/proxy-live-test.lisp`, `$LISP --script inspect/onion-live-test.lisp`.

## License

MIT.
