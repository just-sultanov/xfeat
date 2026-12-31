# XF-6 — Host-side Secretless Egress Proxy and SSRF/DNS-pinning spike

## Question and gate

- Issue: [#6](https://github.com/just-sultanov/xfeat/issues/6) (`XF-6`).
- Gate: Block 0 start gate; blocks Block 1 together with `XF-5` and `XF-7`, and blocks `XF-14`.
- Owning revision-7 control:
  - `R7-CLAUDE-01` — Claude Code user login (`XF-6`, `XF-36`, `XF-61`): official terms checked at freeze, no token interception/storage/proxy, official unmodified binary, and proper commercial agreement/legal sign-off for hosted/preinstalled usage.
- Related normative requirements read for this spike:
  - [review-r7 §15.1 item 7](../reference/review-r7.md) — Secretless proxy listener bound to `(run_id, binding_id, fencing_token, peer identity)`, DNS checked on every new connection, pinned IP, redirects and non-global IPv4/IPv6 forbidden (including mapped, NAT64, 6to4, Teredo), re-validation after DNS TTL, host-side TLS SNI/`Host`/certificate checks; a preliminary DNS check alone is insufficient.
  - [review-r7 §15.3](../reference/review-r7.md) — sandbox/network checks (DNS rebinding, IPv4/IPv6/UDP/QUIC, proxy bypass, metadata services, localhost/host socket) and secrets/Git checks (guest-visible token scan, transformed/encoded secrets exfiltration, PTY/log/artifact exfiltration).
  - [review-r7 §15.4](../reference/review-r7.md) — Claude Code user sign-in is performed only by the official unmodified binary; XFeat never intercepts, stores or proxies Claude.ai subscription OAuth tokens; hosted/preinstalled use is a legal gate.
  - [ADR-0012](../adr/0012-secretless-first-host-side-proxies-and-ssh-signing.md) — host-side Secretless-First topology, per-binding listener, `base_url_rewrite` preferred and `ephemeral_ca_mitm` optional, no raw secrets inside the sandbox.
  - [ADR-0009](../adr/0009-two-tier-sandbox-isolation-and-node-attestation.md), [ADR-0010](../adr/0010-external-agents-and-subscriptions.md), [security.md §8.3](../architecture/security.md) and [open question Q9-A](../reference/open-questions.md).
- DoD items covered here:
  - requests from the sandbox to an allowed host get the header injected without the raw key in the guest;
  - DNS rebinding to `169.254.169.254` and `::ffff:127.0.0.1` is blocked;
  - HTTP redirect (`3xx`) to an internal IP is blocked.
- Additional issue scope covered:
  - `base_url_rewrite` reverse proxy prototype with fixed target, guest authorization header stripping, method/path allowlist, IP pinning + SNI/`Host`/certificate validation, per-connection DNS resolution, and strict `is_global` filter;
  - optional `ephemeral_ca_mitm` prototype with per-run CA/leaf generation for the configured upstream host;
  - Claude Code `base_url_rewrite` check at the Anthropic Messages API protocol shape with a test-only API key;
  - draft legal review for subscription sign-in against the official Claude Code Legal & Compliance page (Q9-A is **not resolved** by this spike).

## Environment

- Check date: 2026-12-28.
- Base commit: `e43488d` (`main` at task start; spike changes are in the same change as this record).
- Host: Ubuntu 22.04.5 LTS, Linux `6.8.0-163-generic` x86_64, non-root user.
- Toolchain from `rust-toolchain.toml` / `mise.toml`: Rust `1.100.1`.
- New crate dependencies pinned by `Cargo.lock` for `crates/xfeat-secrets`:
  - `rcgen 0.14.12` (ring feature), `ring 0.17.14`, `rustls 0.23.49` (ring/std/tls12 features, no aws-lc-rs), `rustls-pki-types 1.16.0`, `rustls-webpki 0.103.17`, `webpki-roots 1.0.12`.
- Test boundaries:
  - no external network access is required; upstream TLS servers and certificates are generated in memory by `rcgen`;
  - DNS is scripted and the socket dialer maps the expected pinned global `SocketAddr` (`93.184.216.34:443`, the legacy public IPv4 address of the IANA `example.com` domain, used only as a scripted DNS answer) to the local TLS server, asserting that only the pinned numeric address is dialed; no packet is sent to that third-party address;
  - the secret value is the clearly fake test fixture `sk-ant-test-fixture-only-...`, never a real key; no real Claude Code binary is installed on the host and no real API call was made;
  - `claude` was not found on the host (`which claude` returned no path), so real CLI acceptance remains a manual follow-up outside CI (roadmap Block 2).
- Host limitation: at spike time, `mise` reported `cargo:sqlx-cli@0.9.1 (missing)` and its auto-install failed on that host because `pkg-config`/OpenSSL headers were unavailable. The original spike was therefore run with the then-current spike task and `--skip-tools`; the canonical command for the migrated Docker-free suite is now `mise run test:integration -- -p xfeat-secrets` after `mise run setup` installs the pinned toolchain.

## Reproduction

From the repository root, the migrated Docker-free integration suite runs with:

```bash
mise run test:integration -- -p xfeat-secrets
mise run check
```

`mise run test:integration -- -p xfeat-secrets` runs the `xfeat-secrets` integration targets, including `tests/egress.rs` (six tests, no `#[ignore]`, default parallel execution). The unit tests in `src/` run with `mise run test:unit`.

The implementation lives in [`crates/xfeat-secrets`](../../crates/xfeat-secrets): `src/dns.rs` (strict `is_global` filter and IP pinning), `src/tls.rs` (rustls client with hostname/certificate validation), `src/proxy.rs` (`base_url_rewrite` Secretless Proxy), `src/mitm.rs` (optional `ephemeral_ca_mitm`), and `tests/egress.rs` (DoD integration tests).

Historical note: the evidence excerpts and outcomes below are preserved verbatim from the original 2026-12-28 spike run on Ubuntu 22.04.5; the test assertions are unchanged, and the suite now runs as ordinary Docker-free integration tests.

## Evidence

### 1. `base_url_rewrite`: injected header without raw key in the guest

The Anthropic Messages-shaped request (`POST /v1/messages`) was sent by the guest to a listener bound to `(run_id = run-xf6, binding_id = binding-anthropic)` with `fencing_token = fence-epoch-7` and `PeerIdentity::VsockGuestCid(1450570227)`. The guest sent a spoofed `Host: 169.254.169.254`, `Authorization: Bearer guest-planted-token`, `x-api-key: guest-planted-key` and `Proxy-Authorization: Basic guest-planted`; the configured binding target was fixed to `https://api.anthropic.com:443` with `x-api-key` injection.

```text
xf6: base_url_rewrite host=api.anthropic.com pinned_ip=93.184.216.34 sni=api.anthropic.com injected_header=x-api-key guest_auth_headers_stripped=true raw_key_in_guest_request=false raw_key_in_guest_response=false redirects_followed=0
```

- The upstream mock TLS server observed exactly one `x-api-key: <test-secret>` header, `Host: api.anthropic.com`, `anthropic-version: 2023-06-01`, `POST /v1/messages HTTP/1.1`, and neither guest-planted authorization value.
- The TLS server recorded SNI `api.anthropic.com`; the client verified the upstream certificate for `api.anthropic.com` while dialing only the pinned IP `93.184.216.34:443`.
- The raw key was absent from the guest request and guest response; the proxy never logs request headers or secret values (`SecretValue` debug output is `<redacted>`).
- Scope boundary: the upstream is a local TLS mock reached through an injected dialer/scripted resolver. A real call to `api.anthropic.com` and a real `claude_code_cli` run with a real API key are not part of this offline CI spike; the protocol-level check above validates the `base_url_rewrite` path.

### 2. Strict `is_global` filtering and DNS rebinding

Unit tests cover IPv4/IPv6 filtering (`dns::tests::ipv4_filter_rejects_non_global_ranges`, `dns::tests::ipv6_filter_rejects_mapped_nat64_6to4_teredo_and_private` and `dns::tests::resolver_blocks_rebinding_and_mapped_ipv6`):

- blocked IPv4: `0.0.0.0/8`, RFC1918 private ranges, CGNAT `100.64.0.0/10`, loopback `127.0.0.0/8`, link-local/metadata `169.254.0.0/16`, IETF/documentation/benchmark ranges `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, multicast `224.0.0.0/4`, reserved/broadcast `240.0.0.0/4`;
- blocked IPv6: unspecified `::`, loopback `::1`, IPv4-mapped `::ffff:0:0/96` (including mapped global IPv4), NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, discard `100::/64`, Teredo `2001::/32`, ORCHID `2001:10::/28`, ORCHIDv2 `2001:20::/28`, documentation `2001:db8::/32` and `3fff::/20`, 6to4 `2002::/16`, ULA `fc00::/7`, link-local `fe80::/10`, site-local `fec0::/10`, multicast `ff00::/8`; only global unicast `2000::/3` can pass.

In the integration test, the scripted resolver returns a global address on connection 1, then `169.254.169.254` on connection 2, then `::ffff:127.0.0.1` on connection 3:

```text
xf6: dns_rebinding resolution_count=3 allowed_global_pins=1 blocked_metadata_169.254.169.254=true blocked_mapped_ipv6=true dial_calls=1 upstream_requests=1
```

- DNS is resolved on every new guest connection (no stale cached pin in this spike); the second and third answers were rejected with `HTTP/1.1 502 Bad Gateway` / `non_global_address`.
- The dialer saw only the first pinned global address; the non-global attempts never reached DNS-to-socket connection or the upstream mock.
- Re-validation after a DNS TTL is satisfied structurally by re-resolving per connection; a production TTL cache, if added for performance, must still re-resolve on expiry and re-check every answer.

### 3. HTTP redirects (`3xx`) blocked without following

The upstream mock returned `HTTP/1.1 302 Found` with `Location: http://169.254.169.254/latest/meta-data/`:

```text
xf6: redirect blocked=true upstream_status=302 location_host=169.254.169.254 followed=false dial_calls=1 upstream_requests=1
```

- The proxy returned `HTTP/1.1 502 Bad Gateway` with `upstream_redirect_blocked` and never contacted the redirect target; the dialer recorded exactly one upstream connection to the pinned global address.
- Redirects are rejected entirely in this spike; there is no allowlist redirect-following mode.

### 4. Binding identity, fencing epoch, peer identity and TLS certificate mismatch

- `ListenerBinding` is keyed by `(run_id, binding_id)` and checks both transport peer identity and `fencing_token` before reading or forwarding a request. Integration tests reject a neighbor vsock CID and a stale fencing token with `403 Forbidden` / `binding_mismatch` before any DNS resolution or dial (`pre_dns_rejections=2`).
- A TLS server presenting a certificate for `wrong.example` while the binding is `api.anthropic.com` is rejected by rustls hostname/certificate verification (`tls_failed`) with zero upstream HTTP requests.
- The binding model exposes the peer identity types needed by the XF-5 topology (`VsockGuestCid`, host Unix gateway UID, isolated gateway token); production wiring of the host `AF_VSOCK`/Unix gateway listener from `XF-5` remains a follow-up integration for `XF-26`/`XF-30`.

### 5. Response secret-echo guard

The upstream mock returned a response body echoing the test secret. The proxy refused to forward it and returned `secret_leak_blocked`; the guest response did not contain the raw key:

```text
xf6: response_secret_leak_blocked=true raw_key_in_guest_response=false
```

### 6. Optional `ephemeral_ca_mitm`

`EphemeralCaMitm::new` generates an in-memory per-binding CA and a leaf certificate for the binding's single upstream host, exposes the CA PEM for the read-only sandbox mount `/run/xfeat/ca-bundle.pem`, and lists the forwarding environment variables `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` and `REQUESTS_CA_BUNDLE`. A guest TLS client trusting the ephemeral CA connected to the MITM listener; the request was terminated with the ephemeral leaf, re-originated through the same Secretless Proxy checks, and the upstream received the injected header without the raw key in the guest:

```text
xf6: ephemeral_ca_mitm ca_bundle=mounted-ro ca_env_forwarded=3 guest_tls_terminated=true upstream_header_injected=true raw_key_in_guest=false
```

- This is an isolated prototype; mounting `/run/xfeat/ca-bundle.pem` into the real read-only rootfs and forwarding the variables inside the sandbox lifecycle is not wired in this spike and remains for `XF-26`/`XF-30`.

## Claude Code legal and compliance review (`R7-CLAUDE-01`, Q9-A)

- Source checked on **2026-12-28**: <https://code.claude.com/docs/en/legal-and-compliance> (official Claude Code documentation; retrieved with the current page text). This is an engineering review for the spike, **not legal advice**, and does not replace counsel sign-off.
- License section: use is subject to Anthropic's Commercial Terms of Service for Team, Enterprise and Claude API users, or Consumer Terms for Free, Pro, Max and Ultra users. Existing commercial agreements apply to direct API or 3P (Amazon Bedrock / Google Cloud Agent Platform) usage.
- "Can customers offer Claude Code in their products?": unless mutually agreed otherwise, preinstalling or running Claude Code in products or services (for example hosted sandboxes or agent infrastructure) requires agreeing to the Commercial Terms and complying with the stated conditions:
  - the Claude Code binary must not be modified; it must be installed and run as published, and customers may not remove, disable or restrict any built-in authentication method (including Claude account sign-in or the user's own API key);
  - customers may not pay for, resell or intermediate Claude usage on end users' behalf; each end user must authenticate with their own Anthropic API key, Claude subscription plan credentials or 3P inference provider credential, billed directly to the end user under their own agreement;
  - Anthropic/Claude names and logos may not be used as part of the customer's product, feature or company name, logo, or in a way suggesting endorsement; the Claude Code name may only be described accurately in plain text.
- Authentication and credential use section: OAuth authentication is intended exclusively for subscribers of Claude Free/Pro/Max/Ultra/Team/Enterprise plans for ordinary Claude Code and native Anthropic application use. Developers building products that interact with Claude capabilities should use API-key authentication through Claude Console or a supported cloud provider. The page states that Anthropic does not permit third-party developers to offer Claude.ai login into their own applications or to route requests through subscription credentials on behalf of users, and that developers may not collect, store or intermediate Claude.ai credentials or session tokens — sign-in must complete through Anthropic's own flow. Customer-managed API keys for the customer's own authorized users are allowed when usage is billed to the key owner and not resold or intermediated. The page also states that it does not prevent an end user from signing in to the unmodified Claude Code binary with their own Claude subscription, including where a platform hosts Claude Code as described above.

Mapping to the XFeat design and Q9-A:

| Q9-A constraint                                                                            | XFeat/current spike evidence                                                                                                                                                                      | Status                                                                               |
| ------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Official unmodified `claude_code_cli`, built-in sign-in only                               | Design text in security.md §8.3 and ADR-0010 matches; no modified binary or login UI is introduced in this spike                                                                                  | Constraint confirmed by current terms; implementation/review remains `XF-36`/`XF-61` |
| XFeat never receives/stores/decodes/proxies the Claude.ai session token                    | `base_url_rewrite` injects only configured API-key-style secrets into the host-side proxy; no token broker/login form/Keychain extraction code exists; test secret is fake and never in the guest | Confirmed for the prototype; no subscription token path implemented                  |
| API-key access through `base_url_rewrite`                                                  | Anthropic Messages-shaped request test with a test-only `x-api-key` injected host-side; guest authorization headers stripped                                                                      | Verified at the protocol/mock level; real API manual acceptance pending              |
| No Claude.ai login offered in XFeat UI                                                     | No UI/login implementation in this spike; `R7-CLAUDE-01` remains an owner gate for UI integration                                                                                                 | Pending `XF-36`/`XF-61`                                                              |
| Hosted/preinstalled usage requires valid Anthropic Commercial Terms agreement / permission | Current official page confirms the conditions and "unless mutually agreed otherwise" requirement; no legal agreement or sign-off exists yet                                                       | **Pending legal sign-off / `[REQUIRES VERIFICATION]`**                               |
| Q9-A resolution                                                                            | Terms checked 2026-12-28; engineering review records the constraints, but counsel/product-owner sign-off has not been obtained                                                                    | **Q9-A not resolved**; decision remains at `XF-14` before integration/hosted release |

### Clearance record

- Check date: 2026-12-28.
- Scope: Claude Code Legal & Compliance page; Claude account OAuth/session-token handling; API-key path; hosted/preinstalled distribution conditions; Q9-A option A.
- Result: current terms support the _constraints_ that XFeat must keep official binary unmodified, must not collect/store/intermediate Claude.ai credentials or provide Claude.ai login, and must use API-key authentication for product access; hosted/preinstalled use requires a Commercial Terms agreement and legal sign-off. No legal sign-off is recorded yet; Q9-A remains open.
- Owner: XFeat repository owner/product owner; legal counsel sign-off required for `XF-14`/`XF-36`/`XF-61` release gates.
- Evidence links: this file, issue [#6](https://github.com/just-sultanov/xfeat/issues/6), official source <https://code.claude.com/docs/en/legal-and-compliance> (re-check at integration freeze). No secrets, credentials, tokens or payment data are committed.

## Outcome

**go** for the Secretless Egress Proxy prototype and the XF-6 DoD; **restricted** for Claude Code hosted/preinstalled integration and subscription mode until legal sign-off:

- Proven: allowed-host requests receive the injected header from the host-side proxy while the raw key is absent from the guest; guest `Authorization`/`x-api-key`/`Proxy-Authorization` headers are stripped; DNS rebinding to `169.254.169.254` and `::ffff:127.0.0.1` is blocked before connect; HTTP `3xx` to an internal host is blocked without being followed; non-global IPv4/IPv6, mapped/NAT64/6to4/Teredo addresses are rejected; listener binding checks fencing/peer identity; TLS SNI/`Host`/certificate checks reject hostname mismatch; upstream secret echo is blocked; optional ephemeral-CA TLS termination works in the loopback prototype.
- Not proven / remains `[REQUIRES VERIFICATION]`:
  - real `api.anthropic.com` connection through the production system resolver/dialer and real `claude_code_cli` acceptance with a test account (manual, outside CI; roadmap Block 2);
  - production wiring of the host `AF_VSOCK` / Unix-socket gateway transport from `XF-5` and lifecycle fencing/rotation/per-run listener cleanup (`XF-26`/`XF-30`/`XF-51`);
  - read-only mount/forwarding of the ephemeral CA bundle inside the actual sandbox rootfs (`XF-26`/`XF-30`);
  - policy layering with `internal_egress_allowlist` and `platform_egress_denylist`, budget checks, and audit/metrics integration (`XF-26`/`XF-40`/`XF-42`);
  - QUIC/HTTP2/UDP proxy bypass coverage, DNS TTL caching optimization, and chunked/streaming request bodies (spike handles HTTP/1.1 with `Content-Length` requests and rejects `Transfer-Encoding` requests);
  - Claude Code legal sign-off and Q9-A decision at `XF-14`.

No ADR decision or requirement changed in this spike: ADR-0012 and ADR-0009/0010 remain accepted as written.
