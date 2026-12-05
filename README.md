# Traefik DDNS allowlist

A standard-library-only Go middleware plugin for Traefik's Yaegi runtime. Module:
`github.com/sherbibv/traefik-ddns-allowlist`; package: `traefik_ddns_allowlist`.

**Review/testing stage. No production cutover is implied.** Keep this repository
private until explicit approval to publish. The current distribution method is a
local plugin mounted into Traefik, not an authenticated public plugin proxy.

## Security model

- Default identity is **only the TCP socket peer** (`http.Request.RemoteAddr`).
  Forwarded headers are ignored unless header mode is explicitly enabled.
- The allowlist is the union of explicitly configured static public IPs/CIDRs and
  unexpired per-host DNS snapshots. Empty means **403 Forbidden**, never allow-all.
- DNS runs at startup and in a background ticker, **never on the request path**.
  Each hostname gets a separate `context.WithTimeout` and uses
  `net.DefaultResolver.LookupIPAddr` (A and AAAA). Hosts are resolved sequentially;
  one host's error does not skip the others. Startup can take up to approximately
  hostname-count × lookup-timeout; cancellation ends outstanding lookups.
- DNS errors, empty results and results containing no eligible addresses are
  operational failures, **not construction errors**. They leave that host's last
  successful snapshot unchanged. Startup failures still construct a denying
  middleware, and later refreshes can recover without a config reload.
- Each successful host lookup replaces that host's entire snapshot. Old addresses
  do not accumulate. Every request checks the age of each host's last success,
  including while refresh is stalled. At age **>= staleGraceSeconds**, it denies
  those DNS-derived addresses. Grace is a maximum age since success, not an extra
  period added after a failed lookup. Static entries do not expire.
- **No persisted state.** After a restart or middleware recreation, DNS must
  succeed again before any DNS-derived entry is allowed; explicitly configured
  static entries are the only exception. A restart during a DNS outage therefore
  denies DNS-only clients even if they had been allowed before restart.
- Configuration slices and DNS answer IP bytes are copied. DNS I/O does not hold
  the request-state lock. Snapshots are synchronized and never mutated in place.
- Only snapshot changes and generic lookup errors are logged with `log` from the
  Go standard library. No request logs, header values, bodies, hostnames, resolved
  addresses, or raw resolver errors are emitted by this plugin. Repeated lookup
  errors can log once per failed host per refresh.
- DNS is an authorization dependency: anyone able to alter the configured DNS
  records/resolver can authorize a different public address. This is not a DNSSEC
  validator, user-authentication mechanism, rate limiter, or proxy-origin filter.

### Address policy

DNS answers must be global unicast and must not be private, loopback, link-local,
multicast, unspecified, scoped (`Zone`), documentation, CGNAT, benchmark, or the
other conservative special-use ranges listed in `allowlist.go`. IPv6 is restricted
to `2000::/3`, excluding `2001::/23`, `2001:db8::/32`, `2002::/16` and `3fff::/20`.
This deliberately excludes some special-purpose globally routed addresses; it is
not a dynamically updated IANA reachability database. Unsafe DNS answers are
filtered individually; safe answers from the same lookup remain eligible.

`sourceRangeIPs` follows the same public-address policy. A CIDR that includes any
excluded space is rejected, even if its first address is public. Consequently
private networks and documentation networks cannot be used as static allowlist
fixtures. `trustedProxyCIDRs` is a different trust boundary and may include private
networks; use the narrowest actual proxy ranges, never a catch-all network.

## Configuration

| Key | Type | Default | Meaning |
| --- | --- | --- | --- |
| `sourceRangeHosts` | string list | empty | DNS hostnames; not URLs, IP literals or host:port strings. ASCII labels; use punycode for IDNs. A trailing dot is accepted. |
| `sourceRangeIPs` | string list | empty | Explicit public IPv4/IPv6 addresses or CIDRs. |
| `refreshIntervalSeconds` | integer | `60` | Background ticker interval. |
| `lookupTimeoutSeconds` | integer | `6` | Independent per-host DNS deadline. |
| `staleGraceSeconds` | integer | `3600` | Maximum age of DNS-derived permission since last success. |
| `xForwardedForDepth` | integer | `0` | Zero: socket peer only. Positive: select XFF address counting from the **right**, starting at one. |
| `trustedProxyCIDRs` | string list | empty | Required when depth > 0. Direct socket peer must match one of these CIDRs. |

Zero duration values use the documented defaults, including when a caller passes
`&Config{}`. Negative values, duration overflow, malformed static addresses/CIDRs,
malformed hostnames, invalid proxy CIDRs and header depth without proxy trust are
configuration errors. Choose grace longer than a full refresh cycle, accounting
for all hostname lookup timeouts and expected DNS outages. Small grace values can
intentionally cause intermittent denial between successful refreshes.

### Forwarded-header mode: explicit trust is mandatory

For depth `1`, `X-Forwarded-For: client, proxy` selects `proxy`; depth `2` selects
`client`. Selection does **not** automatically skip trusted ranges. Multiple XFF
header fields are joined in received order. Every chain element must be a bare
IPv4/IPv6 address (surrounding whitespace is allowed). Missing, empty, malformed,
scoped, host:port or too-short chains deny. Untrusted socket peers deny even if the
socket address itself is on the source allowlist. There is no socket fallback in
header mode. `Forwarded`, `X-Real-IP` and vendor-specific headers are ignored.

The immediate proxy must sanitize/overwrite inbound headers and append a known
chain. Configure Traefik entrypoint `forwardedHeaders.trustedIPs` correctly as well;
never enable `forwardedHeaders.insecure` to make this work. Verify the actual chain
visible to middleware: Traefik may sanitize forwarded headers before plugins run,
and its own hop is not necessarily appended yet. Do not copy a depth blindly.

**Keep a separate Cloudflare-only/socket-peer middleware or firewall rule when
using Cloudflare.** Forwarded-header trust is not that peer filter. This plugin's
proxy CIDRs authorize who may assert the selected identity; they do not prove
that the request reached the origin through a particular CDN zone or hostname.

## Current private/local installation (isolated tests first)

Mount or copy the reviewed repository so that the source is available inside the
Traefik container at:

```text
/plugins-local/src/github.com/sherbibv/traefik-ddns-allowlist/
  go.mod
  allowlist.go
  .traefik.yml
```

Traefik's working directory must contain `plugins-local` (commonly `/` in the
container); adapt the mount destination if using a different working directory.
The static configuration in `examples/static-local.yml` is:

```yaml
experimental:
  localPlugins:
    ddnsallowlist:
      moduleName: github.com/sherbibv/traefik-ddns-allowlist
```

Do **not** declare the same plugin alias under both `plugins` and `localPlugins`.
Local code is interpreted directly and needs no plugin-download credentials.
Do not put GitHub tokens in Traefik configuration or plugin proxy URLs. Obtain the
private source through an authorized checkout outside Traefik, then mount it
read-only. Keep local plugin code under the same change-control as Traefik itself.

Dynamic configuration (`examples/dynamic.yml`):

```yaml
http:
  middlewares:
    home-ddns:
      plugin:
        ddnsallowlist:
          sourceRangeHosts:
            - home.example.org
            - office.example.org
          sourceRangeIPs: []
          refreshIntervalSeconds: 60
          lookupTimeoutSeconds: 6
          staleGraceSeconds: 3600
```

Attach `home-ddns@file` to a test router explicitly. The example hostnames are
placeholders, not production values; replace them only in private runtime
configuration. The default example does not trust any forwarded headers. Existing
middleware/router configuration should not be changed until isolated integration
and security review are complete. Mounting source alone does not activate a
plugin: Traefik must load the static declaration and router middleware reference.

### Future public distribution (only after approval)

If the repository is explicitly approved for publication and the plugin's
version has been released and is available through Traefik's plugin distribution
service, replace the local declaration with version-pinned remote loading:

```yaml
experimental:
  plugins:
    ddnsallowlist:
      moduleName: github.com/sherbibv/traefik-ddns-allowlist
      version: vX.Y.Z # replace with an actually published, reviewed tag
```

This is not a claim that a public release or catalog entry currently exists.
Private GitHub visibility is not made compatible with the public catalog by
adding credentials to the configuration. The manifest's `localhost` test data
intentionally initializes a denying middleware (local addresses are ineligible).

## Development and verification

Public Traefik entrypoints:

```go
func CreateConfig() *Config
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error)
```

Go module language version is 1.22; no external dependencies, generics, unsafe,
custom resolver interfaces or persistence are used. Unexported resolver/clock and
ticker-channel seams make unit tests deterministic without external DNS.

```sh
go test ./...
go test -race -count=1 ./...
go vet ./...
```

Tests exercise allow/deny, exact IPv6 matching, unsafe DNS results, startup outage,
independent hosts, grace expiry without refresh, hung lookup/request isolation,
recovery, proxy/header spoofing, config validation, copied inputs, logging,
background cancellation, and concurrent requests/refreshes.

Target is Traefik v3.8.0 with Yaegi. An isolated real-Traefik run has passed
15 integration checks covering startup DNS outage, recovery, independent hostname
updates, last-good grace and expiry, complete DNS outage, allowed/denied visitors,
missing/malformed headers, and proxy-header spoof resistance. This is not a
production cutover or a complete compatibility guarantee across Traefik versions.
Native unit tests additionally exercise exact IPv6 matching and lifecycle cancellation.

To repeat the integration suite, install Go, Python 3 and Docker, then run:

```sh
python3 integration/run.py
```

The fixture starts its own DNS server and HTTP backend inside a disposable Traefik
container with `--network none`, no published ports, read-only filesystem and a
pinned linux/amd64 image digest. It does not use external DNS or production
configuration. Deliberate DNS failures produce expected test logs. GitHub Actions
runs both race-checked unit tests and this real-Traefik suite.

Do not replace or disable any existing updater until separately authorized.
