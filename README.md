# Traefik DDNS allowlist

A standard-library-only Go middleware plugin for Traefik's Yaegi runtime. Module:
`github.com/sherbibv/traefik-ddns-allowlist`; package: `traefik_ddns_allowlist`.

**Released: [v1.0.0](https://github.com/sherbibv/traefik-ddns-allowlist/releases/tag/v1.0.0).**
The repository is public. Use the reviewed local-source mode or version-pinned
remote loading after verifying the tag is available through Traefik's registry.
A GitHub release or Go module proxy response alone does not establish that
Traefik's plugin registry has indexed the version.

## Security model

- Default identity is **only the TCP socket peer** (`http.Request.RemoteAddr`).
  Forwarded headers are ignored unless header mode is explicitly enabled.
- The allowlist is the union of explicitly configured static public IPs/CIDRs and
  unexpired per-host DNS snapshots. Empty means **403 Forbidden**, never allow-all.
- Construction validates configuration and restores bounded local state, then returns
  **without waiting for DNS**. A background worker immediately refreshes and then
  uses a ticker; DNS is **never on the request path**. Each hostname gets a
  separate `context.WithTimeout` and uses `net.DefaultResolver.LookupIPAddr`
  (A and AAAA). Hosts are resolved sequentially; one host's error does not skip
  the others. Cancellation ends outstanding lookups and prevents their publication.
- DNS errors, empty results and results containing no eligible addresses are
  operational failures, **not construction errors**. They leave that host's last
  successful snapshot unchanged. Startup failures still construct a denying
  middleware, and later refreshes can recover without a config reload.
- Each successful host lookup replaces that host's entire snapshot. Old addresses
  do not accumulate. Every request checks the age of each host's last success,
  including while refresh is stalled. At age **>= staleGraceSeconds**, it denies
  those DNS-derived addresses. Grace is a maximum age since success, not an extra
  period added after a failed lookup. Static entries do not expire.
- Persistence is **optional and disabled by default** (`stateDirectory: ""`).
  Without it, restart/recreation denies DNS-only clients until DNS succeeds.
  With it, eligible unexpired disk snapshots can authorize during a DNS outage
  after reload/restart. Restoration **never renews the last-success timestamp**.
  Missing, corrupt, unsafe, expired or future state cannot grant permission.
  See the dedicated-directory requirements below before opting in.
- Configuration slices and DNS answer IP bytes are copied. DNS I/O does not hold
  the request-state lock. Snapshots are synchronized and never mutated in place.
- Freshness transitions, address-set changes and generic error/recovery events
  use the standard-library logger. Unchanged successes and repeated identical
  failures are quiet. Each line contains a bounded sanitized middleware name
  and opaque hostname fingerprint, never DNS names, IPs, paths, request/header
  data, credentials or raw resolver/filesystem errors. Treat middleware names
  as non-secret configuration identifiers; do not put credentials in names.
  Freshness is `healthy` after success, `stale` after failure/restore while still
  eligible, and `expired` when permission reaches its maximum age. Recovery is
  logged even when addresses are unchanged. A separate one-second age worker
  observes expiry even if DNS is stalled; request checks also evaluate age.
  Messages carry explicit `[INFO]`/`[WARN]` prefixes. Traefik's Yaegi stdlog adapter
  may wrap stderr as `ERR`; use the inner prefix for plugin event severity.
  There is no HTTP diagnostics endpoint exposing configuration.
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
| `stateDirectory` | string | empty (disabled) | Opt-in existing dedicated private absolute directory for DNS snapshots; never a shared writer directory. |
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

### Optional durable DNS snapshots

The default example leaves `stateDirectory: ""`: **no disk reads or writes**.
Opt in only with a dedicated directory mounted read-write separately from the
read-only plugin source. `examples/dynamic-persistent.yml` uses the placeholder
container path `/var/lib/traefik-ddns-state`. Before starting an isolated test,
create the host directory, set mode **0700** and ownership to the container's
Traefik runtime UID, then bind-mount it at that exact container path. For example,
replace the illustrative service UID/GID with the actual isolated runtime IDs:

```sh
install -d -m 0700 -o TRAEFIK_UID -g TRAEFIK_GID /srv/isolated-traefik/ddns-state
# Add this mount to the isolated container's existing configuration:
# /srv/isolated-traefik/ddns-state:/var/lib/traefik-ddns-state:rw
```

This is a deployment template, not an instruction to modify production. Do not
use a shared temp directory, the plugin checkout, a general configuration/data
folder, or a mount shared by multiple Traefik processes. The directory must
already exist, be absolute and clean (no `..` or symlink components), and have no
group/world permissions. All ancestors must be directories without symlinks or
group/world write permission. Snapshots must be regular files with no group/world
permissions. Unsafe directory configuration is rejected. Missing, unsafe,
oversized or corrupt snapshot files are ignored, never used to broaden access;
unsafe existing files are not followed or overwritten. A filesystem write failure
leaves valid in-memory DNS authorization working, but logs a generic warning
once, and recovery once: do not assume reload continuity until persistence works.

Each filename is SHA-256 of the sorted, deduplicated, lowercase hostname set
plus explicit schema/address-policy version `ddns-v2-lookup-identity-public-v1`.
Trailing dots are preserved in both resolver arguments and state identities:
`home.example.org.` is an absolute DNS name, while `home.example.org` follows the
system resolver's search/ndots rules. Use trailing dots when absolute resolution
is intended. These distinct names never share a snapshot namespace. Legacy
`ddns-v1-public-v1` snapshots are not restored because they conflated those
identities; the first lookup under the corrected schema must succeed again.
Middleware names, static entries and proxy settings are not
persisted. Host-set or schema/policy changes select another namespace; a static
permission removed from config cannot return through a snapshot. All entries are
checked for configured host membership, public-address policy, timestamps not in
the future, and the instance's grace on restore and on requests. Invalid entries
are skipped independently. File reads are capped at **1 MiB**. Writes use a private
0600 temporary file in the same directory, file sync, atomic rename and directory
sync. An interrupted write leaves the previous complete snapshot or the new one,
not a partially rewritten authorization file. Snapshot timestamps are DNS success
times, not file modification, construction or restoration times.

**Single-process ownership is required.** A process-wide mutex serializes
read/merge/write across route instances and overlapping configuration generations.
Live instances keep independent request snapshots; other instances' successes
are merged when publishing a success or reconstructing, not read from disk on
requests. A failed refresh never renews an instance's existing authorization age.
The newest per-host success wins; equal-timestamp previously saved records win
over stale instance copies, while a newly completed lookup may replace them.
Instances may use different grace periods: expired records can remain on disk to
avoid erasing another instance's newer success, but every instance applies its
own grace before granting permission. There is deliberately no syscall/flock
assumption in Yaegi and **no cross-process locking**. Give each replica/process
its own directory and volume; do not run concurrent writers or editors against
it. Trusted ownership of the private directory and protected ancestors prevents
untrusted path replacement; malicious same-UID/root writers are outside the
security boundary, as they can also replace plugin/configuration files.

Snapshots contain runtime-private DNS names, public IPs and success timestamps.
They are not encrypted; protect backups and volume access, never commit them or
upload them as CI artifacts. Fingerprinted filenames/logs do not anonymize the
file content. An accurate system clock is an authorization prerequisite. Deleting
state intentionally removes restart continuity; it does not revoke a live
instance's in-memory snapshot before its normal expiry.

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

## Local installation and rollback

Mount or copy the reviewed repository so that the source is available inside the
Traefik container at:

```text
/plugins-local/src/github.com/sherbibv/traefik-ddns-allowlist/
  go.mod
  allowlist.go
  persistence.go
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
          stateDirectory: "" # disabled; opt-in example below
```

Attach `home-ddns@file` to a test router explicitly. The example hostnames are
placeholders, not production values; replace them only in private runtime
configuration. The default example does not trust any forwarded headers. Existing
middleware/router configuration should not be changed until isolated integration
and security review are complete. Mounting source alone does not activate a
plugin: Traefik must load the static declaration and router middleware reference.

### Version-pinned remote loading

Release `v1.0.0` is published. Once Traefik's plugin registry recognizes it,
replace the local declaration with the remote registration below (also in
`examples/static-remote.yml`). Preserve the alias used by your existing dynamic
configuration; `ddnsallowlist` is only the example alias.

```yaml
experimental:
  plugins:
    ddnsallowlist:
      moduleName: github.com/sherbibv/traefik-ddns-allowlist
      version: v1.0.0
```

Remove the same alias from `experimental.localPlugins`, preserve other plugins,
and keep the persistence mount and middleware options unchanged. This static
configuration change requires restarting Traefik; test a cold remote startup
before touching a shared production proxy. Keep the reviewed local source as a
rollback option.

Traefik's catalog discovers public repositories bearing the `traefik-plugin`
topic on its own schedule. Newly published versions can temporarily return
`Unknown plugin` from the plugin registry even when GitHub and the Go module
proxy can serve the tag. Do not treat a failed plugin download as harmless:
Traefik may continue serving its ping endpoint while plugins are disabled.
Verify actual allow/deny routes, not merely container health.

Never move or overwrite a published tag: module proxies may cache it permanently.
Do not add GitHub credentials to a public plugin URL. The manifest's `localhost`
test data intentionally initializes a denying middleware (local addresses are
ineligible).

## Development and verification

Public Traefik entrypoints:

```go
func CreateConfig() *Config
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error)
```

Go module language version is 1.22; no external dependencies, generics, unsafe,
custom resolver interfaces or third-party persistence libraries are used. Unexported resolver/clock and
ticker-channel seams make unit tests deterministic without external DNS.

```sh
go test ./...
go test -race -shuffle=on -count=5 ./...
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
