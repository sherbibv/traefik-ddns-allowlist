# Production-readiness Kanban

Repository stays **private**. This workflow authorizes development, testing and
review only, not a production cutover or disabling the current updater.

## Flow

**Backlog → Implementation → Review → Done**

- Implementation includes regression-first tests for the finding.
- Move to Review only after native race/vet and relevant isolated runtime gates pass.
- An independent reviewer must accept the exact implementation revision.
- A rejected item returns to Implementation with the reviewer finding recorded.
- Only the parent/maintainer closes issues and moves accepted items to Done.
- Deployment and public publication require separate approval.

## Board

| Backlog | Implementation | Review | Done |
| --- | --- | --- | --- |
| — | [#1 Durable age-bounded snapshots](https://github.com/sherbibv/traefik-ddns-allowlist/issues/1) | [#5 Immutable CI actions](https://github.com/sherbibv/traefik-ddns-allowlist/issues/5) | — |
| — | [#2 Real-runtime lifecycle/proxy-chain verification](https://github.com/sherbibv/traefik-ddns-allowlist/issues/2) | — | — |
| — | [#3 Nonblocking startup](https://github.com/sherbibv/traefik-ddns-allowlist/issues/3) | — | — |
| — | [#4 Safe freshness transitions](https://github.com/sherbibv/traefik-ddns-allowlist/issues/4) | — | — |

## Acceptance criteria

1. **Durable snapshots:** opting into a dedicated private state directory restores
   eligible last-good addresses across middleware reload and process restart,
   without renewing timestamps. Validate host-set namespace, schema, address policy,
   timestamps, bounded reads and safe filesystem permissions. Missing, invalid,
   expired or future state cannot grant access. Concurrent instances must not lose
   newer valid successes or resurrect expired permissions. Document ownership and
   persistence assumptions; state-disabled startup remains fail-closed.
2. **Runtime evidence:** real isolated Traefik/Yaegi tests cover repeated dynamic
   reloads, context cancellation/pending DNS, a synthetic Cloudflare-shaped peer
   filter preceding the visitor-IP middleware, exact IPv6 identities, and repeated
   XFF fields. Keep fixture traffic, DNS and state isolated from production.
3. **Startup:** constructor does not wait on DNS. A cancellable background worker
   starts refresh immediately; no eligible restored state means deny until DNS
   succeeds. Measure startup/reload responsiveness under blackholed DNS.
4. **Observability:** identify healthy/stale/expired/recovered transitions, including
   recovery without address change, with safe instance/opaque-host identifiers.
   Avoid request data, real hostnames/addresses, raw resolver errors and unchanged
   success/repeated-failure noise.
5. **CI:** pin action release commits; preserve read-only workflow permissions,
   digest-pinned Traefik image and green native/race/vet/runtime jobs.

## Review history

- Baseline `bbbfdf3`: **READY WITH CONDITIONS**, with issues #1–#5 opened for the
  remaining operational and verification findings. No allowlist bypass found.
- Implementation round 1: in progress. No findings closed yet.
