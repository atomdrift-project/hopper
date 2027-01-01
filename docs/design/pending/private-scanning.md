# Private scanning v1 (proposed)

**Status:** Pending as of 2026-12-31

## Summary

Scan customers' private artifacts in per-tenant hopper and postdoc services on Cloud
Run. Bytes are deleted after analysis; only SHA-256 lookups leave the tenant.

## Background

Hopper is Atomdrift's sample registry and result store, postdoc its analysis daemon,
beamline its customer API. Today every upload joins the public corpus. Customers
want verdicts on internal artifacts without publishing them; some scan on behalf of
their own customers, and some will not let us hold their data at all.

## Goals

- One deploy module, whose unit is a tenant, serves all three offerings unchanged.
- No credential for tenant A reads tenant B; a test proves it at each boundary.
- Upload bytes are deleted on result; no bucket object is ever older than 24 hours.
- An egress test shows only SHA-256 digests reach public Atomdrift services.
- `hopper serve-private` answers 404 on every route outside its allowlist.

## Non-Goals

- AWS (v1.1), Kubernetes, single-VM installs, appeals and rescans we initiate.
- Private PURLs other than containers; URLs that resolve to no public PURL.

## Detailed design

Offerings, monthly: self-hosted $699 (customer's project), shared $999 (our project,
one Cloud SQL instance), dedicated $1,499 (own project and instance). All need a
Zero-Day Feed (ZDF) license, $149-$2,499. Hosted includes 100,000 private scans a
UTC day; each further 100,000 a day is $299.

**Tenant.** The module creates a hopper, a postdoc and a fetcher service, a bucket,
a PostgreSQL 18 database and role, secrets and service accounts. Hopper and postdoc
know no logins and are never shared between tenants. `hopper serve-private`
registers only lookup, result read, result write, upload URL, health and metrics:
no dashboard, corpus walk, triage, sightings, discovery, gauntlet or `llm_inputs`.

**Front door.** Beamline signs users in with Google OIDC against a per-tenant list
of domains and addresses (`email_verified` required), issues API tokens for CI, and
routes each request to its tenant's services. Tenant never comes from the hostname.

**Lookups.** Order: tenant hopper; public beamline, by SHA-256 with the tenant's ZDF
token; local analysis. Public answers are cached for 24 hours. Postdoc resolves a
public PURL to SHA-256 at its registry, downloading where none is published (npm).
Names on the tenant's private-namespace list are never sent anywhere.

**Uploads.** Hopper signs a bucket upload URL, 8 GiB maximum. Beamline calls
`postdoc serve` with a signed read URL; postdoc posts the result with a write-only
token; hopper then deletes the object. A lifecycle rule deletes anything left after
a day. Cloud Run scales postdoc on concurrency, capped per tenant. For a private
container, the fetcher reads a registry credential from Secret Manager and flattens
the image, 8 GiB maximum, into the bucket; the upload path takes over. Postdoc's
service account has one grant: calling Google's model in the tenant's region. It
still fetches URLs a sample names, behind fletch's SSRF floor.

**Quota.** A scan is one request that ran local analysis; cache hits are free.
Hopper counts per UTC day in the tenant database and answers 429 with `Retry-After`.
Public lookups draw on the ZDF quota; once it is spent, analysis runs locally. To
rescan, the customer re-requests or re-uploads; results show their ruleset date.

## Drawbacks

Each tenant adds three services, a bucket and a database to migrate. Atomdrift learns
which customer asked about which hash; registries and URL hosts learn what a private
file references. Without bytes we cannot rescan on a rule update or triage a false
positive. $299 per 100,000 daily scans is $0.0001 a scan: measure compute and model
cost first. Self-hosting puts engines, traits and models outside our control.

## Alternatives Considered

- Tenant column: `samples.sha256` is unique and some 30 tables hang off it; one
  missed `WHERE` is a breach, and shared dedupe reveals who holds a file.
- Mini-hopper fork: two codebases. A `--private` off-switch: fails open.
- Pull queue on local disk: Cloud Run shares no disk, and stuck rows keep bytes.
- Forward PURLs upstream: leaks internal package names.
- One shared upstream key: hides customers, but the ZDF quota is per license.

## Security Considerations

Each tenant has four boundaries: service, database role, bucket, service account.
The scanner parses hostile input, so it holds no registry credential, no database
access and a token that can only write results. Cookies are host-only (`__Host-`).
Retained data is verdicts, member paths, extracted references and identity claims;
offboarding drops the database, bucket and secrets. Log sign-ins, uploads, result
views and every staff access to tenant data. ZDF tokens gate feeds and lookups.

## Reliability Considerations

Public beamline down: analyze locally. Tenant hopper down: postdoc still answers and
the result goes uncached. A scan must finish within Cloud Run's request timeout; a
failure leaves the object to the lifecycle rule, and an alert fires on any object
older than 24 hours. Cap instances and database connections per tenant so one cannot
starve a shared instance. Run `hopper init` tenant by tenant; beamline's lookup API
stays compatible with older self-hosted versions. Google's model may disagree with
the public fleet's, so it must pass the gauntlet before launch.
