# Secure Coding Standard

Actionable security rules for web applications, extracted from real audit findings and aligned with OWASP ASVS and NIST SSDF. Stack-agnostic -- applies to any API backend, SPA frontend, and containerized infrastructure.

---

## 1. Secure Design Process

Security starts before code exists. Scanners catch implementation bugs; they don't catch design flaws.

**Threat-model every feature before implementation.** Map data flows, trust boundaries, and likely attack vectors. Ask "how could this workflow be abused?" for each feature. Model abuse cases (account enumeration, quota gaming, state-machine manipulation) alongside functional requirements. A 30-minute whiteboard session catches design flaws that no scanner will find later.

**Default to secure, fail closed.** If configuration is missing, the outcome must be rejection, not permissive fallback. If authorization data is unavailable, deny. If a security control fails open, treat that as a defect. This applies everywhere: middleware, feature flags, environment detection, fallback paths. "It worked in dev because the check wasn't wired up" is a class of bug, not an edge case.

---

## 2. Authentication & Session Management

**Never trust the client for identity claims.** Server-side endpoints that attribute actions to a user (signing, authoring, approving) must always derive identity from the authenticated session (JWT claims, server session). Never accept a `userId`, `signedBy`, or similar identity field from the request body.

**Use sliding window rate limiting.** Fixed-window rate limiters allow 2x burst at window boundaries. Use sliding window for auth endpoints (login, token refresh, password reset). Apply rate limiting at two layers: reverse proxy (per-IP) and application (global cap).

**Persist security-critical session state.** In-memory stores (singletons, static dictionaries) lose state on restart. Any data that enforces security invariants (revocation timestamps, blocklists, active session tracking) must survive process restarts. Use a database column or external store (Redis). Every deploy creates a window where in-memory-only revocations are lost.

**Prevent token refresh race conditions.** Token rotation (read-revoke-issue) is a classic TOCTOU window. Two concurrent refresh requests can both read the token as valid before either revokes it, producing two valid tokens. Use pessimistic locking (`SELECT ... FOR UPDATE`) or serializable isolation for the refresh operation.

**Rotate secrets on a schedule.** JWT signing keys, DB passwords, and API keys should rotate periodically. Static secrets accumulate exposure over time. Automate rotation or at minimum document a manual schedule.

---

## 3. Authorization & Access Control

OWASP Broken Access Control is #1 for a reason. Authentication without granular authorization is half the problem.

**Enforce permissions server-side on every endpoint.** UI visibility is not access control. Hiding a button doesn't prevent a direct API call. Every state-changing endpoint must verify the caller's permission explicitly.

**Validate resource ownership, not just role.** A user with role "editor" should only edit their resources. Check ownership at the query level (`WHERE tenantId = @callerTenant`), not by filtering results after fetch.

**Deny by default.** New endpoints should require explicit permission grants. An undecorated endpoint should be inaccessible, not open. Use a framework-level policy that rejects unauthenticated/unauthorized requests unless explicitly opted out.

**Protect state transitions.** If your domain has workflows (draft -> approved -> signed), validate the current state server-side before allowing transitions. A direct POST should not skip intermediate steps.

**Audit privilege escalation paths.** Periodically review which roles can modify other users' roles or permissions. Self-elevation (user grants themselves admin) must be impossible by design.

**Enforce per-user and per-tenant quotas on expensive operations.** Rate limiting stops raw throughput abuse, but business-logic abuse needs functional quotas: caps on exports, invitations, report generation, search breadth, password reset requests, and similar abuse-prone workflows. A user sending 90 requests/minute under the rate limit can still exfiltrate an entire dataset if there's no per-action cap.

---

## 4. Input Validation & Data Binding

**Validate at the API boundary, not just in business logic.** Even if downstream code handles bad input gracefully, the controller is the trust boundary. Reject invalid input before it reaches services or repositories.

**Prevent mass assignment / overposting.** Never bind request bodies directly to domain entities or ORM models. Use explicit input DTOs or allowlists of writable fields. Automatic binding can let attackers set fields you did not intend: roles, ownership fields, workflow flags, internal timestamps, `isAdmin`, `price`, or `signedBy`.

**Canonicalize before validating.** Inputs must be normalized before validation and authorization decisions: case normalization, Unicode normalization (NFC/NFD), trimming, path normalization, and URL normalization. Otherwise you validate one representation and process another. This is a quiet but common class of bugs behind bypasses in authz, file handling, routing, and deduplication logic.

**Treat deserialization as a high-risk boundary.** Untrusted serialized data must never be deserialized into polymorphic or arbitrary types. Disable dangerous features in serializers (type name handling in JSON.NET, `BinaryFormatter` in .NET, `pickle` in Python, `ObjectInputStream` without filters in Java) unless there is a documented business need. Code execution, privilege abuse, and business-logic corruption often start at deserialization.

**Bound every string input.** All string fields on input DTOs need explicit max-length constraints. Unbounded strings enable memory exhaustion and expensive DB operations (e.g., `LIKE` on megabyte strings). Use framework annotations (`[MaxLength]`, `@Length`) and enforce via automated tests.

**Enforce request size limits.** Set max request body size at the reverse proxy and application level. JSON deserialization of a 500MB body is a trivial DoS vector. Set explicit limits per route -- profile photo uploads and bulk data imports have very different acceptable sizes.

**Validate ranges, not just upper bounds.** Pagination parameters (`page`, `perPage`), numeric IDs, and counts need minimum validation too. `page=-1` or `perPage=0` can produce unexpected behavior in `.Skip()` / `.Take()` or equivalent.

**Whitelist allowed enum values.** Sort fields, status filters, and order directions should be validated against a known set. Even if the repository has a safe default branch, the API boundary should reject unknown values with 400.

**Use semantic validators for structured data.** Email fields need `[EmailAddress]`, URLs need URI validation, dates need range checks. Don't rely on "it's just a string" when the field has known structure.

**Reject unexpected content types.** If an endpoint expects `application/json`, reject `multipart/form-data`, `text/xml`, and others with 415. Accepting unexpected content types widens the parser attack surface.

**Guard against regex denial of service.** Require timeouts or bounded patterns for regexes applied to user input. Ban catastrophic backtracking patterns (nested quantifiers like `(a+)+$`) in validation logic. ReDoS turns "safe validation" into an availability bug. Use `Regex` with a timeout parameter, or static analysis tools that flag vulnerable patterns.

---

## 5. API Design & Transport Security

**Version your API.** Breaking changes to an unversioned API force all clients to update simultaneously or break. Versioning (`/v1/`, header-based) allows graceful deprecation and reduces the pressure to maintain backward-compatible workarounds that accumulate tech debt and security surface.

**Paginate all list endpoints.** Unbounded `SELECT *` exposed via API is both a performance and security issue. Enforce server-side max page size. Never let the client request `perPage=999999`.

**Require replay protection for sensitive actions.** For payments, signings, approvals, invitation acceptance, password reset completion, token exchange, and webhook processing, require idempotency keys or one-time tokens plus replay detection. Many real incidents are not injection bugs -- they are duplicated or replayed state transitions. An idempotency key tied to the action and caller prevents double-execution even under retries or network issues.

**Treat any outbound request as SSRF-capable.** Features that fetch URLs, call webhooks, import remote files, verify images, or talk to internal services are SSRF vectors. Validate URLs strictly: restrict allowed schemes (`https` only), resolve and validate hosts against a denylist (block `127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, and other internal ranges), and enforce outbound network allowlists or egress controls. Cloud metadata endpoints are a common escalation target.

**Authenticate between internal services, not just with TLS.** Internal networks are not trust boundaries. Multi-service architectures must require service identity, least privilege, and explicit authn/authz on internal APIs -- not "it's inside Docker/Kubernetes so it's trusted." Use mutual TLS, service tokens, or platform-native identity (IAM roles, Kubernetes service accounts).

**Use TLS 1.2+ everywhere.** Disable TLS 1.0/1.1 and weak cipher suites at the reverse proxy. This applies to all internal communication too (app-to-database, service-to-service), not just edge-to-client.

---

## 6. Database & Data Integrity

**Separate migration and runtime DB users.** The runtime application user should have only the permissions it needs (read, write, execute). Schema-altering permissions (`db_owner`, `DDL`) should belong to a separate migration-only user used exclusively during deploys.

**Handle unique constraint violations gracefully.** Check-then-insert patterns are inherently racy under concurrency. The DB unique index is the real protection, but `DbUpdateException` / unique violation errors must be caught and converted to user-friendly responses (409 or 400), not generic 500s.

**Wrap multi-step mutations in transactions.** Batch deletes, reorder operations, and any loop of individual updates must be atomic. Without a transaction, partial failure is silent: some items succeed, others fail, and the caller sees success.

**Be aware of ORM bypass for concurrency tokens.** Bulk update methods (`ExecuteUpdateAsync`, raw SQL) often skip the ORM change tracker and ignore concurrency tokens (e.g., `rowversion`). If you use optimistic concurrency, verify that your update path actually checks it.

**Validate TLS to the database.** `TrustServerCertificate=True` disables certificate validation, enabling MITM between app and database. Configure proper TLS certificates even in containerized environments.

---

## 7. Cryptography & Data Protection

**Use established libraries, never roll your own.** Custom encryption, hashing, or token generation is almost always wrong. Use framework-provided or well-audited libraries (libsodium, BCrypt, PBKDF2, Argon2).

**Hash passwords with a modern algorithm.** BCrypt, scrypt, or Argon2id with appropriate work factors. SHA-256 alone, even with salt, is too fast. Rehash on login if the stored hash uses a deprecated algorithm.

**Encrypt PII at rest.** Fields like national IDs, financial data, and personal addresses should be encrypted at the column or application level, not just at the disk/volume level. Disk encryption protects against physical theft; column encryption protects against SQL injection and backup leaks.

**Use cryptographically secure random generators.** `Math.random()`, `System.Random`, and equivalents are not suitable for tokens, secrets, or session IDs. Use `RandomNumberGenerator`, `crypto.getRandomValues()`, or `/dev/urandom`.

**Never reuse IVs/nonces.** AES-GCM with a repeated nonce completely breaks confidentiality and authenticity. Use a counter or random nonce with sufficient length, and document the nonce strategy.

---

## 8. File Upload & Download Security

**Validate file type by magic bytes, not Content-Type header.** The `Content-Type` header is client-controlled and trivially spoofed. Read the first bytes of the file and verify against a known allowlist of signatures.

**Store uploads outside the webroot.** Uploaded files must never be directly accessible via URL. Serve them through an authenticated endpoint that streams the content with proper `Content-Disposition` headers.

**Sanitize filenames.** Strip path separators (`../`, `..\\`), null bytes, and special characters. Generate a server-side filename (UUID) and store the original name as metadata only.

**Scan before persisting.** Integrate antivirus/antimalware scanning in the upload pipeline. Quarantine files that fail scanning. Don't serve files that haven't been scanned.

**Set restrictive Content-Type on download.** Serve user-uploaded files with `Content-Type: application/octet-stream` and `X-Content-Type-Options: nosniff` unless you have a verified, safe MIME type. This prevents browser-side interpretation of malicious content.

---

## 9. CORS, CSRF & HTTP Security Headers

**Never use wildcard CORS on authenticated endpoints.** `Access-Control-Allow-Origin: *` combined with credentials is rejected by browsers, but misconfigured reflection (echoing the request origin) is equivalent to wildcard and worse. Maintain an explicit allowlist of origins.

**Protect state-changing requests against CSRF.** Use anti-forgery tokens or rely on `SameSite=Strict` cookies. APIs that accept `application/json` exclusively with a custom header (`X-Requested-With`) get partial protection, but defense in depth is better.

**Set a strict Content Security Policy.** At minimum: `default-src 'self'`, no `unsafe-inline` or `unsafe-eval`. If inline scripts are required by the framework, use nonces. CSP is the single most effective XSS mitigation after output encoding.

**Apply standard hardening headers.** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or CSP `frame-ancestors`), `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` to disable unused browser features (camera, geolocation, microphone).

**Enforce HSTS.** `Strict-Transport-Security` with `max-age` of at least one year and `includeSubDomains`. Preload if possible. Without HSTS, the first request to HTTP is interceptable.

**Hide server identification headers.** Strip or suppress `Server`, `X-Powered-By`, and similar response headers that reveal technology stack details. Configure at the reverse proxy level.

**Use restrictive cache directives on sensitive responses.** Responses containing tokens, PII, medical data, financial data, or account details must use `Cache-Control: no-store`. Authenticated GET endpoints should be reviewed for proxy and browser cache leakage. Intermediary caches (CDNs, corporate proxies) will store responses unless explicitly told not to.

**Allowlist redirect destinations.** Require allowlists or signed destinations for redirects, post-login return URLs, callback URLs, and deep links. Open redirect bugs are often treated as "low severity," but they are useful in phishing chains, token theft flows, and SSO abuse. Validate the target against a known set of allowed domains or paths before issuing a 3xx.

---

## 10. Error Handling & Information Leakage

**Return generic error messages to clients.** Stack traces, SQL errors, internal paths, and class names must never reach the response body. Return a correlation ID that maps to detailed internal logs.

**Differentiate 401 and 403 carefully.** 401 means "I don't know who you are." 403 means "I know who you are and you can't do this." Returning 403 on a resource confirms its existence. For sensitive resources, consider returning 404 to unauthenticated users.

**Catch unhandled exceptions globally.** Every framework has a mechanism for a global exception handler or middleware. Use it. An unhandled exception that bubbles to the default error page leaks implementation details.

**Don't leak timing information.** Authentication checks (user exists vs. wrong password) should take constant time. Use constant-time comparison for tokens and secrets. Timing differences as small as a few milliseconds are exploitable.

**Don't expose debug artifacts in production.** Source maps, verbose error messages, stack traces, and development-only endpoints (Swagger, GraphQL playground) must be disabled or access-restricted in production. For source maps, make the setting explicit in build config so it can't regress silently.

---

## 11. Frontend

**Never store sensitive data accessible to JavaScript.** Tokens belong in HttpOnly cookies, not localStorage or sessionStorage. If PII must be cached client-side for framework requirements, clear it on logout and on 401.

**Validate on both sides.** Password rules, email format, and required fields should be enforced in the frontend for UX and in the backend for security. The backend is the source of truth; the frontend is a convenience.

**Avoid dangerous DOM APIs.** Zero usage of `dangerouslySetInnerHTML`, `innerHTML`, `eval()`, `document.write()`, or `Function()` constructor. If you must render HTML, use a sanitizer (DOMPurify) with a strict allowlist.

---

## 12. Infrastructure & Containers

**Segment container networks.** A flat Docker network where all containers share one bridge means a compromised frontend container can reach the database directly. Separate into at least two networks: frontend (proxy + app) and backend (app + database).

**Set resource limits on every container.** CPU and memory limits prevent a compromised or runaway container from monopolizing host resources. Always set both `mem_limit` and `cpus` in production compose files.

**Prevent privilege escalation.** Add `security_opt: ["no-new-privileges:true"]` to all containers. This prevents processes inside the container from gaining additional privileges via setuid binaries or similar.

**Use read-only filesystems where possible.** Mount container filesystems as read-only and use tmpfs for directories that need writes (logs, temp). This limits what an attacker can do after gaining code execution.

**Enable Docker Content Trust.** `DOCKER_CONTENT_TRUST=1` verifies image signatures on pull. Prevents running tampered images.

**Use immutable image tags in registries.** Mutable tags (`:latest`) allow silent image replacement. Configure registries with `ImageTagMutability: IMMUTABLE` for production images.

---

## 13. Dependencies & Supply Chain

**Remove unused dependencies.** Every package in your dependency tree is attack surface. If it's referenced but has zero imports, remove it. Audit periodically.

**Automate dependency vulnerability scanning.** Run `npm audit` / `pnpm audit` / `dotnet list package --vulnerable` / Snyk in CI, not just on manual triggers. Block merges on new high/critical CVEs.

**Pin or lock dependency versions.** Use lockfiles (`pnpm-lock.yaml`, `packages.lock.json`) and commit them. Reproducible builds prevent supply chain drift.

**Harden the CI/CD pipeline.** The build/deploy pipeline is production infrastructure. Isolate runners, minimize secret exposure (scope secrets to the jobs that need them), restrict who can modify pipeline definitions, and sign build artifacts. A compromised pipeline can inject code into every release without touching the source repository.

**Generate and retain SBOMs.** For any nontrivial application, generate a Software Bill of Materials and retain build provenance for each release. This is broader than "run Snyk" -- it gives you traceability when a transitive dependency, build plugin, or base image becomes suspect. Tools like `syft`, `cdxgen`, or `dotnet sbom` produce CycloneDX/SPDX output.

---

## 14. Secrets & Configuration

**Never hardcode credentials in committed files.** Development defaults in `docker-compose.yml` or `appsettings.Development.json` are acceptable only if they're clearly dev-only and the file is never loaded in production. Production secrets must come from environment variables or a secrets manager.

**Don't expose secrets in health checks.** Health check commands that include passwords (e.g., `sqlcmd -P $SA_PASSWORD`) leak credentials in process listings and Docker inspect output. Use TCP checks or passwordless probes.

**Bind development ports to localhost.** Database ports exposed on `0.0.0.0` in dev can be reached by other machines on the network. Bind to `127.0.0.1` explicitly.

---

## 15. Audit, Logging & Monitoring

**Distinguish operational logs from legal audit trails.** Application logs (Serilog, CloudWatch) are for debugging. Legal/compliance audit trails belong in the database with DB-level immutability guarantees. They serve different purposes and have different retention and tamper-resistance requirements.

**Implement immutable audit logging from day one.** Every create, update, delete, and sign operation on sensitive data should produce an append-only audit record. The audit table must be protected at the DB permission level (`DENY UPDATE, DELETE` for the runtime user), not just by application convention.

**Include integrity hashes in audit records.** Store a SHA-256 hash of the record state at the time of the event. This allows forensic verification that data hasn't been tampered with after the fact.

**Log all critical actions.** At minimum: authentication events, failed auth attempts, privilege changes, data deletions, document signings, and admin operations. Inject loggers into every service that performs destructive or sensitive operations.

**Never log secrets or PII.** Passwords, tokens, credit card numbers, and personal identifiers must be masked or excluded from logs. Use structured logging with explicit field selection, not `ToString()` dumps of request objects.

**Alert on anomalies, not just errors.** Sudden spikes in 401s, unusual geographic access patterns, bulk data exports, and off-hours admin activity should trigger alerts. Logging without monitoring is just disk usage.

**Correlate requests end-to-end.** Propagate a correlation ID from the edge proxy through every service and into the database. Without correlation, debugging a distributed issue across services is guesswork.

**Protect log integrity.** Ship logs to an external, append-only store. If an attacker compromises the application server, locally stored logs can be deleted or modified to cover tracks.

---

## 16. Backup & Disaster Recovery

**Automate backups and test restoration.** An untested backup is not a backup. Automate the backup schedule and document a restoration procedure that is tested periodically. Single points of failure (one instance, one volume) require extra diligence.

**Encrypt backups at rest.** Backup files contain the same sensitive data as the live database. Use encryption (KMS, SSE, or equivalent) for all backup storage.

---

## 17. DDoS & Edge Protection

**Don't expose application servers directly to the internet.** Place a CDN, WAF, or edge proxy (Cloudflare, AWS CloudFront + WAF, etc.) in front of your origin. Nginx rate limiting alone is insufficient against application-layer DDoS.

**Apply rate limiting at multiple layers.** Edge (per-IP, geographic), reverse proxy (per-route), and application (per-user, per-action). Each layer catches what the others miss.
