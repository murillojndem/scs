# Secure coding standard

Actionable security rules for web applications, extracted from real audit findings and aligned with OWASP ASVS and NIST SSDF. Stack-agnostic -- applies to any API backend, SPA frontend, and containerized infrastructure.

## 1. Secure design process

Security starts before code exists. Scanners catch implementation bugs; they don't catch design flaws.

**Threat-model every feature before implementation.** Map data flows, trust boundaries, and likely attack vectors. Ask "how could this workflow be abused?" for each feature. Model abuse cases (account enumeration, quota gaming, state-machine manipulation) alongside functional requirements. A 30-minute whiteboard session catches design flaws that no scanner will find later.

**Default to secure, fail closed.** If configuration is missing, the outcome must be rejection, not permissive fallback. If authorization data is unavailable, deny. If a security control fails open, treat that as a defect. This applies everywhere: middleware, feature flags, environment detection, fallback paths. "It worked in dev because the check wasn't wired up" is a class of bug, not an edge case.

**Refuse to start in production with a development shortcut enabled.** A setting that relaxes a control for local work, such as one that skips mandatory 2FA enrollment, is accepted only in the development environment. Check it at startup: if it appears in any other environment, or holds anything other than its two expected values, the process exits with an error. Apply the same check to keys that production requires. A missing encryption key stops the boot instead of falling back to plaintext or to a temporary key.

**Decide for each disabled integration whether its stub fails open or closed.** When an optional integration has no credentials, the no-op replacement behaves according to what a false success would cause. A no-op alert sender can return quietly, because other monitors cover a missed alert. A no-op gateway for an action the user relies on, such as issuing a document through an external provider, throws: a fake success makes the user believe the action happened.

**Write down every accepted risk.** When a control cannot be built yet, or a policy keeps an exception, record why, what an attacker can still do and what would remove the exception. Point each exception in code to that record, and make a test fail when the record disappears (the cryptography scanner in Section 7 works this way). An exception without a written reason has nothing that brings it back for review.

**Review each change together with the code it reaches.** A security review of a diff reads the change, then follows it to its callers and callees, shared state, middleware, configuration and query filters. Many breaches open in code the diff never touched, such as a new query path that skips an ownership filter or a new route that inherits a permissive policy.

## 2. Authentication & session management

**Never trust the client for identity claims.** Server-side endpoints that attribute actions to a user (signing, authoring, approving) must always derive identity from the authenticated session (JWT claims, server session). Never accept a `userId`, `signedBy`, or similar identity field from the request body.

**Use sliding window rate limiting.** Fixed-window rate limiters allow 2x burst at window boundaries. Use sliding window for auth endpoints (login, token refresh, password reset). Apply rate limiting at two layers: reverse proxy (per-IP) and application (global cap).

**Persist security-critical session state.** In-memory stores (singletons, static dictionaries) lose state on restart. Any data that enforces security invariants (revocation timestamps, blocklists, active session tracking) must survive process restarts. Use a database column or external store (Redis). Every deploy creates a window where in-memory-only revocations are lost.

**Prevent token refresh race conditions.** Token rotation (read-revoke-issue) is a classic TOCTOU window. Two concurrent refresh requests can both read the token as valid before either revokes it, producing two valid tokens. Use pessimistic locking (`SELECT ... FOR UPDATE`) or serializable isolation for the refresh operation.

**Rotate secrets on a schedule.** JWT signing keys, DB passwords, and API keys should rotate periodically. Static secrets accumulate exposure over time. Automate rotation or at minimum document a manual schedule.

**Rotate refresh tokens with a conditional update, and store only their hash.** As an alternative to the row lock above, a compare-and-swap closes the same race: revoke the old token with `UPDATE ... WHERE Id = @id AND IsRevoked = false`, check the affected row count, and insert the successor in the same transaction. The request that loses the race gets a 401 that sets no cookie and revokes nothing. Only a token that was already revoked when it was read counts as reuse and revokes the whole family; treating a lost race as theft logs out users who keep several tabs open. Store a SHA-256 hash of the random token, never the token.

**Serialize refresh and logout across browser tabs.** Tabs of the same app share the refresh cookie, so a logout in one tab can race a refresh in another and look like token reuse. Run both under one lock from the Web Locks API with a deadline (`AbortSignal.timeout`), and let the client retry a failed refresh once.

**Keep a per-user revocation cutoff and check it on every request.** Compare the access token's `iat` with a timestamp stored for the user, in the token validation hook (`OnTokenValidated` in ASP.NET Core). Password change or reset, deactivation, role change and an administrator's session revoke move the cutoff to the next whole second, since token libraries usually write `iat` in whole seconds. The cutoff also invalidates remembered devices and pending 2FA prompts (TOTP, step-up and enrollment), which carry their own issue time; otherwise someone holding the old password can start a login before a reset and finish it after. A missing user row counts as revoked. Without the cutoff, role claims in a valid access token outlive a demotion.

**Write credential columns with targeted conditional updates.** Never save the whole user entity after checking a password. Password hashing is slow by design, and an entity loaded before the hash and saved after it writes back stale values, such as the password hash from before a reset or the active flag from before a deactivation. Exclude password, lockout and revocation columns from generic entity updates, and record a login with an `UPDATE` whose `WHERE` repeats what was verified (`WHERE PasswordHash = @verifiedHash AND IsActive`).

**Lock accounts without revealing the lock.** Count consecutive failures atomically and lock the account for a short period. The locked answer matches the wrong-password answer in body and in time: run the password hash for locked accounts too, and check unknown usernames against a dummy hash generated at startup (a hash written as a literal in the source trips secret scanners). A faster answer for unknown or locked accounts reveals which usernames exist. Failed attempts during a lock do not extend it, and the lock leaves open sessions and token refresh alone, so an attacker who triggers it cannot log the real user out. A completed password reset clears it. Count 2FA failures separately, and notify the owner of a lock by email at a limited rate.

**Reject common and account-derived passwords when a password is set.** Compare new passwords against a list of the most common passwords and a list in your users' language, after normalizing case, accents, leading and trailing digits or symbols and common character substitutions. Reject the username, parts of the person's name, the local part of the email and the product name too. Check at set time, never at login, so existing accounts keep working, and keep the list on the server. Add every password that appears in your documentation, such as development or sample credentials, because published passwords get reused on real accounts. Allow long passphrases.

**Rotate the token signing key with an overlap window.** Sign with the new key only, and accept the previous key for validation, with every other check unchanged, for the access-token lifetime plus a margin; then remove it. Refresh tokens that are random values stored as hashes do not depend on the signing key, so this rotation logs nobody out. Reject a weak previous key at startup, as you would a weak current key. Map what each secret signs or encrypts before planning its rotation.

**Make password reset uniform, and keep the token out of logs.** Always answer 204 and queue the email in a background worker, so the response time does not reveal whether the account exists; give each queued send its own error handling, so one failure cannot stop the worker. Use a single-use, short-lived token stored as a hash, and put it in the URL fragment (`#...`), which never reaches server logs, proxies or the `Referer` header. Build the link from a configured base URL, never from the request's `Host` header. The reset page calls no API when it opens, so link previews in chat apps cannot consume the token. Do not log the user in after the reset, and give the reset endpoint its own rate-limit bucket.

**Treat email as an account-takeover channel.** Changing the email on an account requires the current password. When an administrator changes someone's email, notify the old address at once and send no reset link to the new address for a cooling-off period, because changing the email and then resetting the password is a takeover chain. Send no reset link to an administrator account without 2FA, or to an email address that several accounts share.

## 3. Authorization & access control

OWASP Broken Access Control is #1 for a reason. Authentication without granular authorization is half the problem.

**Enforce permissions server-side on every endpoint.** UI visibility is not access control. Hiding a button doesn't prevent a direct API call. Every state-changing endpoint must verify the caller's permission explicitly.

**Validate resource ownership, not just role.** A user with role "editor" should only edit their resources. Check ownership at the query level (`WHERE tenantId = @callerTenant`), not by filtering results after fetch.

**Deny by default.** New endpoints should require explicit permission grants. An undecorated endpoint should be inaccessible, not open. Use a framework-level policy that rejects unauthenticated/unauthorized requests unless explicitly opted out.

**Protect state transitions.** If your domain has workflows (draft -> approved -> signed), validate the current state server-side before allowing transitions. A direct POST should not skip intermediate steps.

**Audit privilege escalation paths.** Periodically review which roles can modify other users' roles or permissions. Self-elevation (user grants themselves admin) must be impossible by design.

**Enforce per-user and per-tenant quotas on expensive operations.** Rate limiting stops raw throughput abuse, but business-logic abuse needs functional quotas: caps on exports, invitations, report generation, search breadth, password reset requests, and similar abuse-prone workflows. A user sending 90 requests/minute under the rate limit can still exfiltrate an entire dataset if there's no per-action cap.

**Lock the list of anonymous endpoints with a test.** Set a global fallback policy that requires an authenticated user (`FallbackPolicy` in ASP.NET Core), so an endpoint without attributes is closed. Public endpoints opt in explicitly, health checks included: a health check behind the policy answers 401 to the uptime probe and reports a false outage. A convention test pins the exact list of anonymous endpoints, so a new public endpoint needs a deliberate change to the test.

**Deny delegate roles globally and allow them per method.** A delegate, such as an assistant working on an owner's account, gets a requirement in both the default and the fallback policy, lifted only by a per-method allow marker. A new endpoint is then closed to delegates until someone allows it. A test pins the exact list of allowed methods.

**Separate the actor from the data scope for delegates.** Take the data scope from a server-issued owner claim; if the claim is missing, return 401 and never fall back to the delegate's own ID. Audit records name the delegate as the actor. Give delegates response types with a closed set of fields, on reads and on writes: a write endpoint that echoes the full record leaks fields the delegate may not read. Block role changes into and out of the delegate role, and end the delegates' access when the owner is deactivated.

**Offer no data-access method that reads without the owner.** Every repository method takes the owner. On child routes, check the parent's ownership first and return 404, and follow IDs stored in columns only under the same owner. A convention test rejects method names that signal an unscoped lookup. A filter parameter that the query ignores turns a scoped screen into a list of everyone's records.

**Return 404 for another owner's record, and audit the attempt.** Answer 404 both when the record does not exist and when it belongs to someone else. Behind the 404, a boolean existence check writes an access-denied audit record only when the record exists under another owner, so ID probing becomes visible without changing the response.

**Put the immutability check in one guard that every write path calls.** Every mutator and delete path calls the same guard, which allows changes only in editable states. Checks scattered across call sites miss a path sooner or later, and a closed record then accepts writes through the API. Disabled buttons in the UI do not stop a direct request.

**Give administrators a justified, audited break-glass path.** When an administrator needs an owner's data, a dedicated endpoint replaces direct database access. Each call carries a justification in the POST body (a category from a closed list, capped free text and an optional ticket number), rejects control and bidirectional-text characters, writes an audit record and shows the data owner a banner. Headers are a poor carrier for the justification, because non-ASCII text breaks in them. A test restricts the unscoped search to that one caller.

## 4. Input validation & data binding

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

**Parse client enums by declared name only.** In .NET, `Enum.TryParse` also accepts numeric strings and comma-separated flag combinations, so a value outside the declared names gets through and can select a reserved role or skip a check that compares against named values. Use a helper that accepts only declared member names, and enforce it with a convention test.

**Reject unknown JSON members on request types the client builds.** `[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]` turns an unexpected field into a 400. Leave it off request types that an admin framework fills by echoing the whole record back. When a field leaves a form, remove it from the request and keep the stored value on the server: a hidden field that the form still echoes writes back stale values, such as reactivating an account another administrator has deactivated.

**Validate the shape of JSON stored as text.** A length limit does not prove the content parses. One validator checks that it parses, that the root is the expected kind and that the item count stays under a cap, and a failure returns 400. Malformed JSON accepted at write time fails later and far from the input, for example as a blank section in a generated document.

**Map database encoding errors caused by input to 400.** A null byte passes length validation, and PostgreSQL then rejects the value with SQLSTATE `22021` (or `22P05`). A global middleware maps these codes to a generic 400, on reads and on wrapped write exceptions, instead of a 500.

**Tell an absent parameter from an empty one.** In many frameworks `?items=` binds to null, the same as an absent parameter, and an endpoint that reads null as "no filter" returns everything. Unit tests that call the method directly miss it; a request through the real HTTP binding shows it. Check presence explicitly (`Request.Query.ContainsKey` in ASP.NET Core), and have the client send an explicit choice of all, a subset or none.

## 5. API design & transport security

**Version your API.** Breaking changes to an unversioned API force all clients to update simultaneously or break. Versioning (`/v1/`, header-based) allows graceful deprecation and reduces the pressure to maintain backward-compatible workarounds that accumulate tech debt and security surface.

**Paginate all list endpoints.** Unbounded `SELECT *` exposed via API is both a performance and security issue. Enforce server-side max page size. Never let the client request `perPage=999999`.

**Require replay protection for sensitive actions.** For payments, signings, approvals, invitation acceptance, password reset completion, token exchange, and webhook processing, require idempotency keys or one-time tokens plus replay detection. Many real incidents are not injection bugs -- they are duplicated or replayed state transitions. An idempotency key tied to the action and caller prevents double-execution even under retries or network issues.

**Treat any outbound request as SSRF-capable.** Features that fetch URLs, call webhooks, import remote files, verify images, or talk to internal services are SSRF vectors. Validate URLs strictly: restrict allowed schemes (`https` only), resolve and validate hosts against a denylist (block `127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, and other internal ranges), and enforce outbound network allowlists or egress controls. Cloud metadata endpoints are a common escalation target.

**Authenticate between internal services, not just with TLS.** Internal networks are not trust boundaries. Multi-service architectures must require service identity, least privilege, and explicit authn/authz on internal APIs -- not "it's inside Docker/Kubernetes so it's trusted." Use mutual TLS, service tokens, or platform-native identity (IAM roles, Kubernetes service accounts).

**Use TLS 1.2+ everywhere.** Disable TLS 1.0/1.1 and weak cipher suites at the reverse proxy. This applies to all internal communication too (app-to-database, service-to-service), not just edge-to-client.

**Offer hybrid post-quantum key exchange, and log the negotiated group.** In nginx, `ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1` puts the hybrid (ML-KEM-768 + X25519) first and keeps classical groups as fallback. The `/` separates OpenSSL 3.5 preference tuples: a client that announces the hybrid but sends an X25519 key share first gets a HelloRetryRequest for the hybrid share, while with `:` both groups share a tuple and that client settles on X25519. The directive needs OpenSSL 3.5 or later; with an older library `nginx -t` fails and nginx does not start, so the problem shows up at deploy time. Log `$ssl_protocol`, `$ssl_cipher` and `$ssl_curve` to see what each handshake negotiated.

**Renew certificates on two paths, and make the server load the new file.** Renewal can stop, or it can succeed while the reverse proxy keeps serving the old certificate from memory. Renew from a host timer that also reloads the reverse proxy, keep a renewal loop in a container as a second path, and have the reverse proxy reload itself periodically, since an isolated renewal container has no access to the Docker socket. Serve the ACME HTTP-01 challenge on port 80 before the HTTPS redirect. Behind a CDN that validates the origin certificate, an expired origin certificate takes down all traffic. Section 15 covers the expiry alarm.

**Treat URLs inside third-party responses as untrusted.** A compromised integration, or a plain 302 from it, can point your server at instance metadata or at the database network. Accept only an absolute `https` URL whose host equals the configured base and that carries no userinfo, and turn off automatic redirects on the HTTP client (`AllowAutoRedirect = false` in .NET).

## 6. Database & data integrity

**Separate migration and runtime DB users.** The runtime application user should have only the permissions it needs (read, write, execute). Schema-altering permissions (`db_owner`, `DDL`) should belong to a separate migration-only user used exclusively during deploys.

**Handle unique constraint violations gracefully.** Check-then-insert patterns are inherently racy under concurrency. The DB unique index is the real protection, but `DbUpdateException` / unique violation errors must be caught and converted to user-friendly responses (409 or 400), not generic 500s.

**Wrap multi-step mutations in transactions.** Batch deletes, reorder operations, and any loop of individual updates must be atomic. Without a transaction, partial failure is silent: some items succeed, others fail, and the caller sees success.

**Be aware of ORM bypass for concurrency tokens.** Bulk update methods (`ExecuteUpdateAsync`, raw SQL) often skip the ORM change tracker and ignore concurrency tokens (e.g., `rowversion`). If you use optimistic concurrency, verify that your update path actually checks it.

**Validate TLS to the database.** `TrustServerCertificate=True` disables certificate validation, enabling MITM between app and database. Configure proper TLS certificates even in containerized environments.

**Connect the application as a role that neither owns the tables nor is superuser.** PostgreSQL does not demote the bootstrap superuser, so keep it as owner and migrator and create a separate runtime role. Migrations run in a one-shot container, the only place besides the database that holds the owner password, and the API checks for pending migrations at startup and refuses to run. On append-only tables the runtime role has only `INSERT` and `SELECT`. `ALTER DEFAULT PRIVILEGES` grants on every new table, so each new append-only table needs its own `REVOKE UPDATE, DELETE` and an entry in the test that checks privileges. An API with owner rights could disable the immutability triggers and rewrite history.

**Prove a privilege change by attempting the forbidden operation.** Do the cutover in place: take a fresh, verified backup, apply idempotent grants in one transaction, confirm the role is not superuser, run a `DELETE` on the audit table as the application role and expect "permission denied", and only then switch the connection string. Rollback is the previous connection string. Removing passwordless local access breaks every script that relied on it, so list the database's clients before the change.

**Reapply grants and revokes after every restore into a new cluster.** In a new cluster, `pg_restore` recreates the tables under the owner role, and the cluster's `ALTER DEFAULT PRIVILEGES` grants the runtime role `UPDATE` and `DELETE` on them. The dump has no `REVOKE` for privileges the runtime role never held in the source, so the append-only tables come back writable. Have the migration step reapply the runtime grants and revokes on every run, and run it before the API connects.

**Require password authentication on every connection path.** Use SCRAM-SHA-256 on the local socket inside the database container too. With `trust` on local connections, any process with a shell in that container can act as any role. Lock the client authentication rules with a configuration test.

**Put every state a guard depends on into the update's WHERE clause.** Bulk update methods skip the ORM's concurrency checks, so repeat the guard in SQL: compare the workflow status in the `WHERE` of the `ExecuteUpdateAsync` and return 409 when no row changes. A guard read outside the transaction lets a concurrent request change the state between the check and the write. Edit forms send back the row version they loaded, so a second browser tab cannot overwrite the first.

## 7. Cryptography & data protection

**Use established libraries, never roll your own.** Custom encryption, hashing, or token generation is almost always wrong. Use framework-provided or well-audited libraries (libsodium, BCrypt, PBKDF2, Argon2).

**Hash passwords with a modern algorithm.** BCrypt, scrypt, or Argon2id with appropriate work factors. SHA-256 alone, even with salt, is too fast. Rehash on login if the stored hash uses a deprecated algorithm.

**Encrypt PII at rest.** Fields like national IDs, financial data, and personal addresses should be encrypted at the column or application level, not just at the disk/volume level. Disk encryption protects against physical theft; column encryption protects against SQL injection and backup leaks.

**Use cryptographically secure random generators.** `Math.random()`, `System.Random`, and equivalents are not suitable for tokens, secrets, or session IDs. Use `RandomNumberGenerator`, `crypto.getRandomValues()`, or `/dev/urandom`.

**Never reuse IVs/nonces.** AES-GCM with a repeated nonce completely breaks confidentiality and authenticity. Use a counter or random nonce with sufficient length, and document the nonce strategy.

**Default to post-quantum or hybrid algorithms for new asymmetric cryptography.** Traffic and ciphertext recorded today can be decrypted later by an attacker with a quantum computer, so migrate key exchange and long-retained ciphertext first. Use `X25519MLKEM768` for TLS, a hybrid SSH key exchange (`sntrup761x25519-sha512@openssh.com` or an ML-KEM hybrid) and post-quantum recipients for encrypted backups (`age1pq1` recipients in age, ML-KEM-768 + X25519). Move signatures to ML-DSA once your tooling supports it; classical authentication can wait, except on documents that must stay verifiable for years. Keep AES-256-GCM, SHA-256/SHA-512, HMAC and PBKDF2. Existing data gets the current standard when it goes through a new operation (export, new backup, transfer), and signed documents keep their original signature.

**Enforce the cryptography policy with a scanner in CI.** A test scans the backend, the frontend, scripts, git hooks and CI workflows for new classical asymmetric primitives (RSA, ECDSA, ECDH, DSA, Ed25519). Each exception names the file, the rule and the section of the cryptography inventory that justifies it with residual risk and an exit plan. An exception whose inventory section is gone, or that no longer matches any finding, fails the test. Write down what the scanner cannot see: transitive dependencies, negotiation at runtime and infrastructure outside the repository.

**Inventory each cryptographic channel by evidence.** For each channel (browser to CDN, CDN to origin, application to each provider, host to cloud, operator to host, backups, data at rest), record what is configured, what clients negotiate, the residual risk and the next action. Use statuses that separate "measured in production", "deployed but not measured", "not deployed" and "supported only by the provider". Take evidence from access logs, the TLS details in cloud audit logs and client probes, and check the certificate issuer to rule out local TLS interception by an antivirus or a corporate proxy. A provider that accepts the hybrid does not make the channel hybrid: an outbound channel stays classical when the TLS library of your runtime, or of a CLI on the host, has no ML-KEM.

**Put the algorithm and key ID inside every ciphertext.** Use an envelope such as `{v, alg, kid, iv, ct}` with AES-256-GCM, and bind it to its record with associated data (the record ID), so a copied envelope does not decrypt anywhere else. Readers select the key by `kid` and can hold several keys, so a new key starts at once and the old one retires after its last ciphertext expires or is re-encrypted. Without a key ID a rotation has no end, because nothing tells which values still need the old key, and deleting that key loses data.

**Design queries around column encryption before encrypting.** Encrypted columns no longer support `LIKE`, ranges or sorting in the database. Use AES-256-GCM value converters with a version prefix, an HMAC blind index for equality lookups and uniqueness, and filtering and sorting in memory, and pin the columns that stay in plaintext with a test. Test with the real cipher: an `ILIKE` on an encrypted column fails with SQLSTATE `22025`, because the escape character gets encrypted too, while tests that use a pass-through encryptor stay green. Never delete a previous key while any row still uses it.

**Persist and encrypt the framework key ring.** Frameworks that protect cookies and tokens with a key ring (ASP.NET Core DataProtection) generate new keys on each container start unless the ring is persisted. Store it on a dedicated volume, encrypt it at rest (a custom AES-GCM `IXmlEncryptor`) and check after a restart that old keys still decrypt. The framework creates the matching `IXmlDecryptor` itself, through a parameterless constructor or one that takes `IServiceProvider`, and injects nothing else; with neither constructor, keys encrypt but never decrypt, and a new key is created on every boot.

## 8. File upload & download security

**Validate file type by magic bytes, not Content-Type header.** The `Content-Type` header is client-controlled and trivially spoofed. Read the first bytes of the file and verify against a known allowlist of signatures.

**Store uploads outside the webroot.** Uploaded files must never be directly accessible via URL. Serve them through an authenticated endpoint that streams the content with proper `Content-Disposition` headers.

**Sanitize filenames.** Strip path separators (`../`, `..\\`), null bytes, and special characters. Generate a server-side filename (UUID) and store the original name as metadata only.

**Scan before persisting.** Integrate antivirus/antimalware scanning in the upload pipeline. Quarantine files that fail scanning. Don't serve files that haven't been scanned.

**Set restrictive Content-Type on download.** Serve user-uploaded files with `Content-Type: application/octet-stream` and `X-Content-Type-Options: nosniff` unless you have a verified, safe MIME type. This prevents browser-side interpretation of malicious content.

**Bound image dimensions from the header, and enforce size limits at every layer.** Read width and height from the PNG `IHDR` chunk before decoding, and reject images outside your limits: a 20000x20000 one-bit PNG fits in about 50 KB and decodes to 1.6 GB of RGBA pixels. Reject an oversized declared length before buffering, and enforce the limit at each layer: reverse proxy (`client_max_body_size`), framework (`MultipartBodyLengthLimit`, `[RequestSizeLimit]`), domain validation and a database `CHECK`. Compute the file hash (SHA-256) on the server. Serve downloads with `Content-Disposition: attachment` and a CSP `sandbox` directive, and audit each download.

## 9. CORS, CSRF & HTTP security headers

**Never use wildcard CORS on authenticated endpoints.** `Access-Control-Allow-Origin: *` combined with credentials is rejected by browsers, but misconfigured reflection (echoing the request origin) is equivalent to wildcard and worse. Maintain an explicit allowlist of origins.

**Protect state-changing requests against CSRF.** Use anti-forgery tokens or rely on `SameSite=Strict` cookies. APIs that accept `application/json` exclusively with a custom header (`X-Requested-With`) get partial protection, but defense in depth is better.

**Set a strict Content Security Policy.** At minimum: `default-src 'self'`, no `unsafe-inline` or `unsafe-eval`. If inline scripts are required by the framework, use nonces. CSP is the single most effective XSS mitigation after output encoding.

**Apply standard hardening headers.** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY` (or CSP `frame-ancestors`), `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` to disable unused browser features (camera, geolocation, microphone).

**Enforce HSTS.** `Strict-Transport-Security` with `max-age` of at least one year and `includeSubDomains`. Preload if possible. Without HSTS, the first request to HTTP is interceptable.

**Hide server identification headers.** Strip or suppress `Server`, `X-Powered-By`, and similar response headers that reveal technology stack details. Configure at the reverse proxy level.

**Use restrictive cache directives on sensitive responses.** Responses containing tokens, PII, medical data, financial data, or account details must use `Cache-Control: no-store`. Authenticated GET endpoints should be reviewed for proxy and browser cache leakage. Intermediary caches (CDNs, corporate proxies) will store responses unless explicitly told not to.

**Allowlist redirect destinations.** Require allowlists or signed destinations for redirects, post-login return URLs, callback URLs, and deep links. Open redirect bugs are often treated as "low severity," but they are useful in phishing chains, token theft flows, and SSO abuse. Validate the target against a known set of allowed domains or paths before issuing a 3xx.

**Default every API response to `Cache-Control: no-store`.** Set it in one middleware, in `Response.OnStarting`, only when the endpoint chose no value. That covers errors and 429 responses, and endpoints that need caching opt into a private value. Without it, documents and JSON with personal data stay in the browser's disk cache after logout. The same middleware sets `Cross-Origin-Resource-Policy: same-origin` and `X-XSS-Protection: 0`, with one test per header.

**Repeat security headers in every nginx location that adds its own.** An `add_header` inside a `location` discards every `add_header` inherited from the server block. Keep the security headers in a shared include, include it in each location that adds a header, and test the served responses (Section 19).

**Keep duplicate CSP definitions identical, and widen them only from observed violations.** When the CSP exists in two places (a meta tag and a reverse-proxy header), a test compares them: editing one copy works in development and relaxes production. Use no wildcard sources, plus `object-src 'none'` and `base-uri 'self'`. For a vendor widget, allow in `script-src`, `connect-src` and `frame-src` only the hosts it was seen using in staging, and keep tracking hosts blocked. Reproduce a CSP error with browser extensions turned off first, since extensions inject their own scripts.

**Stop the CDN from rewriting your HTML.** CDNs can inject scripts, such as bot detection, into HTML. Serve `index.html` with `Cache-Control: no-cache, no-transform` so the CDN leaves it alone, instead of adding `'unsafe-inline'` to allow the injected script. `no-transform` also turns off the CDN's compression, so compress at the origin. Check the HTML as served in production, because hosting platforms can also inject analytics beacons that your privacy notice does not declare.

**Treat public verification pages as sensitive.** A public page that verifies a document by its identifier sends `X-Robots-Tag: noindex`, `Cache-Control: no-cache` and the full set of security headers, and has its own rate-limit zone that returns 429. It shows nothing beyond what verification needs, and the identifier stays out of the access and error logs (Section 15).

## 10. Error handling & information leakage

**Return generic error messages to clients.** Stack traces, SQL errors, internal paths, and class names must never reach the response body. Return a correlation ID that maps to detailed internal logs.

**Differentiate 401 and 403 carefully.** 401 means "I don't know who you are." 403 means "I know who you are and you can't do this." Returning 403 on a resource confirms its existence. For sensitive resources, consider returning 404 to unauthenticated users.

**Catch unhandled exceptions globally.** Every framework has a mechanism for a global exception handler or middleware. Use it. An unhandled exception that bubbles to the default error page leaks implementation details.

**Don't leak timing information.** Authentication checks (user exists vs. wrong password) should take constant time. Use constant-time comparison for tokens and secrets. Timing differences as small as a few milliseconds are exploitable.

**Don't expose debug artifacts in production.** Source maps, verbose error messages, stack traces, and development-only endpoints (Swagger, GraphQL playground) must be disabled or access-restricted in production. For source maps, make the setting explicit in build config so it can't regress silently.

**Show health-check details only to authenticated callers.** Anonymous callers get only the status, with the same HTTP status code as the detailed answer, so probes keep working. Dependency names and timings describe your infrastructure to anyone who asks.

## 11. Frontend

**Never store sensitive data accessible to JavaScript.** Tokens belong in HttpOnly cookies, not localStorage or sessionStorage. If PII must be cached client-side for framework requirements, clear it on logout and on 401.

**Validate on both sides.** Password rules, email format, and required fields should be enforced in the frontend for UX and in the backend for security. The backend is the source of truth; the frontend is a convenience.

**Avoid dangerous DOM APIs.** Zero usage of `dangerouslySetInnerHTML`, `innerHTML`, `eval()`, `document.write()`, or `Function()` constructor. If you must render HTML, use a sanitizer (DOMPurify) with a strict allowlist.

**Hardcode third-party script URLs, and bind their callbacks to the current page.** A script URL that configuration can change is a script-injection point, so make it a constant in code. Tag each load of a third-party widget with a counter and drop events from older loads; on unload, remove its DOM nodes and the globals it created. A widget API that only adds listeners keeps a callback from the previous record alive after the user opens another one, and data can be saved to the wrong record. A third-party script on your origin can read whatever the page can, so keep other sensitive panels off its route.

**Send client crash reports to your own endpoint.** Report frontend errors to your API, without personal data, instead of to a third-party error service, which would receive page state and become a processor of your users' data.

## 12. Infrastructure & containers

**Segment container networks.** A flat Docker network where all containers share one bridge means a compromised frontend container can reach the database directly. Separate into at least two networks: frontend (proxy + app) and backend (app + database).

**Set resource limits on every container.** CPU and memory limits prevent a compromised or runaway container from monopolizing host resources. Always set both `mem_limit` and `cpus` in production compose files.

**Prevent privilege escalation.** Add `security_opt: ["no-new-privileges:true"]` to all containers. This prevents processes inside the container from gaining additional privileges via setuid binaries or similar.

**Use read-only filesystems where possible.** Mount container filesystems as read-only and use tmpfs for directories that need writes (logs, temp). This limits what an attacker can do after gaining code execution.

**Enable Docker Content Trust.** `DOCKER_CONTENT_TRUST=1` verifies image signatures on pull. Prevents running tampered images.

**Use immutable image tags in registries.** Mutable tags (`:latest`) allow silent image replacement. Configure registries with `ImageTagMutability: IMMUTABLE` for production images.

**Make the database network internal, and drop container capabilities.** Mark the network between the API and the database `internal: true`, and put the certificate renewer on a network of its own. Drop all capabilities (`cap_drop: ALL`) and add back only what each process needs: nginx needs `CHOWN`, `SETUID`, `SETGID`, `NET_BIND_SERVICE` and `KILL`, the last one for reloads. Give read-only containers `tmpfs` mounts for the paths they write, and point caches such as `XDG_CACHE_HOME` there. Lock these settings with tests on the compose file.

**Remove anonymous volumes together with disposable containers.** Images such as `postgres` declare a `VOLUME`, so `docker rm -f` without `-v` leaves an anonymous volume with a full copy of the data, and a nightly job that forgets `-v` leaves one copy per night until the disk fills. Use `docker run --rm`, `docker rm -f -v` or a `tmpfs` data directory, compare `docker volume ls -q` before and after, and delete leftovers by exact ID. On a shared host, `docker volume prune` also deletes other projects' unused volumes.

**Restrict SSH to keys, hybrid key exchange and the operator's address.** Turn off password and keyboard-interactive login, put a hybrid key exchange first (`sntrup761x25519-sha512@openssh.com`) through a configuration drop-in, and open port 22 only to the operator's current address. Distribution crypto policies can leave the hybrid out of the defaults even when OpenSSH supports it, and a host rebuilt from a fresh image returns to those defaults, so make the drop-in part of provisioning. The SSH client bundled with the operator's operating system may lack the hybrid too: scripts pick a client that supports it and warn when none does.

## 13. Dependencies & supply chain

**Remove unused dependencies.** Every package in your dependency tree is attack surface. If it's referenced but has zero imports, remove it. Audit periodically.

**Automate dependency vulnerability scanning.** Run `npm audit` / `pnpm audit` / `dotnet list package --vulnerable` / Snyk in CI, not just on manual triggers. Block merges on new high/critical CVEs.

**Pin or lock dependency versions.** Use lockfiles (`pnpm-lock.yaml`, `packages.lock.json`) and commit them. Reproducible builds prevent supply chain drift.

**Harden the CI/CD pipeline.** The build/deploy pipeline is production infrastructure. Isolate runners, minimize secret exposure (scope secrets to the jobs that need them), restrict who can modify pipeline definitions, and sign build artifacts. A compromised pipeline can inject code into every release without touching the source repository.

**Generate and retain SBOMs.** For any nontrivial application, generate a Software Bill of Materials and retain build provenance for each release. This is broader than "run Snyk" -- it gives you traceability when a transitive dependency, build plugin, or base image becomes suspect. Tools like `syft`, `cdxgen`, or `dotnet sbom` produce CycloneDX/SPDX output.

**Block SAST findings always, and dependency advisories only when a manifest changed.** This narrows the merge block above for advisories. Advisory databases are queried live, so a newly published advisory turns an unchanged commit red, and red builds on unrelated commits teach people to skip the hooks. Block every new static-analysis finding. Block a new dependency advisory only when the diff touched a dependency manifest (lockfiles, package-manager configuration, `*.props`), and catch the rest with a weekly scheduled audit that fails and sends email. Judge hybrid project files such as `.csproj`, which also list resources, by content, with an allow-list of elements known to be inert. Compute the diff from the first commit of the push (`github.event.before` with `fetch-depth: 0`), and fail closed when the diff cannot be resolved or a finding comes from an unknown source. Run the same gate in CI, because local hooks can be skipped.

**Make a scanner that returns no result fail the gate.** Missing authentication, an exhausted quota, output that is not JSON or an unexpected exit code stop the pipeline instead of passing as "no vulnerabilities". Reset the last exit code before reading it, and require a logged flag to skip the scan. A scanner with a monthly quota can run once per delivery, in the deploy script before the version bump, while the advisory checks without a quota stay in CI. Restore dependencies without cache before scanning: with floating versions, a cached restore can keep an old resolution, and the scan then checks versions that are no longer being built.

**Give every accepted finding a justification and an expiry date.** Keep one versioned baseline for the hooks and CI. Each entry records the dependency path, the real exposure, what would trigger a new evaluation and a deadline. Move IDs that are no longer reported to a history section, since a lingering ID can hide a regression, and recheck any "no fixed version exists" against the registry, because a backported fix makes the acceptance obsolete.

**Pin CI actions to commit SHAs, and keep the workflow token read-only.** Reference each action by its full commit SHA with the version in a comment, set `permissions: contents: read` at the top, and install with `--frozen-lockfile`. Grant more permissions only to a job that runs no code from the pull request. Dependency-bot auto-merge covers patch versions only, waits for every test, security and image-build job, never checks out code and never deploys.

**Pair base-image updates with a scheduled scan of the images you ship.** Pin images to patch versions (never `:latest`), let a dependency bot propose new tags for Dockerfiles and CI actions, and build the images in every pull request. A weekly Trivy scan with `--ignore-unfixed` fails on new CRITICAL findings, and each `.trivyignore` entry carries an expiry date (`exp:`). A temporary package upgrade in a Dockerfile and its ignore entry are removed together.

**Make the image scanner read tags from the files that deploy.** A first job extracts the image tags from the Dockerfiles and the compose file, and fails if one is missing. A hardcoded tag list drifts from the Dockerfiles: bot pull requests that bump a tag then fail the consistency check, and base-image patches stall.

## 14. Secrets & configuration

**Never hardcode credentials in committed files.** Development defaults in `docker-compose.yml` or `appsettings.Development.json` are acceptable only if they're clearly dev-only and the file is never loaded in production. Production secrets must come from environment variables or a secrets manager.

**Don't expose secrets in health checks.** Health check commands that include passwords (e.g., `sqlcmd -P $SA_PASSWORD`) leak credentials in process listings and Docker inspect output. Use TCP checks or passwordless probes.

**Bind development ports to localhost.** Database ports exposed on `0.0.0.0` in dev can be reached by other machines on the network. Bind to `127.0.0.1` explicitly.

**Keep secrets off command lines and out of terminal output.** Command lines show up in process listings, shell history, logs and agent transcripts. Pass secrets to containers by inheritance (`docker run -e NAME` with no value), read them inside the container (`sh -c 'PGPASSWORD=$POSTGRES_PASSWORD psql ...'`), and pipe a new key into the server's environment file without echoing it. Verify by variable name or value length, never by printing the value. Scripts that handle secrets get behavior tests that fail when a secret reaches an argument or the output (Section 19).

**Give each runtime component its own narrow cloud credential.** The log shipper can create streams and put events in one log group, publish to one alert topic and send email from one address; it cannot read or delete logs, and the migration container does not receive it. A contact form's identity can call only `ses:SendEmail`, with `ses:FromAddress` and `ses:Recipients` conditions, and an account-wide alarm watches the send volume. Tests on the policy files reject wildcard resources and unneeded actions. Test the real call end to end as well: some services authorize against more than one resource (for SES, the sending identity and the default configuration set), so a policy can pass its tests and still deny every real send.

**Record for each secret where it lives, how it rotates and what is lost without it.** Keep the field-encryption and blind-index keys off the server as well, and prove they work by restoring a production backup with them. A database dump holds only ciphertext, so a restore without the application keys gives back unreadable fields, and a new blind-index key means recomputing every row.

**Finish every step that needs a secret before deleting its last copy.** Before deleting the only local copy of a key, list the pending steps that still use it (round-trip tests, decrypting a real object, rollout checks) and do them first. Each new export puts the secret on disk and in the clipboard again.

**Rotate a leaked secret first, and clean the history second.** Rotation ends the exposure. A rewritten git history still leaves the old value reachable: hosting services keep old commits through pull-request refs until their support removes them, and any old clone can push them back. After a rewrite, a CI gate that diffs against the previous push cannot find its base and fails closed, so plan a normal push right after.

## 15. Audit, logging & monitoring

**Distinguish operational logs from legal audit trails.** Application logs (Serilog, CloudWatch) are for debugging. Legal/compliance audit trails belong in the database with DB-level immutability guarantees. They serve different purposes and have different retention and tamper-resistance requirements.

**Implement immutable audit logging from day one.** Every create, update, delete, and sign operation on sensitive data should produce an append-only audit record. The audit table must be protected at the DB permission level (`DENY UPDATE, DELETE` for the runtime user), not just by application convention.

**Include integrity hashes in audit records.** Store a SHA-256 hash of the record state at the time of the event. This allows forensic verification that data hasn't been tampered with after the fact.

**Log all critical actions.** At minimum: authentication events, failed auth attempts, privilege changes, data deletions, document signings, and admin operations. Inject loggers into every service that performs destructive or sensitive operations.

**Never log secrets or PII.** Passwords, tokens, credit card numbers, and personal identifiers must be masked or excluded from logs. Use structured logging with explicit field selection, not `ToString()` dumps of request objects.

**Alert on anomalies, not just errors.** Sudden spikes in 401s, unusual geographic access patterns, bulk data exports, and off-hours admin activity should trigger alerts. Logging without monitoring is just disk usage.

**Correlate requests end-to-end.** Propagate a correlation ID from the edge proxy through every service and into the database. Without correlation, debugging a distributed issue across services is guesswork.

**Protect log integrity.** Ship logs to an external, append-only store. If an attacker compromises the application server, locally stored logs can be deleted or modified to cover tracks.

**Enforce append-only in several layers.** Give the audit entity no setters, revoke `UPDATE` and `DELETE` from the runtime role, and add a `BEFORE UPDATE OR DELETE` trigger. An append-only row can never be cleaned, so filter what goes in: store the username of a failed login only if it matches an account, because people type passwords into the username field; replace sensitive values with `[REDACTED]` and keep the field names; and keep binary content in separate tables outside the audit, with explicit metadata-only events.

**Serialize hash-chain writes inside an open transaction.** `pg_advisory_xact_lock` taken in autocommit is released at once, so two saves can read the same chain tail and fork the chain. Open the transaction before taking the lock, and have the interceptor throw when no transaction is open. Keep timestamps strictly increasing per chain, discard rows from a failed attempt before retrying, and store a chain version in each row, so the verifier can report old forks and keep checking. Document how to tell a race from tampering: two rows written close together with the same previous hash point to a race, and a payload hash that does not match points to an edit.

**Audit sensitive reads at a point every caller crosses.** Write one aggregate audit record per list request, without the search terms, and only after the fetch succeeds; give file downloads their own action. Background jobs pass the acting user explicitly, or an import creates records with no audit line. Coalesce reads from polling per actor within a time window, so polling does not flood the trail, and key them by actor, so a delegate's reads stay attributed to the delegate. Anonymous endpoints ignore any ambient cookie when attributing actions and budget their audit records by client IP. Store client IPs truncated to their network prefix.

**Redact secrets from exception messages and from the HTTP client's own logs.** Framework logging runs before your redaction: the built-in request logging of an HTTP client writes full URLs, with API keys and identifiers in the query string. Remove those loggers from typed HTTP clients (`.RemoveAllLoggers()` in .NET), pass exception messages through a redactor that fails closed on token query parameters, and log no third-party response bodies, apart from a masked, truncated error detail on specific endpoints. A convention test keeps the loggers off.

**Keep identifiers out of reverse-proxy logs in every URL spelling.** A regex over the raw `$request` misses double slashes, percent-encoded letters and absolute-form request lines. Use a dedicated `log_format` that logs a fixed path chosen by the matching `location`, after nginx normalizes the URL, add a case-insensitive `rewrite`, map the `Referer`, and raise `error_log` to `crit` in that location. A behavior test against the real reverse-proxy image checks each spelling.

**Alarm on missing signals.** An error-rate alarm stays quiet when nothing arrives, and a log sink that lacks one permission at startup delivers nothing. Add an alarm on the log service's ingestion metric (CloudWatch `IncomingLogEvents`) that fires when a whole evaluation period passes with no events, with missing data treated as breaching. Signals that prove something worked (backup, restore test, certificate check, uptime probe, log ingestion) treat missing data as breaching. Resource metrics such as memory and disk treat it as not breaching, because agent restarts leave gaps and the external probe covers a dead host.

**Check that each alarm watches a real series and that its notification arrives.** An alarm matches the exact set of dimensions of its metric: a shell variable that did not expand, or a partial set of dimensions, makes it watch a series that does not exist. Set the alarm state by hand to test the path to your inbox, confirm each topic's email subscription, and keep a script that checks every alarm and subscription exists. Create a missing-data alarm only after the first data point is published, or it fires at once.

**Monitor the certificate the server presents.** A daily job publishes the days left on the certificate served on the local TLS port and on the certificate file on disk. Alarm on the served value, below the point where renewal should already have happened, and treat missing data as breaching. Comparing the two values tells "renewal stopped" apart from "the reverse proxy did not reload".

**Probe from outside, on an endpoint that fails with the database.** External checkers call the health endpoint over HTTPS. It returns 503 when the database is unhealthy, and the alarm waits for several failed checks so a deploy restart does not page anyone. Rate limit the anonymous health endpoint well above the checkers' rate. A host that publishes its own health can lie after a compromise, and the outside probe does not depend on it. When the uptime alarm fires behind a CDN, look at the status the checkers received before suspecting the origin: a 403 served from the CDN's addresses means the CDN refused the checker.

**Keep personal data out of alerts by construction.** The alert interface accepts only a record ID and a timestamp, so the message (ID, time and a link to the administration page) cannot include report text or names. Email and chat channels are outside your trust boundary.

## 16. Backup & disaster recovery

**Automate backups and test restoration.** An untested backup is not a backup. Automate the backup schedule and document a restoration procedure that is tested periodically. Single points of failure (one instance, one volume) require extra diligence.

**Encrypt backups at rest.** Backup files contain the same sensitive data as the live database. Use encryption (KMS, SSE, or equivalent) for all backup storage.

**Make backups immutable with object lock in compliance mode.** In compliance mode (S3 Object Lock COMPLIANCE) nobody can delete an object or shorten its retention, the root account included, so choose periods with care: short retention for daily backups, long retention only for periodic archives. In a versioned bucket, expiring the current version only makes it noncurrent, and the noncurrent-version rule counts its days from that moment, so an object stays for the sum of both periods.

**Give the backup writer no way to read, list, delete or decrypt.** The backup writer can put objects, set retention, call `kms:GenerateDataKey` and publish its metric, and nothing else. The restore test assumes a separate role with get, list and `kms:Decrypt`, and no put or delete. A compromised writer then cannot read, enumerate or destroy the history. A test checks the split on the policy files.

**Encrypt the dump to public keys before it leaves the host.** Pipe `pg_dump` into `age` with two post-quantum recipients (`age1pq1`): one whose private key stays offline for disaster recovery, and one for the restore test. Provider-side encryption (SSE-KMS) stays on top; with server-side encryption alone, anyone holding read and decrypt permissions reads the dump. A preflight check rejects a missing, classical or misplaced recipient and aborts without a plaintext fallback. The restore test rejects a wrong private key, a single recipient, a classical recipient and a corrupted object. Each recipient can read the whole history it reaches, and a locked object can never be re-encrypted.

**Protect the backup key from being disabled or deleted.** Losing the key destroys every immutable backup. In the KMS key policy, deny `kms:DisableKey` and `kms:ScheduleKeyDeletion` to every principal, root included, and deny `kms:PutKeyPolicy` unless the session used MFA. Write that condition as `BoolIfExists` on `aws:MultiFactorAuthPresent` = `false`, because requests signed with access keys carry no such key and a plain `Bool` lets them through. Never use `--bypass-policy-lockout-safety-check`. Someone with full administrator rights can still register a new MFA device, so keep the deletion waiting period and its alarms.

**Restore the latest backup every day in a throwaway container.** Download the newest object, verify its checksum and its encryption header (number and type of recipients), decrypt in a stream, restore, run a smoke check on the hash chains, publish a success metric, and alarm when the metric is missing (Section 15). Probe readiness with a real query on the target database: during initialization the official PostgreSQL image runs a temporary server, and a probe can succeed against it before the real server starts.

**Rehearse disaster recovery off the production host.** Use only material kept outside the host. A script picks the latest object, verifies it, restores it into a production-like database, runs the migrations, starts the API and calls its health endpoint, then reports the measured data-loss window and the time until healthy. It refuses to run on the production host. Write down the steps the drill does not time, such as creating a machine, issuing a certificate or changing DNS. The daily restore test does not replace the drill, because it uses the host's credentials and never decrypts application fields.

**Keep the drill from leaking what it handles.** A drill makes a second full copy of production. Put the restored database on an `--internal` network with no published ports and its data on `tmpfs`, pipe the decryption into `pg_restore` so no plaintext file exists, generate throwaway database and token secrets, clean up on error as well, and compare the volume list before and after. `tmpfs` can still swap to disk, so run drills on a machine with an encrypted disk.

**Verify the restored database at the application level.** A successful `pg_restore` does not prove the data is usable or protected. In a read-only session, check aggregates only: no pending migrations; extensions, append-only triggers and revokes in place; every encrypted value decrypts; blind indexes and file hashes match; hash chains verify.

**Keep a register of what opens each backup generation.** For each backup format, write down the retention, the credentials and private key it needs and where each of them lives, with no secret in the register, and update it on every change of format or key. Keep old private keys as long as any object needs them, and keep a test proving the oldest format still restores.

**Encrypt manual production copies on the server too.** An ad-hoc dump skips the automated pipeline's protections. Keep only the public key on the server, refuse classical keys and plaintext output, check the hash end to end, and log each export without personal data.

## 17. DDoS & edge protection

**Don't expose application servers directly to the internet.** Place a CDN, WAF, or edge proxy (Cloudflare, AWS CloudFront + WAF, etc.) in front of your origin. Nginx rate limiting alone is insufficient against application-layer DDoS.

**Apply rate limiting at multiple layers.** Edge (per-IP, geographic), reverse proxy (per-route), and application (per-user, per-action). Each layer catches what the others miss.

**Accept origin traffic only from your CDN.** Open ports 80 and 443 only to the CDN's published IP ranges, and keep that list current. Restore the client IP from the CDN's header (`CF-Connecting-IP` with nginx `real_ip`) only because of that lock: on an origin open to everyone, any client can set the header. Use strict TLS between the CDN and the origin with a valid origin certificate, and sign the DNS zone with DNSSEC.

**Rate limit anonymous lookups by client network.** Give anonymous lookup endpoints their own tight `limit_req` zone in the reverse proxy, and group IPv6 clients by `/64` in the application's limiter, so rotating addresses do not reset the count. Forward CDN headers, such as the visitor's country, from every reverse-proxy `location` that needs them: a `location` that does not forward one turns off whatever depends on it, without an error.

**Plan for a compromise of your CDN.** The CDN terminates TLS and sees plaintext, so list it as a processor of everything it decrypts. If it is compromised, assume exposure, rotate secrets and revoke sessions, and do not expect your own logs to show the access. Turning off the CDN is not a quick fix when the origin firewall admits only the CDN.

**Let a server-verified bot check decide on public forms.** Verify the bot-check token on the server (`siteverify` for Turnstile). A filled honeypot field only tags the message after the bot check passes, because browser autofill fills honeypots named like real fields (company, website), and discarding those messages shows a real person a success screen while the message is lost. An in-memory rate limit in a serverless function counts per instance only, so treat it as a signal.

## 18. Two-factor authentication & account recovery

**Use TOTP from an authenticator app for 2FA.** TOTP proves possession of a device. NIST SP 800-63B does not accept email as an out-of-band authenticator, and an emailed code travels on the same channel as password reset, so email codes only supplement 2FA on risky logins.

**Keep 2FA state on the server.** Count 2FA failures per account in the database, never inside a stateless token. Reject a TOTP code from a time step already used, store recovery codes hashed and single-use, encrypt the TOTP secret at rest and redact it from audit records, and require the current password to turn 2FA on or off.

**Roll out mandatory 2FA with a deadline, and enforce it on every session path.** One policy object decides who must enroll and by when, and a banner warns during the grace period. After the deadline, login leads only to enrollment and issues no tokens, and the refresh endpoint rejects accounts that still owe enrollment, so sessions issued before the deadline end. During forced enrollment, show the QR code only after the user enters a code sent to the email on file; otherwise someone holding only the password binds their own authenticator. Refuse the login when that email cannot be sent, and block accounts with no email until one is registered.

**Fail closed when a step-up code cannot be delivered.** When a risky login needs an email code (a step-up) and the code cannot be sent, return 503 with no tokens, cookies or pending step-up, audit the refusal, and leave the user's login history unchanged, so the next attempt from the same place does not look familiar. Count only a known set of sender results as "sent". When the sender only logs a failure, a missing cloud permission can deny every security email while the step-up lets logins through, so pair this rule with an alarm on delivery.

**Let unusual logins warn or step up, never block.** Score each login against the user's history of country, network prefix and device, never the exact IP, which changes under carrier NAT and IPv6. A moderate score emails the user a notice, and a high score asks for a step-up (or the TOTP code, for users who have one). Blocking stays with the brute-force lockout (Section 2). Take the country from your CDN's header, and trust it only because the origin accepts traffic from the CDN alone (Section 17).

**Verify recovery requests through a contact already on file.** A request that arrives from a new phone number or address gets its answer on the old one. Never ask for a password or a code. Whoever takes over a phone or a mailbox usually starts by asking support to remove 2FA.

**Never let an administrator set or learn a user's password.** An administrator can only send the owner a single-use, short-lived reset link. The reset revokes every session and keeps 2FA in force. If the mailbox is also compromised, disable the account and fix the email before sending the link.

**Treat an administrator's 2FA reset as a sensitive operation.** The reset removes the authenticator and the recovery codes, revokes sessions, emails the owner, forces a new enrollment and writes an audit record. Administrators cannot turn off their own 2FA this way, and an account owner can reset only their own delegates. Users recover on their own with one-time recovery codes.

## 19. Security testing & verification

**Lock every security invariant with a test.** Convention tests scan the code for rules that reviewers would otherwise check by eye: every string input has a maximum length, the anonymous and delegate endpoint lists match their pinned copies, client enums go through the safe parser, images are pinned, CSP copies match, policy files have no wildcard resources and the compose file keeps its hardening keys. A rule without a test lasts until the next refactor.

**Prove configuration by behavior.** A test that reads a configuration file proves the directive is present; only a request proves its effect. Start the production reverse-proxy image with the tracked configuration in front of a fake API, and check the served headers, the cache directives, the 429 from each rate-limit zone and the redaction in the logs. For TLS, connect from another container as several client types (hybrid only, hybrid announced with a classical key share first, classical only, TLS 1.2) and check the negotiated group in the client trace and in the access log. Tests read the tracked source of deploy-time files, never a git-ignored copy that a clean CI checkout lacks.

**Test encryption and database rules against the real engine.** A pass-through encryptor or an in-memory database hides queries that fail on encrypted columns, missing privileges and races on hash chains. Run those tests against a real PostgreSQL in a container (Testcontainers) with the real cipher.

**Test scripts that handle secrets with fake tools on the PATH.** Put fake `docker`, `aws` and `age` executables first on the PATH, record the arguments they receive, and fail the test when a secret reaches a command line or the output, when the restored database leaves the internal network or `tmpfs`, or when cleanup leaves a volume behind.

**Check that the test runner calls every guard.** A CI test requires each guard and assertion script to appear on a live, uncommented line of the test runner, and manual exceptions need a written reason: a missing or commented-out call turns a control off without an error. Guards also test themselves against known-bad input; the test for an agent hook first proves it rejects a hook that allows everything and one that denies everything.

**Run active scans only against a disposable copy, and confirm they stayed logged in.** A DAST scan against a throwaway database and API cannot damage real data. Remove the endpoints that end the session (logout, revoke) from the OpenAPI document you give the scanner, because URL exclusions are not always honored and a scanner that logs itself out reports "0 high" for the anonymous surface only. Report the share of 401 responses with the result, and destroy the copy and its dump afterwards.

## 20. Deploy & change safety

**Take a fresh backup before switching containers, and verify it.** Trigger the backup pipeline on the host before the switch, and confirm the new object, its retention lock and the success metric. A copy on a developer's machine does not count as the deploy backup: it has no retention lock and puts production data on a laptop.

**Require a specific approval for destructive migrations.** A migration that drops a column or a table, narrows a type, removes a constraint or rewrites data in place needs the exact SQL it runs, its rollback, the data-loss risk and an explicit approval to run it in production. A generic "commit and deploy" does not count. Generate migrations with the tool, never by hand.

**Ship only build artifacts and configuration.** The deploy sends images, the compose file and the reverse-proxy configuration, and passes the version inline. Each environment file stays on its own machine and is never copied in either direction.

**Validate the new configuration before stopping the running stack.** Run `docker compose config -q` before `docker compose down`, so an error in the new configuration does not leave production stopped. Edit environment files by deleting the old line and appending the new one with a leading newline, then check the value's length without printing it: appending to a file whose last line has no newline joins the new secret to the previous line.

**Type-check from scratch before deploying.** The dev server does not type-check, the test runner only transpiles, and an incremental build can report success from a stale `.tsbuildinfo` while a type error sits in the tree. Run the backend tests, the frontend tests and `tsc -b --force` before every deploy, type-check in CI on a clean checkout, and make sure some configuration type-checks the test files, which app configurations often exclude.

**Keep the previous release's images for rollback.** Remove old images by tag and keep the current and the previous release; `docker image prune -af` deletes the rollback target.

## 21. Incident response

**Derive every notification deadline from the strictest legal or contractual clock.** Count from the moment you became aware. Unauthorized internal access ranks high, and when you are unsure whether there is risk to people, assume there is. A processor notifies its customer early enough for the customer to meet its own deadline with the regulator, and notices to the regulator and to affected people run in parallel. A lower severity tier never allows a longer deadline than the contract or the law.

**Deliver security reports out of band.** When a user files a security report in the app, save the report and its audit record, then email the operator through the alert topic, without personal data. The sender never throws and logs failures at error level, so a failed alert never blocks the report. An in-app badge is seen only while an operator is logged in, so it cannot be the only notice.

**Prepare the containment step for each attack vector.** An administrator can revoke one user's sessions without disabling the account, and a leaked credential needs rotation. A leak caused by a code bug has no button: it needs a deploy, so the deploy path must stay fast and tested.

**Prove the audit trail would record an access before trusting its silence.** An empty audit trail proves nothing until a positive control shows the access path writes to it. Confirm that access to another owner's records is blocked on every route (list, by ID, search, sub-resources) and that a legitimate read creates an audit record. List, search and dashboard views are the usual gaps, because they return data without passing through the single-record path that writes the audit record.

**Rerun the incident queries after every change to the data format.** Encrypting a column breaks any runbook query that filters on it, and the break shows up in the middle of an incident. Give the break-glass path a search from name to ID, so investigators do not need a shell on production.

**Rehearse the plan, and keep every decision in version control.** Run tabletop exercises on the real interface. Give each corrective action an owner and check that it reached production; a fix merged to the main branch leaves users exposed until it deploys. Record every determination, including a decision not to notify, together with its reasoning.

## 22. Data lifecycle & privacy

**Close accounts in a fixed order: verify identity, export, confirm in writing, deactivate.** Only the data owner can run the export, and the export is audited; administrators and delegates cannot run it. The export lists the documents it could not include, and that list is checked before confirming. Deactivation revokes the sessions of the owner and of the owner's delegates.

**Deactivate instead of deleting when records have a legal retention period.** The API and the database refuse to delete a user who owns records, and side data such as login history is purged on its own schedule. Keep the dated confirmation of each deactivation outside the database: restoring an older backup brings deactivated accounts back, and the confirmation lets you apply the deactivation again.

**Send processors and notification channels only what they need.** Alerts and notification emails carry an ID, a timestamp and a link, never the content. Escape free text before it goes into a vendor's HTML field. Every third party that receives personal data becomes a processor you have to declare, which is a reason to keep crash reports on your own infrastructure (Section 11).

**Keep personal data out of product analytics by construction.** Validation events carry the field name, never the value. Store no IP addresses, and count unique visitors with an HMAC whose key rotates daily. Send nothing when the browser signals Do Not Track or Global Privacy Control, and set cookies only after opt-in.

**Encrypt retained form submissions, and let them expire.** Encrypt each stored copy of a form submission, leave out the IP address and the bot-check token, and set an automatic expiry (`expirationTtl` in Workers KV) equal to the period stated in the privacy notice; delete a copy on request. A storage failure does not block sending the message.

## 23. AI coding agents & developer tooling

**Write production-safety rules into the agent's instruction file.** List the forbidden actions concretely: destructive SQL, deleting volumes, force push, weakening backups or authentication as a side effect, disabling tests, and any remote or cloud change without an explicit instruction in the current message. "Looks ready to deploy" is not an instruction. Read-only investigation is allowed, and when in doubt the agent asks.

**Block pushes with a hook until the human writes the order.** In Claude Code, a `UserPromptSubmit` hook records a single-use grant only when the human's message orders the push; a question, a negation, a condition or a report grants nothing, and the next message revokes the grant. A `PreToolUse` hook denies, with exit code 2, any shell command that pushes without a grant, and a git `pre-push` hook consumes the grant, which also covers pushes started from inside scripts. The grant expires after a few hours. An answer to a question the agent asks through a tool never reaches the hook, so it cannot authorize a push.

**Enforce rules that must hold in bypass mode with exit-code hooks.** In `bypassPermissions` mode, permission rules of type `ask` ask nothing, while a `PreToolUse` hook that exits with code 2 still blocks. Make the wrapper exit 2 when the hook script cannot run, deny input the hook cannot parse, and set the hook to block on failure (`onFailure: block`).

**Make the guard deny the known ways around it.** The push hook also denies `--no-verify`, changes to the git hooks path, removal of git config sections, low-level send commands, git configuration passed through environment variables, clearing the variables that identify the agent's environment, and running the grant step by hand. Write down what the hook cannot see, and cover those routes in the instruction file.

**Never put a secret in a command the agent runs.** Approving a command with "don't ask again" stores the whole command line as an allow rule in the agent's local settings file, password included. If that file is under version control, the password reaches the repository history, where a secret scanner with default rules may not flag it; a custom rule for password assignments does. Pass secrets through a temporary file deleted at the end, or let the human run the command, keep the agent's local settings out of version control, and never print that file whole. Section 14 covers rotation after a leak.

**Run cloud tool servers under a dedicated read-only role.** MCP servers that call cloud APIs get their own role, which only one principal can assume (`sts:AssumeRole`), never the developer's administrator profile. Each server's environment pins `AWS_PROFILE` and `AWS_DEFAULT_PROFILE` and sets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` to empty strings, because a server inherits the agent's whole environment and an inherited access key can win over the pinned profile.

**Deny data-plane reads explicitly.** A read-only managed policy still reads data: object contents, log events, parameters, table items and function configuration. Attach an inline `Deny` on those actions (`s3:GetObject`, `logs:GetLogEvents`, `logs:StartQuery`, `ssm:GetParameter`, `dynamodb:Scan`, `lambda:GetFunctionConfiguration`, `ec2:GetConsoleOutput` and similar). Verify with the policy simulator and by reading a name that does not exist: the answer must be AccessDenied, not "not found". Keep a list of the reads the deny does not cover.

**Deny tool calls that choose their own cloud profile.** Some tool servers accept a profile parameter that overrides the pinned environment. A `PreToolUse` hook rejects any tool input key containing "profile", at any depth, unless the value is empty or names the read-only profile; it exits 2 with the reason on stderr and blocks on failure.

**Pin tool servers to exact versions.** Never use `@latest`: an unpinned server installs the newest release at every session start and runs with whatever credentials the agent holds. Python servers launched with `uvx` also get `--exclude-newer` with an absolute UTC timestamp, which freezes their transitive dependencies (a relative duration moves with the clock). To upgrade, compare the resolved dependency lists, look for new parameters or variables that select credentials, and change the version and the date together.

**Start browser automation only on explicit request.** A browser session carries the developer's logins and can reach real data. The agent drives a browser only when the human asks for it, or through a skill that requires it; a running dev server is not permission. Dev servers the agent starts or stops go back to the state it found them in.
