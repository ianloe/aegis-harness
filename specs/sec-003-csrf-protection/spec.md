# Feature Specification: Cross-Site Request Forgery (CSRF) Protection

**Feature Branch**: `sec-003-csrf-protection`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Prevent attackers from causing a logged-in user's browser to perform unwanted state-changing actions, using defence in depth: SameSite cookies, anti-CSRF tokens, and origin verification, aligned to the OWASP CSRF Prevention Cheat Sheet."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Forged cross-site form posts are rejected (Priority: P1)

A logged-in user visits a malicious site that auto-submits a form to the application (e.g. "transfer funds" or "change email"). The application rejects the request and no state changes.

**Why this priority**: This is the core CSRF attack and can lead directly to account takeover or financial loss.

**Independent Test**: Can be fully tested by hosting an attacker page on a different origin that submits a POST to each state-changing endpoint, and confirming every request returns 403 with no side effects.

**Acceptance Scenarios**:

1. **Given** an authenticated user, **When** a cross-site page submits a POST without a valid CSRF token, **Then** the server responds 403 and performs no action.
2. **Given** an authenticated user, **When** a same-origin form submits a POST with a valid token, **Then** the action succeeds.
3. **Given** a request whose `Origin` header names a different origin, **When** it reaches a state-changing endpoint, **Then** it is rejected regardless of token presence.

---

### User Story 2 - State never changes on safe methods (Priority: P1)

GET, HEAD and OPTIONS requests never change server state, so image tags, links and prefetches cannot trigger actions.

**Why this priority**: Token and SameSite protections typically exempt safe methods; a state-changing GET bypasses them all.

**Independent Test**: Can be tested by enumerating all routes and confirming none with side effects are reachable by GET.

**Acceptance Scenarios**:

1. **Given** the route inventory, **When** reviewed by automated test, **Then** no GET/HEAD/OPTIONS handler writes data, sends messages or changes state.

---

### User Story 3 - API clients are protected without breaking integrations (Priority: P2)

Browser-based SPA calls to the JSON API are protected; machine-to-machine clients using bearer tokens in the `Authorization` header are not burdened with CSRF tokens.

**Why this priority**: APIs are a frequent CSRF gap when they accept cookie authentication and simple content types.

**Independent Test**: Can be tested by sending cross-origin `text/plain` and `application/x-www-form-urlencoded` requests to cookie-authenticated API endpoints and confirming rejection.

**Acceptance Scenarios**:

1. **Given** a cookie-authenticated API endpoint, **When** a request arrives with `Content-Type: text/plain`, **Then** it is rejected with 415.
2. **Given** a cookie-authenticated API endpoint, **When** a request lacks the required custom header (e.g. `X-CSRF-Token`) or token, **Then** it is rejected with 403.
3. **Given** a client authenticating only with a bearer token in the `Authorization` header and no cookies, **When** it calls the API, **Then** no CSRF token is required.

---

### User Story 4 - Login and logout are protected (Priority: P3)

Login CSRF (forcing the victim into the attacker's account) and forced logout are prevented.

**Why this priority**: Login CSRF can capture a victim's subsequent activity in an attacker-controlled account.

**Independent Test**: Can be tested by submitting a cross-site login form and confirming rejection.

**Acceptance Scenarios**:

1. **Given** the login form, **When** submitted cross-site without a pre-session token, **Then** the login is rejected.
2. **Given** a logout endpoint, **When** called via cross-site GET, **Then** it has no effect (logout requires POST with token).

---

### Edge Cases

- What happens when the `Origin` header is absent (some older browsers, privacy extensions)? Fall back to `Referer` validation, then to token validation; reject if all are absent on a state-changing request.
- What happens when a token expires while a user has a form open for a long time? The server rejects with a clear "page expired, please retry" message and a fresh token, never silently applying the action.
- How does the system handle subdomains controlled by third parties? SameSite treats them as same-site, so token validation MUST NOT rely on SameSite alone, and cookies MUST NOT be scoped to the parent domain.
- What happens with multipart file uploads? They are state-changing and require tokens like any other POST.
- What happens with CORS preflight bypass attempts? CORS policy (SEC-006) never reflects arbitrary origins with credentials.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: All state-changing operations MUST use POST, PUT, PATCH or DELETE; GET, HEAD and OPTIONS MUST be side-effect free.
- **FR-002**: Session cookies MUST set `SameSite=Lax` at minimum (`Strict` for high-risk applications), as defence in depth only.
- **FR-003**: Every state-changing request authenticated by cookies MUST carry a valid anti-CSRF token using either the synchroniser token pattern (server-side token bound to the session) or the signed double-submit cookie pattern (HMAC bound to the session ID). Naive (unsigned) double-submit MUST NOT be used.
- **FR-004**: CSRF tokens MUST have at least 128 bits of entropy, be generated by a CSPRNG, and be rotated at login and privilege change.
- **FR-005**: Tokens MUST be sent in a request header or hidden form field, never in a URL or query string.
- **FR-006**: Token comparison MUST be constant-time.
- **FR-007**: Server MUST verify the `Origin` header (falling back to `Referer`) against an allowlist of the application's own origins for all state-changing requests.
- **FR-008**: Server SHOULD use Fetch Metadata (`Sec-Fetch-Site`) to reject cross-site state-changing requests where the header is present and its value is `cross-site`.
- **FR-009**: Cookie-authenticated JSON APIs MUST require `Content-Type: application/json` and a custom request header, and MUST reject simple content types.
- **FR-010**: Login forms MUST be protected with a pre-session CSRF token.
- **FR-011**: Highly sensitive actions (password, email, MFA, payment changes) MUST additionally require reauthentication or user interaction per SEC-002 FR-014.
- **FR-012**: The application MUST use the framework's built-in CSRF protection where one exists, rather than a custom implementation, and MUST NOT disable it per route without a documented exception.
- **FR-013**: CSRF validation failures MUST be logged per SEC-008 with origin, route and account (no token values).

### Key Entities

- **CSRF Token**: Secret bound to a user session (or pre-session for login), with issue time and rotation status.
- **Trusted Origin Allowlist**: Configured list of scheme + host + port values considered same-origin for the application.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An automated cross-origin test suite runs in CI against 100% of state-changing routes, with 0 successful forged requests.
- **SC-002**: Route inventory shows 0 state-changing handlers on safe HTTP methods.
- **SC-003**: Fewer than 0.1% of legitimate requests fail CSRF validation in production (measured over 30 days).
- **SC-004**: External penetration test reports zero CSRF findings.

## Assumptions

- Browser clients are modern evergreen browsers that send `Origin` and support `SameSite`.
- Applications use cookie-based sessions per SEC-002 for browser users.
- Machine-to-machine clients authenticate via `Authorization` header tokens and do not send cookies.

## References

- OWASP Cross-Site Request Forgery Prevention Cheat Sheet
- OWASP ASVS, Session Management and API chapters
- W3C Fetch Metadata Request Headers
