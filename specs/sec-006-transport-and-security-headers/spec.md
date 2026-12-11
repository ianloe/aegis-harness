# Feature Specification: Transport Security, Security Headers and CORS

**Feature Branch**: `sec-006-transport-and-security-headers`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Establish baseline TLS configuration, HTTP security response headers (HSTS, CSP, framing, MIME sniffing, referrer, permissions), cookie defaults and CORS policy for all web applications and APIs."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - All traffic is encrypted with modern TLS (Priority: P1)

Users and clients always connect over TLS 1.2 or 1.3 with strong cipher suites; plaintext HTTP is never used for content.

**Why this priority**: Without transport encryption, every other control (sessions, passwords, tokens) can be intercepted.

**Independent Test**: Can be fully tested by scanning every public endpoint with a TLS scanner and confirming protocol versions, cipher suites and certificate validity.

**Acceptance Scenarios**:

1. **Given** a client attempting TLS 1.0 or 1.1, **When** it connects, **Then** the handshake is refused.
2. **Given** a plain HTTP request, **When** received, **Then** the server responds with a 301 redirect to HTTPS and serves no content.
3. **Given** a TLS scan, **When** run against production, **Then** no weak ciphers (RC4, 3DES, CBC-mode with SHA-1, export, NULL) are offered and forward secrecy is used.

---

### User Story 2 - Browsers enforce HTTPS and block common client-side attacks (Priority: P1)

Every HTML response carries headers that make browsers enforce HTTPS, restrict script sources, prevent framing, and stop MIME sniffing.

**Why this priority**: Security headers are low-cost, high-impact mitigations for XSS, clickjacking and downgrade attacks.

**Independent Test**: Can be tested by fetching representative pages and APIs and asserting the presence and values of required headers.

**Acceptance Scenarios**:

1. **Given** any HTTPS response, **When** inspected, **Then** it includes `Strict-Transport-Security: max-age=31536000; includeSubDomains`.
2. **Given** an HTML response, **When** inspected, **Then** it includes a CSP with nonce- or hash-based `script-src`, `object-src 'none'`, `base-uri 'none'` and `frame-ancestors 'none'` (or an explicit allowlist).
3. **Given** a malicious site framing the application, **When** loaded, **Then** the browser refuses to render the frame.
4. **Given** any response, **When** inspected, **Then** it includes `X-Content-Type-Options: nosniff` and an explicit `Content-Type` with charset.

---

### User Story 3 - Cross-origin access is explicitly controlled (Priority: P2)

Only approved origins can make credentialed cross-origin requests to APIs.

**Why this priority**: Misconfigured CORS (reflecting any origin with credentials) exposes authenticated data to any website.

**Independent Test**: Can be tested by sending requests with arbitrary `Origin` values and asserting CORS response headers.

**Acceptance Scenarios**:

1. **Given** a request from an unlisted origin, **When** received, **Then** no `Access-Control-Allow-Origin` header is returned.
2. **Given** a request with `Origin: null`, **When** received, **Then** it is not allowed.
3. **Given** a credentialed endpoint, **When** inspected, **Then** `Access-Control-Allow-Origin` is never `*`.

---

### User Story 4 - CSP is rolled out without breaking the application (Priority: P3)

The team deploys CSP in report-only mode first, reviews violations, then enforces.

**Why this priority**: Enforcing an untested CSP risks outages; a staged rollout makes adoption safe.

**Independent Test**: Can be tested by deploying `Content-Security-Policy-Report-Only` and confirming reports arrive at the collector.

**Acceptance Scenarios**:

1. **Given** report-only mode, **When** violations occur, **Then** reports are received and triaged before enforcement.

---

### Edge Cases

- What happens with legacy clients that do not support TLS 1.2? They are unsupported; exceptions require a documented risk acceptance and isolated endpoint.
- How are third-party scripts (analytics, payments) handled under CSP? Loaded via nonce-tagged loader with `strict-dynamic`, and covered by Subresource Integrity where served from fixed URLs.
- What about applications that legitimately need framing by partners? `frame-ancestors` lists the exact partner origins.
- How is HSTS preloading handled? Only after confirming every subdomain supports HTTPS, since preload is hard to reverse.
- What about internal service-to-service traffic? TLS (preferably mTLS) also applies; headers are less relevant for non-browser traffic.

## Requirements *(mandatory)*

### Functional Requirements

**Transport**

- **FR-001**: All endpoints MUST support TLS 1.3 and MAY support TLS 1.2; TLS 1.1 and below and all SSL versions MUST be disabled.
- **FR-002**: Only AEAD cipher suites with forward secrecy (ECDHE) MUST be offered for TLS 1.2.
- **FR-003**: Certificates MUST be issued by a trusted CA, use RSA 2048+ or ECDSA P-256+, be renewed automatically, and be monitored for expiry with at least 14 days' warning.
- **FR-004**: HTTP MUST redirect to HTTPS (301) and MUST NOT serve content or set cookies over HTTP.
- **FR-005**: System SHOULD plan for post-quantum readiness by tracking support for hybrid key exchange (e.g. X25519MLKEM768) in TLS libraries and enabling it when supported by the platform.

**Response headers**

- **FR-006**: All HTTPS responses MUST include `Strict-Transport-Security` with `max-age` of at least 31536000 and `includeSubDomains`; `preload` [NEEDS CLARIFICATION: submit apex domain to HSTS preload list?].
- **FR-007**: HTML responses MUST include a Content Security Policy that at minimum: uses nonces or hashes for scripts (no `'unsafe-inline'` or `'unsafe-eval'` in `script-src`), sets `object-src 'none'`, `base-uri 'none'`, and `frame-ancestors` to `'none'` or an explicit allowlist, and sets a `report-to` endpoint.
- **FR-008**: Responses MUST include `X-Content-Type-Options: nosniff` and an accurate `Content-Type` with charset.
- **FR-009**: Responses MUST include `Referrer-Policy: strict-origin-when-cross-origin` (or stricter).
- **FR-010**: Responses MUST include a `Permissions-Policy` disabling unused powerful features (e.g. `camera=(), microphone=(), geolocation=(), payment=()`).
- **FR-011**: HTML responses SHOULD include `Cross-Origin-Opener-Policy: same-origin` and, where compatible, `Cross-Origin-Resource-Policy: same-origin`.
- **FR-012**: Responses containing sensitive or personal data MUST include `Cache-Control: no-store`.
- **FR-013**: Responses MUST NOT disclose software versions (e.g. remove or genericise `Server` and `X-Powered-By`).
- **FR-014**: `X-Frame-Options: DENY` SHOULD be sent alongside `frame-ancestors` for legacy browser coverage.

**Cookies**

- **FR-015**: All cookies MUST set `Secure`; authentication cookies MUST additionally follow SEC-002 FR-003.

**CORS**

- **FR-016**: CORS MUST use an explicit allowlist of exact origins; origins MUST NOT be reflected from the request, and `null` MUST NOT be allowed.
- **FR-017**: `Access-Control-Allow-Credentials: true` MUST NOT be combined with a wildcard origin.
- **FR-018**: Allowed methods and headers MUST be limited to those required, and `Access-Control-Max-Age` SHOULD be no more than 7200 seconds.

**Assurance**

- **FR-019**: Header and TLS configuration MUST be defined centrally (gateway, CDN or shared middleware) and verified by automated tests in CI and periodic external scanning.

### Key Entities

- **Header Policy**: Versioned, centrally managed set of response headers per application type (HTML app, JSON API, static assets).
- **CORS Allowlist**: Exact origin list per API, with owner and justification.
- **TLS Profile**: Approved protocol versions, cipher suites and certificate parameters.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of public endpoints score A or higher on an industry TLS scanner (e.g. SSL Labs) and A on a security headers scanner.
- **SC-002**: CSP is enforced (not report-only) on 100% of HTML applications within [NEEDS CLARIFICATION: target timeframe, e.g. 6 months].
- **SC-003**: 0 certificate expiry incidents in a 12-month period.
- **SC-004**: 0 CORS misconfiguration findings in penetration tests.

## Assumptions

- A CDN, API gateway or reverse proxy is available to apply headers and TLS centrally.
- A CSP violation report collector is available or will be deployed.
- Browser support targets current evergreen browsers.

## References

- OWASP HTTP Headers Cheat Sheet and Content Security Policy Cheat Sheet
- OWASP Transport Layer Security Cheat Sheet
- Mozilla Server Side TLS guidelines (Modern / Intermediate profiles)
- NIST SP 800-52 Rev. 2 (TLS implementation guidance)
