# Feature Specification: Server-Side Request Forgery (SSRF) Protection

**Feature Branch**: `sec-004-ssrf-protection`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Prevent the server from being induced to make requests to unintended destinations (internal services, cloud metadata endpoints, localhost, private networks) when it fetches URLs or connects to hosts influenced by user input, aligned to the OWASP SSRF Prevention Cheat Sheet."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Internal and metadata addresses are unreachable via user-supplied URLs (Priority: P1)

A feature lets users supply a URL (webhook, avatar import, link preview, PDF render, document import). An attacker supplies an internal address such as `http://169.254.169.254/latest/meta-data/` or `http://localhost:6379`. The request is blocked before any connection is made.

**Why this priority**: SSRF against cloud metadata services is a well-documented path to credential theft and full cloud account compromise.

**Independent Test**: Can be fully tested by submitting a corpus of malicious URLs (private ranges, loopback, link-local, encoded and alternative IP notations, IPv6) to each URL-fetching feature and confirming all are rejected with no outbound connection observed.

**Acceptance Scenarios**:

1. **Given** a URL-fetching feature, **When** a user submits `http://169.254.169.254/`, **Then** the request is rejected and no connection is attempted.
2. **Given** a URL with an alternative IP encoding (e.g. `http://2130706433/`, `http://0x7f.0.0.1/`, `http://[::ffff:127.0.0.1]/`), **When** submitted, **Then** it is normalised, recognised as loopback, and rejected.
3. **Given** a hostname that resolves to a private address (e.g. `internal.attacker.example` -> `10.0.0.5`), **When** submitted, **Then** it is rejected after DNS resolution.
4. **Given** a legitimate public URL on an allowed scheme and port, **When** submitted, **Then** the fetch succeeds.

---

### User Story 2 - DNS rebinding and redirects cannot bypass validation (Priority: P1)

An attacker uses a domain that resolves to a public IP at validation time and a private IP at connection time, or a public URL that redirects to an internal one.

**Why this priority**: Validation that checks the hostname but connects separately is trivially bypassed; this is the most common SSRF filter failure.

**Independent Test**: Can be tested using a rebinding test domain and a redirecting endpoint pointing to an internal address.

**Acceptance Scenarios**:

1. **Given** a domain whose DNS answer changes between lookups, **When** fetched, **Then** the connection is made only to the IP that was validated (resolution pinned).
2. **Given** a public URL returning a 302 to `http://127.0.0.1/admin`, **When** fetched, **Then** the redirect is either refused or the new target is fully revalidated and rejected.

---

### User Story 3 - Webhook destinations are controlled (Priority: P2)

Tenants register webhook endpoints. Destinations are validated at registration and at every delivery.

**Why this priority**: Webhooks are long-lived, attacker-configurable outbound requests.

**Independent Test**: Can be tested by registering a valid webhook, changing its DNS to a private IP, and confirming delivery is blocked.

**Acceptance Scenarios**:

1. **Given** a registered webhook, **When** its hostname later resolves to a private IP, **Then** delivery is blocked and the tenant is notified.
2. **Given** a webhook URL using a non-HTTPS scheme, **When** registered, **Then** it is rejected.

---

### User Story 4 - Network layer contains any bypass (Priority: P2)

Even if application validation fails, the fetching component cannot reach internal networks or metadata services.

**Why this priority**: Defence in depth: application-layer filters have a long history of bypasses.

**Independent Test**: Can be tested by executing a raw connection to an internal address from the fetcher's runtime and confirming the network blocks it.

**Acceptance Scenarios**:

1. **Given** the URL-fetching service, **When** it attempts to connect directly to an internal CIDR, **Then** egress controls block the connection.
2. **Given** a cloud workload, **When** it queries the instance metadata service without a session token, **Then** the request fails (IMDSv2 or equivalent enforced).

---

### Edge Cases

- How does the system handle URLs with embedded credentials (`http://user:pass@host`)? They are rejected.
- How does the system handle mixed IPv4/IPv6 or IPv4-mapped IPv6 (`::ffff:10.0.0.1`)? The embedded IPv4 is extracted and checked against the IPv4 denylist.
- What happens with hostnames that resolve to multiple IPs, some private? The whole request is rejected.
- What about non-HTTP schemes (`file://`, `gopher://`, `dict://`, `ftp://`, `jar:`, `data:`)? Rejected by scheme allowlist.
- What about server-side renderers (headless browsers, PDF generators, SVG/XML parsers) that follow embedded resource URLs? The same controls apply to every sub-request, typically by forcing the renderer through the egress proxy.
- What about XML external entities that trigger fetches? XXE is disabled per SEC-007.
- How are slow or huge responses handled? Timeouts and size limits per FR-010 prevent resource exhaustion.

## Requirements *(mandatory)*

### Functional Requirements

**Destination validation**

- **FR-001**: Where the set of destinations is known, the system MUST use an allowlist of permitted hosts and MUST NOT accept arbitrary URLs.
- **FR-002**: Where arbitrary destinations are a product requirement (e.g. webhooks, link previews), the system MUST permit only `https` (and `http` only if explicitly approved) schemes and only ports 443 (and 80 if approved).
- **FR-003**: System MUST parse URLs with a single standards-compliant parser and use the same parsed result for validation and connection.
- **FR-004**: System MUST resolve the hostname, validate every resolved IP, and reject the request if any address falls in a denied range: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4`, `255.255.255.255/32`, `::/128`, `::1/128`, `::ffff:0:0/96` (checked as embedded IPv4), `64:ff9b::/96`, `fc00::/7`, `fe80::/10`, `ff00::/8`, plus all of the organisation's internal and cloud VPC ranges.
- **FR-005**: System MUST connect to the validated IP (resolution pinning) to defeat DNS rebinding, while sending the original hostname for TLS SNI and certificate validation.
- **FR-006**: System MUST disable automatic redirect following, or revalidate every redirect target against FR-002 to FR-005 with a maximum of 3 hops.
- **FR-007**: System MUST reject URLs containing userinfo (credentials) and MUST NOT forward internal headers, cookies or service credentials on user-directed requests.

**Response handling**

- **FR-008**: System MUST NOT return raw response bodies, headers or detailed error messages from user-directed fetches to the user (prevents blind-to-full SSRF and port scanning oracles).
- **FR-009**: Error responses for blocked, failed and timed-out fetches MUST be indistinguishable to the user.
- **FR-010**: Outbound fetches MUST enforce a connect timeout of no more than 5 seconds, a total timeout of no more than 30 seconds, and a maximum response size [NEEDS CLARIFICATION: per feature, default 10 MB?].
- **FR-011**: Fetched content MUST be validated against the expected type (e.g. image MIME and magic bytes) before processing.

**Network and platform**

- **FR-012**: All user-directed outbound requests MUST be routed through a dedicated egress proxy or isolated network segment that enforces the denylist independently of the application.
- **FR-013**: Cloud instance metadata services MUST require session tokens (e.g. AWS IMDSv2 with hop limit 1) or be blocked for workloads that do not need them.
- **FR-014**: Internal services MUST require authentication and MUST NOT trust requests solely because they originate from inside the network.
- **FR-015**: Outbound fetches MUST be logged per SEC-008 with requesting account, target host, resolved IP, decision (allowed/blocked) and reason.
- **FR-016**: Repeated blocked attempts from one account MUST trigger an alert [NEEDS CLARIFICATION: threshold, e.g. 10 in 10 minutes?].

### Key Entities

- **Outbound Request Policy**: Per-feature configuration: allowed schemes, ports, host allowlist (if any), timeouts, size limits, redirect policy.
- **IP Denylist**: Versioned set of CIDR ranges that must never be reached by user-directed fetches.
- **Webhook Endpoint**: Tenant-owned destination URL with validation status, last validated IP, and delivery history.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An automated SSRF payload corpus (at least 200 cases covering encodings, IPv6, rebinding and redirects) runs in CI against every URL-fetching feature with 0 bypasses.
- **SC-002**: 100% of user-directed outbound traffic passes through the egress proxy (verified by network flow logs).
- **SC-003**: 100% of cloud workloads enforce token-based metadata access or have metadata access disabled.
- **SC-004**: External penetration test reports zero SSRF findings.

## Assumptions

- Applications run in a cloud or containerised environment with controllable egress.
- An inventory of every feature that makes outbound requests influenced by user input exists or will be created as part of this work.
- The organisation's internal CIDR ranges are documented and maintained.

## References

- OWASP Server-Side Request Forgery Prevention Cheat Sheet
- OWASP Top 10 (A10:2021 SSRF)
- IANA IPv4 and IPv6 Special-Purpose Address Registries
