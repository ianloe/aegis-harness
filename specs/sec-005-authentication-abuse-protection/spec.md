# Feature Specification: Authentication Abuse Protection (Rate Limiting, Throttling and Lockout)

**Feature Branch**: `sec-005-authentication-abuse-protection`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Protect login, MFA, password reset and registration endpoints against brute force, credential stuffing, password spraying, OTP guessing and account enumeration, without enabling denial of service against legitimate users."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Online guessing against one account is throttled (Priority: P1)

An attacker repeatedly tries passwords against a single account. The system slows and then blocks attempts against that account, while the legitimate owner retains a path to sign in.

**Why this priority**: Unthrottled login endpoints make any password guessable given enough attempts.

**Independent Test**: Can be fully tested by scripting failed logins against one account and measuring delays, block behaviour and the recovery path.

**Acceptance Scenarios**:

1. **Given** an account with 5 consecutive failed logins, **When** a sixth attempt is made, **Then** the system applies a progressive delay or challenge before evaluating it.
2. **Given** an account reaches 10 consecutive failures, **When** further attempts arrive, **Then** the account is temporarily locked for 15 minutes with exponential increase on repeat, and the owner is notified.
3. **Given** an account has had 100 consecutive failures, **When** further attempts arrive, **Then** password login is disabled until the owner completes a verified recovery flow.
4. **Given** a successful login, **When** it completes, **Then** the failure counter resets.

---

### User Story 2 - Credential stuffing and spraying across many accounts are detected (Priority: P1)

An attacker tries leaked username/password pairs, or one common password across many accounts, from many IPs.

**Why this priority**: Credential stuffing is the dominant real-world attack on login and evades per-account limits.

**Independent Test**: Can be tested by replaying a synthetic breach list from a pool of IPs and confirming detection and mitigation triggers.

**Acceptance Scenarios**:

1. **Given** a single IP failing logins across 20 different accounts within 5 minutes, **When** the threshold is crossed, **Then** that IP is challenged or blocked.
2. **Given** a global spike in login failure rate above baseline, **When** detected, **Then** the system escalates to challenges for all unrecognised devices and alerts security operations.
3. **Given** a login attempt using a password known to be breached, **When** it succeeds, **Then** the user is forced to change it after completing MFA or verified recovery.

---

### User Story 3 - Users cannot be enumerated (Priority: P2)

An attacker probes login, registration and reset endpoints to discover which emails have accounts.

**Why this priority**: Enumeration feeds targeted phishing and stuffing.

**Independent Test**: Can be tested by comparing responses (body, status, timing) for existing and non-existing accounts across all identity endpoints.

**Acceptance Scenarios**:

1. **Given** a login attempt with a wrong password vs a non-existent user, **When** responses are compared, **Then** messages, status codes and timing are indistinguishable.
2. **Given** a password reset request, **When** submitted for any email, **Then** the response always says "If an account exists, we have sent instructions".

---

### User Story 4 - MFA codes and reset tokens cannot be brute forced (Priority: P2)

An attacker who has a password tries to guess a 6-digit OTP, or guesses reset tokens.

**Why this priority**: A 6-digit code has only one million values and falls quickly without limits.

**Independent Test**: Can be tested by submitting wrong OTPs and confirming the challenge is invalidated after the limit.

**Acceptance Scenarios**:

1. **Given** an MFA challenge, **When** 5 wrong codes are submitted, **Then** the challenge is invalidated and a new primary authentication is required.
2. **Given** SMS or email OTP delivery, **When** a user requests more than 5 codes in an hour, **Then** further sends are refused (prevents toll fraud and message bombing).

---

### Edge Cases

- How does the system avoid locking out a legitimate user under attack? Locks apply to password login only; the owner can still authenticate via a verified recovery flow or a recognised device, per FR-006.
- What about many users behind one NAT or corporate proxy? IP thresholds are tuned to tolerate shared egress, and challenges are preferred over hard blocks for IP-based limits.
- How are distributed attacks across thousands of IPs handled? Global and per-account limits, plus device and behavioural signals, rather than IP limits alone.
- What happens if the rate-limit store is unavailable? Fail closed for MFA and reset endpoints; [NEEDS CLARIFICATION: fail closed or degrade to per-node limits for login?].
- How are API keys and service accounts treated? Separate quotas per credential; no lockout, but anomaly alerting.

## Requirements *(mandatory)*

### Functional Requirements

**Per-account controls**

- **FR-001**: System MUST track consecutive failed authentication attempts per account and MUST limit them to no more than 100 before disabling the authenticator pending verified recovery.
- **FR-002**: System MUST apply progressive measures after 5 consecutive failures: increasing delay, a challenge (e.g. CAPTCHA or proof of work), or both.
- **FR-003**: System MUST apply a temporary lock after 10 consecutive failures, starting at 15 minutes and doubling on each subsequent lock, capped at 24 hours.
- **FR-004**: System MUST reset the failure counter on successful authentication.
- **FR-005**: System MUST notify the account owner of a lock or of unusual failed-login activity via a registered channel.
- **FR-006**: Locks MUST NOT prevent access via verified recovery or from a previously recognised device with a valid device-binding cookie, to limit denial-of-service against users.

**Cross-account and global controls**

- **FR-007**: System MUST rate limit authentication attempts per source IP, per IP range (/24 IPv4, /64 IPv6), and per device fingerprint, with thresholds configurable per environment.
- **FR-008**: System MUST detect credential stuffing and spraying patterns (many accounts from one source, one password across many accounts, high global failure rate) and escalate to challenges and alerts.
- **FR-009**: System SHOULD check successful-login passwords against a breached-password corpus and require a change when matched (see SEC-001).

**MFA, reset and registration**

- **FR-010**: MFA verification MUST allow no more than 5 failed attempts per challenge, after which the challenge is invalidated.
- **FR-011**: OTP send endpoints (SMS, email, voice) MUST be limited per account, per destination and per IP [NEEDS CLARIFICATION: confirm 5 per hour per account and 10 per day per destination].
- **FR-012**: Password reset requests MUST be limited per account and per IP, and reset tokens MUST follow SEC-001 FR-021.
- **FR-013**: Registration MUST be rate limited per IP and SHOULD include bot detection to prevent fake account creation at scale.

**Anti-enumeration**

- **FR-014**: Login, registration, reset and MFA endpoints MUST return generic messages and identical status codes whether or not the account exists.
- **FR-015**: Response timing for existent and non-existent accounts MUST be equalised (e.g. perform a dummy hash verification for unknown users).

**General**

- **FR-016**: Rate-limited responses MUST use HTTP 429 with a `Retry-After` header for APIs, and MUST NOT reveal internal thresholds.
- **FR-017**: All throttling, lock, challenge and block events MUST be logged per SEC-008 and feed security monitoring.
- **FR-018**: All limits MUST be enforced server-side in a shared store consistent across all application nodes.

### Key Entities

- **Failure Counter**: Per-account and per-source counts with timestamps and current lock state.
- **Rate Limit Policy**: Named set of thresholds and windows per endpoint and dimension (account, IP, range, device, global).
- **Recognised Device**: Device binding established after successful MFA, used to exempt the owner from IP-level blocks.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: Simulated online guessing against one account cannot exceed 100 guesses in total, and no more than 10 in any 15-minute window.
- **SC-002**: A synthetic credential-stuffing run of 10,000 attempts from 500 IPs is detected and mitigated within 5 minutes.
- **SC-003**: Response time difference between existent and non-existent accounts is under 10 ms at the 95th percentile.
- **SC-004**: Legitimate-user lockout support tickets stay below an agreed baseline after rollout.

## Assumptions

- A shared, low-latency store (e.g. Redis) is available for counters.
- A CAPTCHA or proof-of-work challenge provider is available.
- Thresholds above are starting defaults and will be tuned using production telemetry.
- Upstream WAF or bot management may provide additional protection but does not replace these application controls.

## References

- NIST SP 800-63B-4, rate limiting (throttling) requirements
- OWASP Authentication Cheat Sheet and Credential Stuffing Prevention Cheat Sheet
- OWASP Automated Threats to Web Applications
