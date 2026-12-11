# Feature Specification: Security Logging, Audit Trail and Monitoring

**Feature Branch**: `sec-008-security-logging-monitoring`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Ensure security-relevant events are logged consistently, protected against tampering, free of secrets and unnecessary personal data, and monitored with alerts so that attacks are detected and incidents can be investigated."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Security events are recorded consistently (Priority: P1)

Every authentication, authorisation, session and administrative event is recorded with enough context to answer who, what, when, where and outcome.

**Why this priority**: Without logs, breaches go undetected and incidents cannot be scoped; insufficient logging is a recognised OWASP Top 10 category.

**Independent Test**: Can be fully tested by performing a scripted set of actions (login success and failure, access denied, admin change, password reset) and confirming one structured log entry for each with all required fields.

**Acceptance Scenarios**:

1. **Given** a failed login, **When** it occurs, **Then** a structured event is written with timestamp (UTC), event type, account identifier (if known), source IP, user agent, outcome and correlation ID.
2. **Given** an authorisation failure (e.g. accessing another tenant's record), **When** it occurs, **Then** an event is logged with subject, resource, action and decision.
3. **Given** an administrator changes a user's role, **When** the change completes, **Then** an audit event records the actor, target, old value and new value.

---

### User Story 2 - Logs never contain secrets or excessive personal data (Priority: P1)

Passwords, tokens, keys, full card numbers and similar values never appear in logs, even in error traces.

**Why this priority**: Logs are widely accessible and long-retained; secrets in logs are a frequent breach source and a privacy liability.

**Independent Test**: Can be tested by submitting requests containing marker secrets in every credential and token field and scanning all log outputs for the markers.

**Acceptance Scenarios**:

1. **Given** a login request with password `MARKER-PW-123`, **When** logs are scanned, **Then** the marker never appears.
2. **Given** an unhandled exception during a request containing an Authorization header, **When** the stack trace is logged, **Then** the header value is redacted.

---

### User Story 3 - Logs cannot be forged or silently altered (Priority: P2)

Attackers cannot inject fake log lines or delete evidence of their actions.

**Why this priority**: Tampered logs undermine investigation and legal evidence.

**Independent Test**: Can be tested by submitting input containing CR/LF and fake log syntax, and by attempting to modify log storage with application credentials.

**Acceptance Scenarios**:

1. **Given** a username containing `\nINFO login success admin`, **When** logged, **Then** the newline is escaped and no fake entry is created.
2. **Given** the application's runtime identity, **When** it attempts to delete or modify shipped logs, **Then** the operation is denied.

---

### User Story 4 - Suspicious activity raises timely alerts (Priority: P2)

Security operations is alerted to attack patterns quickly enough to respond.

**Why this priority**: Logs without monitoring provide forensic value only after damage is done.

**Independent Test**: Can be tested by simulating each alert scenario and measuring time to alert.

**Acceptance Scenarios**:

1. **Given** a credential-stuffing pattern (per SEC-005), **When** it begins, **Then** an alert reaches the on-call channel within 5 minutes.
2. **Given** a privileged role is granted outside a change window, **When** it occurs, **Then** an alert is raised.
3. **Given** log ingestion from a production service stops, **When** 15 minutes pass with no events, **Then** a pipeline health alert fires.

---

### Edge Cases

- What happens if the log pipeline is unavailable? Events are buffered locally with bounded size; on overflow, security events are prioritised and the gap is itself logged and alerted.
- How are high-volume events handled without sampling away attacks? Security events are never sampled; only non-security debug telemetry may be sampled.
- How is personal data in logs handled for privacy rights (e.g. PDPA, GDPR)? Use pseudonymous identifiers where possible and apply retention per FR-012.
- How are clock differences between services handled? All hosts use NTP-synchronised UTC, and events carry ISO 8601 timestamps with milliseconds.
- What about logs from AI agents and automated actors? Agent actions are logged with the agent identity and the human or service principal on whose behalf it acted.

## Requirements *(mandatory)*

### Functional Requirements

**What to log**

- **FR-001**: System MUST log, at minimum: authentication success and failure; MFA events; logout and session timeout/revocation; password and MFA changes and resets; account lock and unlock; authorisation failures; privilege and role changes; administrative actions; access to sensitive data (configurable per data class); input validation failures indicating attack (e.g. CSRF, SSRF blocks); security configuration changes; and application start, stop and errors.
- **FR-002**: Each event MUST include: UTC timestamp (ISO 8601), event type from a controlled vocabulary, actor identity (user, service or agent, plus on-behalf-of principal), source IP and user agent where applicable, target resource, action, outcome, and a correlation/request ID.
- **FR-003**: Events MUST be emitted as structured data (e.g. JSON) conforming to a shared schema [NEEDS CLARIFICATION: adopt OpenTelemetry semantic conventions, ECS, or OCSF?].

**What not to log**

- **FR-004**: Logs MUST NOT contain passwords, session identifiers, access or refresh tokens, API keys, private keys, encryption keys, CSRF tokens, reset or OTP codes, full payment card numbers, or full government ID numbers.
- **FR-005**: A centralised redaction layer MUST mask sensitive fields by name and pattern before logs leave the process, including in exception traces and request dumps.
- **FR-006**: Personal data in logs MUST be minimised; pseudonymous user IDs SHOULD be used instead of emails or names.

**Integrity and protection**

- **FR-007**: User-controlled values MUST be encoded to neutralise CR, LF and other control characters before logging.
- **FR-008**: Logs MUST be shipped in near real time to a centralised store that the application's runtime identity can append to but not modify or delete.
- **FR-009**: Audit logs for privileged actions MUST be tamper-evident (e.g. write-once storage, hash chaining or signed batches).
- **FR-010**: Access to logs MUST be role-based, least-privilege and itself audited.
- **FR-011**: Logs MUST be encrypted in transit and at rest.

**Retention and monitoring**

- **FR-012**: Security logs MUST be retained for [NEEDS CLARIFICATION: retention period, e.g. 90 days hot and 1 year archive, subject to regulatory requirements such as MAS TRM or sector rules].
- **FR-013**: Security events MUST be forwarded to a SIEM or equivalent with alert rules covering at least: brute force and credential stuffing (SEC-005), SSRF block spikes (SEC-004), CSRF failure spikes (SEC-003), privilege grants, admin actions outside expected hours, logins from new countries for privileged users, and log pipeline silence.
- **FR-014**: Each alert rule MUST have an owner, a severity, and a documented response runbook.
- **FR-015**: Logging failures MUST NOT cause the application to fail open on security decisions.

### Key Entities

- **Security Event**: Structured record conforming to the shared schema (FR-002).
- **Audit Record**: Security event for a privileged or administrative action, with before and after values, stored with tamper evidence.
- **Alert Rule**: Detection logic, threshold, severity, owner and linked runbook.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of event types in FR-001 are emitted by every in-scope application (verified by an automated conformance test).
- **SC-002**: 0 secrets detected in logs by continuous secret scanning over any 30-day period.
- **SC-003**: Mean time from attack start to alert is under 5 minutes for the scenarios in FR-013.
- **SC-004**: Investigators can reconstruct a full user session timeline from logs alone in under 30 minutes during incident exercises.

## Assumptions

- A centralised logging platform and SIEM (or managed equivalent) exist or will be provisioned.
- Regulatory retention requirements will be confirmed with legal and compliance before go-live.
- All hosts and containers have reliable NTP time synchronisation.

## References

- OWASP Logging Cheat Sheet and Logging Vocabulary Cheat Sheet
- OWASP Top 10 (A09 Security Logging and Monitoring Failures)
- NIST SP 800-92 (Guide to Computer Security Log Management)
