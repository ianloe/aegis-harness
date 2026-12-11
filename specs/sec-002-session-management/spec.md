# Feature Specification: Session Management and Timeouts

**Feature Branch**: `sec-002-session-management`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Define how authenticated sessions are created, protected, timed out, renewed and terminated, including inactivity and absolute timeouts by assurance level, aligned to NIST SP 800-63B-4 and the OWASP Session Management Cheat Sheet."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Idle sessions expire automatically (Priority: P1)

A user walks away from a shared or unattended device. After the inactivity period, the session ends and any further request requires reauthentication.

**Why this priority**: Unattended sessions are a direct path to account misuse, especially on shared devices and for privileged users.

**Independent Test**: Can be fully tested by authenticating, waiting past the inactivity threshold with no requests, then issuing a request and confirming it is rejected and redirected to login.

**Acceptance Scenarios**:

1. **Given** a standard (AAL2) user session, **When** 60 minutes pass with no user activity, **Then** the next request is rejected and the user must reauthenticate.
2. **Given** a privileged (AAL3) session, **When** 15 minutes pass with no user activity, **Then** the session is terminated.
3. **Given** a session approaching its inactivity timeout, **When** 2 minutes remain, **Then** the user is warned and can extend the session with a deliberate action.
4. **Given** background polling or auto-refresh traffic, **When** no user interaction occurs, **Then** that traffic does not count as activity.

---

### User Story 2 - Sessions have a hard maximum lifetime (Priority: P1)

Even an actively used session expires after an absolute lifetime and requires fresh authentication.

**Why this priority**: Limits the value of a stolen session token and forces periodic proof of possession of the authenticator.

**Independent Test**: Can be tested by keeping a session active (with simulated clock) past the absolute limit and confirming reauthentication is required.

**Acceptance Scenarios**:

1. **Given** a standard session with continuous activity, **When** 24 hours have elapsed since authentication, **Then** the user must reauthenticate.
2. **Given** a privileged session, **When** 12 hours have elapsed, **Then** the user must reauthenticate.
3. **Given** a low-risk "remember me" session (AAL1), **When** 30 days elapse, **Then** the user must reauthenticate.

---

### User Story 3 - Session tokens resist theft and fixation (Priority: P1)

Session identifiers are unpredictable, regenerated at privilege changes, and delivered only in hardened cookies.

**Why this priority**: Session fixation and token theft bypass authentication entirely.

**Independent Test**: Can be tested by capturing the pre-login session identifier and confirming it is invalid after login, and by inspecting cookie attributes.

**Acceptance Scenarios**:

1. **Given** an anonymous session ID, **When** the user logs in, **Then** a new session ID is issued and the old one is invalidated.
2. **Given** a session cookie, **When** it is inspected, **Then** it has `Secure`, `HttpOnly`, `SameSite=Lax` (or `Strict`), a `__Host-` prefix, `Path=/` and no `Domain` attribute.
3. **Given** a user elevates privilege (e.g. step-up to admin), **When** elevation succeeds, **Then** the session ID is rotated.

---

### User Story 4 - Users can end sessions (Priority: P2)

Users can log out of the current device, see active sessions, and revoke any or all of them.

**Why this priority**: Gives users a recovery path when a device is lost or an account is suspected compromised.

**Independent Test**: Can be tested by logging in on two devices, revoking one from the other, and confirming the revoked session is rejected server-side.

**Acceptance Scenarios**:

1. **Given** a logged-in user, **When** they log out, **Then** the session is invalidated server-side and the cookie is cleared.
2. **Given** a user with three active sessions, **When** they choose "sign out everywhere", **Then** all sessions and refresh tokens are revoked within 60 seconds.

---

### User Story 5 - Sensitive actions require recent authentication (Priority: P2)

Changing email, password, MFA settings or payout details requires reauthentication if the last authentication is older than a threshold.

**Why this priority**: Prevents a hijacked session from being escalated into permanent account takeover.

**Independent Test**: Can be tested by attempting a sensitive action 20 minutes after login and confirming a reauthentication prompt.

**Acceptance Scenarios**:

1. **Given** last authentication was more than 15 minutes ago, **When** the user attempts a sensitive action, **Then** they must reauthenticate before it proceeds.

---

### Edge Cases

- What happens when the clock on the client differs from the server? All timeout decisions are made server-side using server time.
- How does the system handle a session used concurrently from two distant IPs? The behaviour is defined by FR-015.
- What happens to in-flight form data when a session times out? The user is told the session expired; data is not silently lost where the UI can preserve it client-side without storing secrets.
- How are JWT access tokens revoked before expiry? Short lifetimes (FR-011) plus a server-side revocation check for refresh tokens.
- What happens in single-page apps when a token expires mid-request? The API returns 401 and the client initiates a clean reauthentication flow.

## Requirements *(mandatory)*

### Functional Requirements

**Token generation and transport**

- **FR-001**: Session identifiers MUST be generated by a CSPRNG with at least 128 bits of entropy and MUST NOT encode user data.
- **FR-002**: Session identifiers MUST be transmitted only in cookies, never in URLs, and only over TLS.
- **FR-003**: Session cookies MUST set `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`, `Path=/`, use the `__Host-` prefix, and omit `Domain`.
- **FR-004**: Session state MUST be validated and enforced server-side; client-side timers are advisory only.

**Lifecycle**

- **FR-005**: System MUST issue a new session identifier on authentication, on privilege change, and on reauthentication, invalidating the previous one.
- **FR-006**: System MUST enforce the following timeouts (configurable per application, defaults below):

  | Tier | Inactivity timeout | Absolute timeout |
  |---|---|---|
  | AAL1 (low risk, remember-me) | Optional | 30 days |
  | AAL2 (standard) | 60 minutes | 24 hours |
  | AAL3 (privileged / admin) | 15 minutes | 12 hours |

- **FR-007**: Only user-initiated interaction MUST reset the inactivity timer; automated polling MUST NOT.
- **FR-008**: System SHOULD warn users before an inactivity timeout and allow extension through explicit user action.
- **FR-009**: Logout MUST invalidate the session server-side, clear the cookie, and send `Clear-Site-Data: "cookies", "storage"` where supported.
- **FR-010**: System MUST revoke all sessions on password change, password reset, MFA reset and account disablement.

**Token-based APIs**

- **FR-011**: Bearer access tokens MUST have a lifetime of no more than 15 minutes; refresh tokens MUST rotate on each use with reuse detection that revokes the token family.
- **FR-012**: Tokens MUST NOT be stored in `localStorage` or `sessionStorage` in browser clients; use HttpOnly cookies or a backend-for-frontend pattern.

**Controls and visibility**

- **FR-013**: Users MUST be able to view active sessions (device, approximate location, last activity) and revoke any or all.
- **FR-014**: Sensitive actions MUST require reauthentication if the last authentication is older than 15 minutes.
- **FR-015**: System SHOULD detect anomalous session use (e.g. impossible travel, user-agent change) and [NEEDS CLARIFICATION: terminate session, require step-up, or alert only?].
- **FR-016**: Concurrent session limits per account MUST be [NEEDS CLARIFICATION: unlimited, or capped at N per user for privileged roles?].
- **FR-017**: Session creation, timeout, logout and revocation events MUST be logged per SEC-008.

### Key Entities

- **Session**: Server-side record: session ID hash, account ID, assurance level, created time, last authentication time, last activity time, device metadata, status.
- **Refresh Token Family**: Chain of rotating refresh tokens linked to one login, revoked together on reuse detection.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of session cookies across all environments pass automated attribute checks (FR-003) in CI and in production scans.
- **SC-002**: Revoked sessions are rejected within 60 seconds across all nodes.
- **SC-003**: Penetration tests find zero session fixation or session-in-URL findings.
- **SC-004**: Fewer than 5% of users report unexpected logouts in usability feedback after rollout.

## Assumptions

- Applications classify their users and functions into AAL1, AAL2 or AAL3 tiers; privileged and administrative functions are AAL3.
- Timeout defaults follow NIST SP 800-63B-4 Section 2 and 5.2; product owners may tighten but not loosen them without a recorded risk acceptance.
- A shared session store (e.g. Redis or database) supports immediate server-side revocation.
- SEC-003 (CSRF) and SEC-006 (security headers) apply alongside this spec.

## References

- NIST SP 800-63B-4, Sections 2 (AALs) and 5 (Session Management)
- OWASP Session Management Cheat Sheet
- RFC 6265bis (cookie prefixes and SameSite)
