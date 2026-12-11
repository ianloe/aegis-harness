# Feature Specification: Password Policy and Credential Storage

**Feature Branch**: `sec-001-password-policy`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Define the baseline password policy and password storage controls for any system that authenticates users with a memorised secret, aligned to NIST SP 800-63B-4 and the OWASP Password Storage Cheat Sheet."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Create a strong password at sign-up (Priority: P1)

A new user chooses a password when creating an account. The system accepts long passphrases, rejects passwords that are too short or known to be compromised, and explains why a password was rejected without imposing arbitrary composition rules.

**Why this priority**: The password is the primary barrier for single-factor accounts. Weak or breached passwords are the leading cause of account takeover via credential stuffing and spraying.

**Independent Test**: Can be fully tested by attempting sign-up with a range of passwords (short, breached, long passphrase, Unicode) and confirming the accept/reject outcome and feedback message for each.

**Acceptance Scenarios**:

1. **Given** password is the only authentication factor, **When** a user submits a 14-character password, **Then** the system rejects it and states the 15-character minimum.
2. **Given** a user submits a 15+ character password that appears in the breached-password blocklist, **When** the form is submitted, **Then** the system rejects it and explains that the password has appeared in a known breach.
3. **Given** a user submits a 40-character passphrase containing spaces and Unicode characters, **When** the form is submitted, **Then** the system accepts it without truncation or alteration.
4. **Given** a user submits a password with no uppercase, digits or symbols but meeting length and blocklist checks, **When** the form is submitted, **Then** the system accepts it (no composition rules).

---

### User Story 2 - Passwords are stored so that a database breach does not reveal them (Priority: P1)

When a password is set or changed, the system stores only a salted, memory-hard hash. Even with full database access, an attacker cannot recover passwords without an expensive per-guess offline attack.

**Why this priority**: Storage failures turn a single breach into mass account compromise across every service where users reused passwords.

**Independent Test**: Can be tested by creating accounts with identical passwords and inspecting the credential store: hashes must differ, use the approved algorithm and parameters, and contain no recoverable plaintext.

**Acceptance Scenarios**:

1. **Given** two users set the same password, **When** the credential store is inspected, **Then** the stored hashes differ because each uses a unique random salt.
2. **Given** a password is stored, **When** the stored value is examined, **Then** it is an Argon2id hash with at least m=19456 KiB, t=2, p=1 (or an approved alternative listed in FR-010).
3. **Given** a user with a legacy hash (e.g. PBKDF2 or bcrypt) logs in successfully, **When** authentication completes, **Then** the password is transparently rehashed with the current algorithm and parameters.

---

### User Story 3 - Change or reset a password safely (Priority: P2)

A user changes their password, or resets it after forgetting it. The same policy applies, and existing sessions are handled safely.

**Why this priority**: Change and reset flows are frequent bypass points for policy and are common takeover vectors.

**Independent Test**: Can be tested by changing a password while logged in on two devices, and by completing a reset flow, verifying policy enforcement and session invalidation.

**Acceptance Scenarios**:

1. **Given** a logged-in user, **When** they change their password, **Then** the system requires the current password (or recent reauthentication) before accepting the change.
2. **Given** a password change succeeds, **When** the change completes, **Then** all other sessions for that account are terminated and the user is notified through a registered channel.
3. **Given** a reset link is issued, **When** it is used once or 30 minutes elapse, **Then** the link can no longer be used.

---

### User Story 4 - Use a password manager comfortably (Priority: P3)

Users can paste passwords and use password manager autofill on all password fields.

**Why this priority**: Password managers are the most practical way for users to adopt long, unique passwords.

**Independent Test**: Can be tested with a major password manager on the sign-up, login and change-password forms.

**Acceptance Scenarios**:

1. **Given** a password field, **When** a user pastes a value, **Then** paste is permitted.
2. **Given** the sign-up form, **When** a password manager inspects it, **Then** the field carries `autocomplete="new-password"` and the login field carries `autocomplete="current-password"`.

---

### Edge Cases

- What happens when a password exceeds 64 characters? It is accepted up to the configured maximum (at least 64, recommended 128), and beyond that the user receives a clear error rather than silent truncation.
- What happens when bcrypt is used and the password exceeds 72 bytes? The system must not silently truncate; it either rejects the input or pre-hashes using an approved, documented construction.
- How does the system count length for Unicode input? Each Unicode code point counts as one character, after Unicode normalisation (NFKC or NFC, decided once and applied consistently).
- What happens when the breached-password service is unavailable? The system fails safe according to FR-007 and logs the degradation.
- What happens with leading or trailing whitespace? It is preserved as entered and never trimmed.
- What happens when the password contains the username or service name? It is rejected as a context-specific weak password.

## Requirements *(mandatory)*

### Functional Requirements

**Composition and length**

- **FR-001**: System MUST require passwords used as a single authentication factor to be at least 15 characters.
- **FR-002**: System MAY allow passwords used only as part of multi-factor authentication to be shorter, but MUST require at least 8 characters.
- **FR-003**: System MUST permit a maximum password length of at least 64 characters.
- **FR-004**: System MUST accept all printable ASCII characters, the space character, and Unicode characters, and MUST count each Unicode code point as one character.
- **FR-005**: System MUST NOT impose composition rules (e.g. mandatory mix of uppercase, digits, symbols).
- **FR-006**: System MUST NOT truncate passwords and MUST verify the entire password as entered.

**Blocklisting and guidance**

- **FR-007**: System MUST check new and changed passwords against a blocklist of breached, commonly used, and context-specific values (service name, username, email local-part). If the blocklist service is unavailable, the system MUST [NEEDS CLARIFICATION: fail closed (reject) or fail open with local top-100k list fallback?].
- **FR-008**: Where an external breach corpus is queried, the system MUST use a k-anonymity range query so the full password or full hash never leaves the system.
- **FR-009**: System MUST give the user clear guidance on why a password was rejected and SHOULD show a strength meter.

**Storage**

- **FR-010**: System MUST store passwords only as salted hashes produced by an approved password hashing function, in order of preference: Argon2id (minimum m=19456 KiB, t=2, p=1); scrypt (minimum N=2^17, r=8, p=1); PBKDF2-HMAC-SHA256 with at least 600,000 iterations where FIPS-140 compliance is required; bcrypt (cost 10 or higher) for legacy systems only.
- **FR-011**: System MUST use a unique, cryptographically random salt of at least 16 bytes per password.
- **FR-012**: System SHOULD apply a secret pepper held outside the credential database (e.g. in an HSM or secrets manager), and MUST support pepper rotation.
- **FR-013**: System MUST store algorithm identifier and parameters alongside each hash (e.g. PHC string format) to allow future upgrades.
- **FR-014**: System MUST transparently rehash on successful login when the stored hash uses a deprecated algorithm or parameters below the current baseline.
- **FR-015**: System MUST compare hashes using a constant-time comparison.
- **FR-016**: System MUST NOT store passwords using reversible encryption, unsalted hashes, or fast general-purpose hashes (MD5, SHA-1, SHA-256 alone).

**Lifecycle**

- **FR-017**: System MUST NOT require periodic password changes, and MUST force a change when there is evidence of compromise.
- **FR-018**: System MUST NOT use password hints or knowledge-based security questions.
- **FR-019**: System MUST require the current password or recent reauthentication to change a password.
- **FR-020**: System MUST terminate all other active sessions and revoke refresh tokens after a password change or reset.
- **FR-021**: Password reset tokens MUST be single-use, at least 128 bits of entropy, stored hashed, and expire within 30 minutes.
- **FR-022**: System MUST notify the user through a registered channel when their password is changed or reset.
- **FR-023**: System MUST permit paste and password manager autofill on all password fields.
- **FR-024**: Passwords MUST only be transmitted over TLS and MUST NOT appear in URLs, logs, analytics, error messages or crash dumps.

### Key Entities

- **Credential Record**: The stored password verifier for an account: hash, salt, algorithm identifier, parameters, pepper version, created and last-changed timestamps.
- **Password Blocklist**: Set of disallowed values (breached corpus, common passwords, context-specific terms), versioned and periodically refreshed.
- **Reset Token**: Single-use, time-limited secret linked to an account, stored only as a hash.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of stored passwords use an approved algorithm at or above baseline parameters within 12 months of rollout (measured via legacy-hash count trending to zero).
- **SC-002**: 0 passwords in the credential store match the top 1 million breached passwords (verified via periodic offline audit).
- **SC-003**: Password hashing takes between 50 ms and 1 s per verification on production hardware.
- **SC-004**: Password-related support tickets do not increase by more than 10% after removing composition rules and rotation.
- **SC-005**: Automated tests cover every FR in this spec and run in CI on each change to authentication code.

## Assumptions

- The system targets AAL1 for password-only accounts and AAL2 when passwords are combined with a second factor, per NIST SP 800-63B-4.
- A breached-password data source (self-hosted corpus or k-anonymity API) is available.
- A secrets manager or HSM is available for pepper storage.
- Email or another verified channel exists for change notifications and reset delivery.
- Users of privileged or administrative accounts are additionally governed by an MFA spec (out of scope here).

## References

- NIST SP 800-63B-4, Section 3.1.1 (Passwords)
- OWASP Password Storage Cheat Sheet
- OWASP ASVS, Authentication and Credential Storage chapters
