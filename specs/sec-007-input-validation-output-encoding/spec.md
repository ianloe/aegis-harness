# Feature Specification: Input Validation, Output Encoding and Injection Prevention

**Feature Branch**: `sec-007-input-validation-output-encoding`

**Created**: 2026-12-11

**Status**: Draft

**Input**: User description: "Prevent injection vulnerabilities (SQL, NoSQL, OS command, LDAP, XSS, XXE, path traversal, template injection, unsafe deserialisation, mass assignment) through server-side validation, safe APIs and context-aware output encoding."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Untrusted input cannot alter queries or commands (Priority: P1)

An attacker submits crafted input (e.g. `' OR 1=1 --`, `; rm -rf /`, `{"$ne": null}`) in any field, header or parameter. The input is treated strictly as data and never changes the structure of a query or command.

**Why this priority**: Injection remains one of the most damaging vulnerability classes, frequently leading to full data compromise.

**Independent Test**: Can be fully tested by running a DAST injection payload suite against all endpoints and confirming no behavioural or error differences indicating injection, plus SAST rules that fail the build on string-built queries.

**Acceptance Scenarios**:

1. **Given** any database access, **When** user input is included, **Then** it is passed only through parameterised queries or a safe ORM API.
2. **Given** a NoSQL query, **When** a user submits an object (e.g. `{"$gt": ""}`) where a string is expected, **Then** type validation rejects it.
3. **Given** a feature that invokes an OS process, **When** user input is passed, **Then** it is supplied as discrete arguments with no shell interpretation and validated against an allowlist.

---

### User Story 2 - Untrusted data cannot execute script in the browser (Priority: P1)

User-supplied content (names, comments, rich text, URLs) is displayed safely in every output context.

**Why this priority**: XSS enables session hijacking, credential theft and actions on behalf of users.

**Independent Test**: Can be tested by storing XSS payloads in every user-editable field and confirming they render inertly across all views, emails and exports.

**Acceptance Scenarios**:

1. **Given** a comment containing `<script>alert(1)</script>`, **When** displayed, **Then** it renders as text.
2. **Given** a user-supplied URL `javascript:alert(1)` in a profile link, **When** rendered, **Then** the link is rejected or neutralised (only `http`/`https`/`mailto` allowed).
3. **Given** rich text input, **When** saved and rendered, **Then** it is sanitised with an allowlist-based HTML sanitiser.

---

### User Story 3 - File paths and file contents cannot be abused (Priority: P2)

Users upload files or reference files by name. Traversal sequences, malicious file types and parser attacks are blocked.

**Why this priority**: File handling is a common route to remote code execution and data disclosure.

**Independent Test**: Can be tested by submitting traversal payloads (`../../etc/passwd`, encoded variants) and malicious uploads (polyglots, XML with external entities, oversized archives).

**Acceptance Scenarios**:

1. **Given** a filename parameter containing `../`, **When** processed, **Then** the request is rejected and no file outside the permitted directory is accessed.
2. **Given** an uploaded XML file with an external entity, **When** parsed, **Then** the entity is not resolved.
3. **Given** an upload, **When** stored, **Then** it is renamed to a server-generated identifier, stored outside the web root, and validated by content (magic bytes), not just extension.

---

### User Story 4 - Users cannot set fields they should not control (Priority: P2)

An attacker adds `"role": "admin"` or `"price": 0` to a request body.

**Why this priority**: Mass assignment silently grants privilege escalation or business logic abuse.

**Independent Test**: Can be tested by adding unexpected properties to every write request and confirming they are ignored or rejected.

**Acceptance Scenarios**:

1. **Given** an update request with an unexpected property, **When** processed, **Then** the property is rejected (400) or ignored, and never bound to the model.

---

### Edge Cases

- How is input with different encodings handled? Canonicalise (decode, normalise Unicode) once before validation; reject double-encoded input.
- What about very large inputs? Size limits are enforced on body, field, header, array length and nesting depth before parsing.
- What about input that is valid but dangerous downstream (e.g. CSV formula `=HYPERLINK(...)`)? Exports neutralise cells beginning with `=`, `+`, `-`, `@`, tab or carriage return.
- What about data from internal services or third-party APIs? It is treated as untrusted and validated at the boundary like user input.
- What about LLM-generated output used in queries, commands or HTML? It is untrusted input and subject to every control in this spec.
- What about logging user input? Neutralise CR/LF and control characters to prevent log injection (SEC-008).

## Requirements *(mandatory)*

### Functional Requirements

**Validation**

- **FR-001**: All input from outside the trust boundary (body, query, path, headers, cookies, files, third-party and LLM responses) MUST be validated server-side; client-side validation is for usability only.
- **FR-002**: Validation MUST use allowlists of expected type, format, length, range and character set, defined in a schema (e.g. JSON Schema, OpenAPI, typed DTOs) rather than ad hoc checks.
- **FR-003**: Input MUST be canonicalised before validation, and validation failures MUST reject the request rather than attempt to clean it (except for rich text, see FR-010).
- **FR-004**: Request size, field length, array size, and nesting depth MUST be bounded.

**Injection prevention**

- **FR-005**: Database access MUST use parameterised queries, prepared statements or safe ORM methods; dynamic identifiers (table, column, sort order) MUST be mapped from an allowlist.
- **FR-006**: OS commands MUST be avoided where a library API exists; where unavoidable, they MUST be invoked without a shell, with arguments passed as an array and validated against an allowlist.
- **FR-007**: LDAP, XPath, and NoSQL queries MUST use safe APIs or context-specific escaping and strict type checks.
- **FR-008**: Server-side templates MUST NOT be constructed from user input; user data is passed only as template variables.
- **FR-009**: Code evaluation functions (`eval`, `Function`, `exec`, dynamic `import` of user-controlled names) MUST NOT be used with untrusted data.

**Output encoding and XSS**

- **FR-010**: Output MUST be encoded for its context (HTML body, HTML attribute, JavaScript, CSS, URL) using framework auto-escaping; bypass functions (e.g. `dangerouslySetInnerHTML`, `|safe`, `v-html`) MUST NOT be used with untrusted data except after allowlist sanitisation with a maintained library (e.g. DOMPurify).
- **FR-011**: User-supplied URLs MUST be restricted to approved schemes (`https`, `http`, `mailto`) before rendering.
- **FR-012**: Client-side code MUST use safe DOM sinks (`textContent`, `setAttribute` on safe attributes) and SHOULD adopt Trusted Types where supported.
- **FR-013**: CSP per SEC-006 MUST be enforced as defence in depth.

**Files, parsers and objects**

- **FR-014**: XML parsers MUST disable DTDs and external entity resolution.
- **FR-015**: File paths MUST be built from server-generated identifiers; where user input selects a file, the resolved canonical path MUST be verified to sit within the permitted base directory.
- **FR-016**: Uploads MUST be limited in size, validated by content type and magic bytes against an allowlist, renamed, stored outside the web root, served with `Content-Disposition: attachment` where appropriate, and [NEEDS CLARIFICATION: scanned for malware before availability?].
- **FR-017**: Archive extraction MUST enforce limits on total size, file count and compression ratio and MUST reject entries with traversal paths (zip slip).
- **FR-018**: Native deserialisation of untrusted data (e.g. Java serialisation, Python pickle, .NET BinaryFormatter, unsafe YAML loaders) MUST NOT be used; use data-only formats such as JSON with schema validation.
- **FR-019**: Request binding MUST use explicit allowlists of writable fields (DTOs); unexpected properties MUST be rejected or ignored.
- **FR-020**: Spreadsheet exports MUST neutralise formula-leading characters.

**Assurance**

- **FR-021**: SAST rules detecting string-concatenated queries, shell execution, unsafe sinks and unsafe deserialisation MUST run in CI and block merges on high-severity findings.
- **FR-022**: DAST injection testing MUST run against staging before each major release.

### Key Entities

- **Input Schema**: Machine-readable definition of each endpoint's accepted inputs, types and limits.
- **Encoding Context**: Output location (HTML, attribute, JS, CSS, URL) that determines the encoder to apply.
- **Upload Record**: Server-generated ID, original name (stored as data only), validated type, size, storage location and scan status.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: 100% of API endpoints have a machine-readable input schema enforced at runtime.
- **SC-002**: 0 high or critical injection or XSS findings open in SAST/DAST for more than 14 days.
- **SC-003**: External penetration test reports zero injection, XSS, XXE, path traversal or deserialisation findings.
- **SC-004**: 0 uses of raw query concatenation, shell invocation or unsafe deserialisation in the codebase (enforced by CI rules).

## Assumptions

- Applications use frameworks with built-in auto-escaping and parameterised data access.
- SAST and DAST tooling is available in the CI/CD pipeline.
- Rich text editing, if offered, will use a maintained sanitisation library.

## References

- OWASP Input Validation, Injection Prevention, Cross Site Scripting Prevention, XXE Prevention, Deserialization, Mass Assignment and File Upload Cheat Sheets
- OWASP Top 10 (A03 Injection)
- CWE-79, CWE-89, CWE-78, CWE-22, CWE-502, CWE-611, CWE-915
