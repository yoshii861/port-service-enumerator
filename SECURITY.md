# Security Policy & Usage Disclaimer

## ⚠️ Intended Use Only

This application is designed **exclusively for educational purposes** and
**must only be used in a closed, isolated sandbox environment**.

It is a teaching prototype and is **NOT intended for production deployment**.

---

## Approved Environment

This application may be used ONLY when ALL of the following are true:

- No internet access
- No external network access
- Closed lab or VM-based sandbox
- Known users
- Known test machines
- Non-production systems
- No real credentials or secrets

---

## Known & Accepted Risks

The following behaviours are **intentional** and are inherent to the educational
purpose of this project. They are documented here so that users understand what
the application does by design:

- **Active network reconnaissance** — the application performs port scanning,
  banner grabbing and service/OS fingerprinting. This is the core teaching
  function. It is bounded by a **Safety Interlock** that restricts targets to
  private (RFC 1918) address ranges only.
- **Concurrent scanning** — scans are executed across a thread pool to
  parallelise probing.
- **Test / demonstration accounts** — the project uses test accounts for
  teaching. These credentials are **placeholders and are not intended for the
  final version**; the default administrator password is read from
  `DEFAULT_ADMIN_PASS` in the `.env` file and must be changed from the demo
  value (the application logs a warning if the demo value is left in place).

> Note: security weaknesses previously accepted for convenience — including a
> CSRF exemption on a JSON endpoint, an insecure-direct-object-reference in the
> scan routes, and a stored cross-site scripting vector — have since been
> **remediated** and are no longer accepted risks. See *Security Assessment &
> Remediation* below.

---

## Mandatory Restrictions

🚫 DO NOT deploy this application in:

- Internet-facing environments
- Production networks
- Shared multi-tenant systems
- Cloud infrastructure with metadata services
- Environments with real credentials

---

## Security Controls Implemented

The following controls are present in the current, remediated codebase:

- **Safe-by-default runtime** — the interactive debugger is disabled by
  default; debug mode and the server bind address are driven by environment
  variables (`FLASK_DEBUG`, `FLASK_HOST`) that default to safe values
  (debugger off, loopback-only).
- **Access control** — role-based access control (`user` / `CyberPro` /
  `admin`) enforced on the server for every protected route. Viewing, deleting
  and exporting scans enforce per-user ownership (with an administrator bypass),
  remediating an insecure-direct-object-reference (IDOR).
- **CSRF protection** — enabled application-wide via Flask-WTF; no endpoints are
  exempt.
- **Cross-site scripting defences** — user-supplied values are rendered using
  safe Document Object Model construction rather than raw HTML interpolation,
  and usernames are validated server-side against a character allowlist.
- **Session hardening** — session cookies are `HttpOnly` and `SameSite=Strict`;
  the `Secure` flag is enabled for HTTPS deployments via `FLASK_SESSION_SECURE`;
  a per-user idle timeout is enforced on each request.
- **Security response headers** — Content-Security-Policy (scoped to the
  application's content-delivery networks), `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy` and `Permissions-Policy`.
- **Rate limiting** — applied to authentication and sensitive actions via
  Flask-Limiter.
- **Account protection** — automatic lockout after five failed login attempts,
  with administrator-driven unlock.
- **Password storage** — passwords are hashed using the scrypt key-derivation
  function (Werkzeug).
- **Target restriction** — the Safety Interlock limits all scans to RFC 1918
  private address space.
- **Logging controls** — diagnostic output uses Python's `logging` framework;
  stray debug `print` statements and a deliberate error-triggering route have
  been removed.

---

## Security Assessment & Remediation

A structured security assessment of the feature-complete codebase was carried
out against the **OWASP Top Ten (2021)**, within the isolated laboratory
environment. Seven findings were identified — one critical, two high, three
medium and one low — and all were remediated and verified:

| Severity | Finding | Status |
|----------|---------|--------|
| Critical | Broken access control (IDOR) in the scan view/delete routes | Fixed |
| High | Debug mode enabled and server bound to all interfaces | Fixed |
| High | Stored XSS via username in the admin User Management page | Fixed |
| Medium | CSRF-exempt endpoint mutating global session state | Fixed |
| Medium | `SESSION_COOKIE_SECURE` gated on a deprecated key (never applied) | Fixed |
| Medium | Missing security response headers | Fixed |
| Low | Development artefacts left in the code (`/test500`, debug prints) | Fixed |

Full details of the assessment and the remediation of each finding are provided
in the project report.

---

## Liability Notice

By using this software, you acknowledge that:

- You understand the risks involved
- You accept responsibility for its deployment
- You will not expose it outside an isolated lab

Misuse of this application outside its intended environment is **not supported**
and may be unlawful.

---

## Questions or Improvements

This project prioritises **learning, transparency and clarity**. While a
deliberate security-hardening pass has been carried out and the findings above
remediated, the application remains an educational prototype: any residual
accepted risks exist only where they serve the teaching purpose and are bounded
by the controls listed above. It should never be used outside an isolated
laboratory environment.
