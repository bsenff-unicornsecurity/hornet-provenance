# Security Policy

## Reporting a vulnerability

Please report security vulnerabilities privately via GitHub's private vulnerability
reporting, not through public issues:

1. Open the **Security** tab of this repository.
2. Click **"Report a vulnerability"** (or use the direct link below):
   [Report a vulnerability](https://github.com/bsenff-unicornsecurity/hornet-provenance/security/advisories/new)

Do **not** open a public issue or pull request for a vulnerability. Public reporting
exposes the weakness to everyone, including potential attackers, before a fix exists.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | Yes       |
| < 0.2   | No        |

## Response targets

- Acknowledgement of a report: within **7 days** of receipt.
- Initial assessment (triage, severity, planned fix): within **30 days**.

## Coordinated disclosure

Vulnerabilities are disclosed under a coordinated-disclosure window of **90 days** by
default, unless a shorter window is agreed with the reporter.

## Scope

HORNET CPL is a **cryptographic provenance library**. In scope are defects that allow
bypass or forgery of its security guarantees, in particular:

- Signature verification bypass (an invalid or forged signature accepted as valid)
- Canonicalization (JCS / RFC 8785) bypass (two different inputs hash to the same
  canonical form, or the canonical form is not unique)
- Provenance verification bypass (a record with an incorrect or missing provenance chain
  accepted as valid)
- Trust-store (pinned-key) defects that allow untrusted keys to be accepted

Out of scope: DoS, missing rate limiting, and issues in third-party dependencies.
