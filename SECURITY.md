# Security policy

## Reporting a vulnerability

Please report security issues through the **decode_cer GitHub page**:

<https://github.com/rainer-tammer/decode_cer>

Preferred: open a private report under the repository's **Security** tab
→ **Report a vulnerability** (GitHub Security Advisories). If private
advisories are not available to you, open a normal issue at
<https://github.com/rainer-tammer/decode_cer/issues> — but please do **not**
include a working exploit or sensitive details in a public issue; ask there for
a private channel first.

Please include:

- the affected file and version (`$VERSION` in `decode_cer.mpl`, shown in the
  rendered documentation),
- a description of the issue and its impact,
- steps to reproduce, and
- the deployment context where relevant (OpenSSL version, whether a forward
  proxy is configured, whether the online check / CRL / OCSP features are
  enabled).

## Scope

decode_cer processes untrusted certificates, CSRs, CRLs and key material, and
can make outbound fetches (CRL, OCSP, the online check). With the opt-in CSR
e-mail feature enabled (`ALLOW_CSR_MAIL`, off by default) it can also send mail
via a configured SMTP relay. Reports about input handling, SSRF, private-key
exposure, injection (including mail header injection in the e-mail feature), or
the download/conversion gating are especially welcome.

Note that the tool ships with **no authentication of its own**: it stores
nothing per user and relies on the fronting web server (network ACL or HTTP
auth) for access control. Findings that assume the CGI is exposed without any
such control in front of it will be assessed with that design in mind.

## Supported versions

This is a single-file application distributed from the repository; fixes are
made on the latest version. Please test against the current `main` / latest
release before reporting.
