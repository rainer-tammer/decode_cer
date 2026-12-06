# CT log-list signing key (for SCT signature verification)

`decode_cer` verifies each embedded **SCT** (Certificate Transparency, RFC 6962)
against the CT **log list** that `prime_trust.pl` fetches. This directory is where
the **Google log-list signing key** lives, so `prime_trust.pl` can verify the
*detached signature* over the fetched list (`CT_LOG_SIG_URL`) and reject a
tampered or mirror-swapped list before it is trusted.

> **Why a bundled file and not a URL?** The signing key is a *trust anchor*.
> Fetching it over the same channel as the signed data would give no protection —
> an attacker who can swap the list can swap the key too. So the key must come
> from a path you control, verified out-of-band.

## Installing the key

1. Download Google's current log-list public key over a trusted path:

   ```
   https://www.gstatic.com/ct/log_list/v3/log_list_pubkey.pem
   ```

2. **Verify its SHA-256 fingerprint out-of-band** — e.g. against Google's
   announcement on the `ct-policy@chromium.org` list — before trusting it:

   ```
   openssl pkey -pubin -in log_list_pubkey.pem -outform DER | openssl dgst -sha256
   ```

3. Save it here as **`google-log-list-pubkey.pem`** (the default the tool looks
   for), or anywhere you like and point `CT_LOG_PUBKEY` at it in
   `decode_cer.cfg`.

## If the key is absent

Everything still works, with one less integrity check:

- The log list is still fetched over **HTTPS** (TLS-authenticated to the source).
- Embedded **SCT signatures are still verified** against the logs in the list.
- Only the list's **own detached signature** is not checked.
  `prime_trust.pl` says so in its summary (`list signature not checked …`).

`prime_trust.pl` can also **bootstrap-fetch** the key to `CT_LOG_PUBKEY` when it is
unset and no key is bundled, using `CT_LOG_PUBKEY_URL` — but you must still verify
its fingerprint out-of-band afterwards.

See the `README` **Certificate Transparency** section and `decode_cer.cfg.sample`
for the full configuration.
