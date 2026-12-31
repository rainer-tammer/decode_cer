# decode_cer — installation

Installation is described in full in the project **README** — see `README.md`
(or the rendered `README.html`, which the tool serves under `/help/README.html`).

The README's **Installation** chapter is the single, current source and covers
every component:

- **getting the package with git**, with the commands for a clone, an update, a
  proxy and a server without Internet access (*How-To install from git*);
- the web-served files (`decode_cer.mpl`, `decode_cer.css`, `js/mermaid.min.js`,
  the IBM Plex fonts, `README.html`) and their docroot layout;
- the Apache **mod_perl** vhost, including the ready-to-adapt sample configs
  `certtool.conf-sample-apache-2.2.x` and `certtool.conf-sample-apache-2.4.x`;
- the **runtime directories** to pre-create under the cache root
  (`/www/certcache` by default) with their owners and modes;
- the enterprise trust-anchor directory (`$CUSTOMER_TRUSTED_CA_DIR`).

See also `INSTALL-additional-Perl-modules-SLES15-SP7.md` for a worked example of
installing the required Perl modules on SUSE (CryptX: **0.093 is the recommended
version**, on every platform), and `CONTAINER.install.md` for the
container deployment.

> The former free-standing `INSTALL` text was retired because it predated
> several current components; the README now covers them all.
