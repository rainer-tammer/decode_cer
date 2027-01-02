#
# certtool.acme.com - decode_cer.mpl under mod_perl (ModPerl::RegistryPrefork)
# ---------------------------------------------------------------------------
# SAMPLE vhost for Apache 2.4.x (name-based, TLS, HTTP->HTTPS).
# mod_perl 2.0.9+ (the first release that supports httpd 2.4).
#
# Replace acme.com / paths / cert files with your own. This is the 2.4 port of
# certtool.conf-sample-apache-2.2.x; the only substantive differences are the
# access-control directives (2.4 uses mod_authz_core's "Require") and a few
# server-context directives noted below.
#
# Requires in httpd.conf (server context):
#   LoadModule perl_module        modules/mod_perl.so
#   LoadModule authz_core_module  modules/mod_authz_core.so   # provides "Require"
#   PerlModule ModPerl::RegistryPrefork
#   # inside <IfModule ssl_module>:
#   Listen 443
#   SSLPassPhraseDialog builtin
#   Mutex ssl-cache default        # 2.4 replacement for 2.2's "SSLMutex"
#
# 2.4 notes vs 2.2:
#   - NameVirtualHost is obsolete in 2.4 (name-based vhosts are automatic); drop it.
#   - Access control: "Order/Allow/Deny" (mod_access_compat) -> "Require"
#     (mod_authz_core). This file uses the native 2.4 "Require" form.
#   - "SSLMutex" -> "Mutex ssl-cache ..."; "SSLPassPhraseDialog"/engine unchanged.
#
# Asset layout: the tool defaults to URL_BASE='' (owns this vhost), so css/ js/
# help/ fonts/ live directly under DocumentRoot and are served at /css, /js,
# /help, /fonts. No Alias is needed. (Only set URL_BASE=/decode_cer and nest the
# dirs if this docroot is SHARED with other content.)
#

#
# HTTP -> HTTPS
#   /            -> https://certtool.acme.com/cgi-bin/decode_cer.mpl
#   /<path>?<qs> -> https://certtool.acme.com/<path>?<qs>
#
<VirtualHost *:80>
  ServerName    certtool.acme.com
  ServerAdmin   admin@acme.com
  DocumentRoot  /www/virtual/certtool/htdocs
  ErrorLog      /www/logs/certtool_error_log
  CustomLog     /www/logs/certtool_access_log combined

  # mod_alias evaluates these in order; the first match wins. The bare host goes
  # straight to the tool; everything else just gains https with its path intact.
  RedirectMatch 302 ^/$ https://certtool.acme.com/cgi-bin/decode_cer.mpl
  Redirect      302 /   https://certtool.acme.com/
</VirtualHost>

#
# HTTPS
#
<VirtualHost *:443>
  ServerName    certtool.acme.com
  ServerAdmin   admin@acme.com
  DocumentRoot  /www/virtual/certtool/htdocs
  ErrorLog      /www/logs/certtool_ssl_error_log
  CustomLog     /www/logs/certtool_ssl_access_log combined

  #
  # TLS (*.acme.com wildcard issued directly by the root CA -> no chain file.
  # Add SSLCertificateChainFile if your leaf needs intermediates.)
  #
  SSLEngine             on
  # TLS 1.2 + 1.3 only (needs OpenSSL 1.1.1+). Drop +TLSv1.3 for an older OpenSSL.
  SSLProtocol           -all +TLSv1.2 +TLSv1.3
  SSLHonorCipherOrder   on
  # Forward-secret AEAD suites only: ECDHE/DHE + AES-GCM or ChaCha20-Poly1305.
  # This drops the non-FS and CBC suites the looser "AESGCM:HIGH" list allowed.
  SSLCipherSuite        ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-GCM-SHA256:!aNULL:!eNULL:!MD5:!RC4:!3DES:!SHA1:!EXP:!PSK:!SRP:!DSS
  # TLS 1.3 suites (OpenSSL picks these itself; listed for completeness):
  SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256
  SSLCompression        off
  SSLSessionTickets     off
  SSLCertificateFile    /usr/local/apache2/conf/ssl.crt/acme.com.crt
  SSLCertificateKeyFile /usr/local/apache2/conf/ssl.key/acme.com.key

  # Security response headers. The app sets these on its own responses too; set
  # them at the vhost as well so STATIC files (css/js/fonts/help) are covered.
  # "always" so they are sent on error responses as well. (mod_headers required.)
  Header always set Strict-Transport-Security "max-age=63072000; includeSubDomains"
  Header always set X-Content-Type-Options "nosniff"
  Header always set Referrer-Policy "no-referrer"
  Header always set Permissions-Policy "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
  Header always set Cross-Origin-Opener-Policy "same-origin"
  Header always set X-Frame-Options "SAMEORIGIN"

  #
  # Redirects (HTTPS)
  #   /                      -> the tool (bare host auto-loads decode_cer.mpl)
  #   any OTHER Host header   -> canonical https://certtool.acme.com/<path>
  #   certtool.acme.com/<path> is served as-is (assets, the script)
  #
  RewriteEngine On
  RewriteRule ^/$ https://certtool.acme.com/cgi-bin/decode_cer.mpl [R=302,L]
  RewriteCond %{HTTP_HOST} !^certtool\.acme\.com(:443)?$ [NC]
  RewriteRule ^/(.*)$ https://certtool.acme.com/$1 [R=302,L]

  #
  # Optional: this vhost's docroot has no /ErrorPages/ (or /errormessages/) dir,
  # so if the GLOBAL config sets ErrorDocument to a path outside this docroot a
  # 404 here cascades into a second 404 for the error page. Reset to Apache's
  # built-in pages to stop that (or point them at files that exist here):
  #ErrorDocument 400 default
  #ErrorDocument 403 default
  #ErrorDocument 404 default
  #ErrorDocument 500 default

  #
  # Time limit of the web server. The tool ends its own work: one OpenSSL run
  # after at most 60 s (key generation, the check of DH parameters), the lookups
  # of a request after REQ_BUDGET (90 s). Under mod_perl the "Timeout" of Apache
  # does not end such a request. It does when decode_cer.mpl runs as plain CGI
  # (the "SetHandler cgi-script" fallback in the README): with the default of
  # 60 s the request then ends in "504 Gateway Timeout" in place of the message
  # of the tool. 300 s leaves room for both run modes.
  #
  Timeout 300

  #
  # mod_perl script. This vhost's ScriptAlias overrides any global
  # /cgi-bin/ -> /www/cgi-bin/ mapping.
  #
  ScriptAlias /cgi-bin/ "/www/virtual/certtool/cgi-bin/"

  # Also required once in httpd.conf; harmless to repeat here for clarity.
  PerlModule ModPerl::RegistryPrefork

  <Directory "/www/virtual/certtool/htdocs">
    Options FollowSymLinks
    AllowOverride None
    Require all granted
  </Directory>

  <Directory "/www/virtual/certtool/cgi-bin">
    AllowOverride None
    Options +ExecCGI
    Require all granted

    # gzip the response
    SetOutputFilter DEFLATE

    # run decode_cer.mpl under mod_perl (ModPerl::RegistryPrefork recompiles it
    # on mtime change) instead of fcgid.
    <Files "decode_cer.mpl">
      SetHandler          perl-script
      PerlResponseHandler ModPerl::RegistryPrefork
      PerlOptions         +ParseHeaders +SetupEnv
      Options             +ExecCGI
    </Files>
  </Directory>

  #
  # Block globally-defined status handlers inside this vhost
  # (perl-status is mod_perl's own status page).
  #
  <LocationMatch "^/(server-status|server-info|perl-status)">
    Require all denied
  </LocationMatch>
</VirtualHost>
