#!/usr/bin/perl
# t/78-ssh-hint.t - _looks_like_ssh_key() recognises SSH keys (OpenSSH PEM and
# authorized_keys public lines) so the decoder can show a tailored "not X.509"
# hint, without mistaking real PEM/PKI input for an SSH key.
use strict;
use warnings;
use FindBin;
use Test::More;
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
main::load_decls('sub _looks_like_ssh_key');

#--- SSH inputs are recognised -----------------------------------------------
ok( main::_looks_like_ssh_key("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n"),
    'OpenSSH private key block' );
ok( main::_looks_like_ssh_key("-----BEGIN OPENSSH PUBLIC KEY-----\nabc\n-----END OPENSSH PUBLIC KEY-----\n"),
    'OpenSSH public key block' );
ok( main::_looks_like_ssh_key('ssh-rsa AAAAB3NzaC1yc2E... user@host'),
    'authorized_keys ssh-rsa line' );
ok( main::_looks_like_ssh_key('ssh-ed25519 AAAAC3NzaC1lZDI1... user@host'),
    'authorized_keys ssh-ed25519 line' );
ok( main::_looks_like_ssh_key('ecdsa-sha2-nistp256 AAAAE2Vj... user@host'),
    'authorized_keys ecdsa line' );
ok( main::_looks_like_ssh_key("# a comment\nsk-ssh-ed25519\@openssh.com AAAA..."),
    'FIDO sk- key, not on the first line' );

#--- X.509 / PKI input is NOT mistaken for SSH -------------------------------
ok( !main::_looks_like_ssh_key("-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n"),
    'a certificate is not an SSH key' );
ok( !main::_looks_like_ssh_key("-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----\n"),
    'a PKCS#1 RSA key is not an SSH key' );
ok( !main::_looks_like_ssh_key("-----BEGIN PRIVATE KEY-----\nMIIE...\n-----END PRIVATE KEY-----\n"),
    'a PKCS#8 key is not an SSH key' );
ok( !main::_looks_like_ssh_key(''),    'empty string' );
ok( !main::_looks_like_ssh_key(undef), 'undef' );

#--- the decoder wires the helper into its no-input branch --------------------
like( $src, qr/if \( _looks_like_ssh_key\(\$cert_in\) \)/,
      'the decode handler calls the SSH hint on empty input' );
like( $src, qr{This looks like an.*<strong>OpenSSH</strong>}s,
      'the OpenSSH hint message is present' );

done_testing();
