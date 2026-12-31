#
# t/81-ct-loglist.t - prime_trust.pl's CT log-list processing:
#   * _ct_json_to_tsv parses a Google v3 log list into  logid_hex \t key \t
#     state \t desc, de-duplicating by log id and rejecting malformed ids.
#   * source guards that the CT fetch is wired into the run and the summary.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp qw/tempdir/;
require "$FindBin::Bin/testlib.pl";

our %CTCFG;

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/prime_trust.pl" or die $!; <$f> };

#--- source guards -----------------------------------------------------------
like( $src, qr/sub prime_ct_logs\b/,              'prime_ct_logs is defined' );
like( $src, qr/if \(\$do_ct\)/,                   'the CT fetch is gated by --ct and run' );
like( $src, qr/name => 'ct-logs'/,                'ct-logs appears in the summary report' );
like( $src, qr/all_logs_list\.json/,              'defaults to the Google all-logs list' );
like( $src, qr/_ct_verify_sig_with_key\(\s*\$pub, \$sig, \$data\s*\)/,
      'the list signature is verified via the algorithm-aware helper' );
like( $src, qr/utf8::encode\(\$data\) if utf8::is_utf8/,
      'the signed data is downgraded to bytes before verification' );
like( $src, qr/CT_LOG_SIG_ALG/,   'the signature algorithm is config-selectable' );
like( $src, qr/\$op->\{tiled_logs\}/, 'Static-CT-API tiled logs are parsed too' );
like( $src, qr/signing-key SHA-256=/, 'the signing-key fingerprint is in the summary/e-mail' );
like( $src, qr/list SIGNATURE INVALID - list rejected/,
      'an invalid list signature rejects the list (fail closed)' );
like( $src, qr/DECODE_CER_CFG.*?\/etc\/decode_cer\.cfg/s,
      'config is auto-discovered (DECODE_CER_CFG, then /etc/decode_cer.cfg)' );
like( $src, qr/\$config_auto/,                    'auto-discovery is flagged and noted' );
like( $src, qr/sub _ct_resolve_pubkey/,           'the signing key is resolved (bundled / pinned / bootstrap)' );
like( $src, qr/key bootstrap-fetched from .*VERIFY its fingerprint out-of-band/,
      'a bootstrap-fetched key is pinned and flagged for out-of-band verification' );
like( $src, qr/ct-log-pubkey\.pem/,               'the bootstrap key is pinned under the trust dir' );
like( $src, qr/'ct-refresh-key'\s*=>\s*\\\$ct_refresh_key/,
      '--ct-refresh-key forces a re-download of the pinned key' );

#--- load just the parser and exercise it ------------------------------------
my ($sub) = $src =~ /(sub _ct_json_to_tsv\s*\{.*?\n\})/s;
ok( $sub, 'extracted _ct_json_to_tsv' );
{ no warnings 'redefine','once'; eval $sub; die "load: $@" if $@; }   ## no critic

my $json = <<'JSON';
{ "operators": [
  { "name": "Google", "logs": [
    { "description": "Google 'Argon2026h2'",
      "log_id": "ZOkMEG+hPXesZglJXlxvMpWvF++vQsPNFSZv6BKx8Rc=",
      "key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEAAAA",
      "state": { "usable": { "timestamp": "2024-01-01T00:00:00Z" } } },
    { "description": "duplicate id", "log_id": "ZOkMEG+hPXesZglJXlxvMpWvF++vQsPNFSZv6BKx8Rc=", "key": "MFkw" },
    { "description": "too-short id", "log_id": "AAAA", "key": "MFkw" } ] },
  { "name": "Cloudflare",
    "logs": [
      { "description": "Cloudflare\t'Nimbus2026'",
        "log_id": "DleUvPOuqT4zGz7mdbnw+e1E8QMW39A32DNf7pYv4sE=",
        "key": "MFkwEwYH", "state": { "retired": {} } },
      { "description": "Cloudflare 'Nimbus2025'",
        "log_id": "zPsPaoVxCWX+lZtTzumyfCLphVwNl422qX5UwP5MDbA=",
        "key": "MFkwEwYHKo", "state": { "retired": { "timestamp": "2026-06-20T00:00:00Z" } } },
      { "description": "bad date",
        "log_id": "zPsPaoVxCWX+lZtTzumyfCLphVwNl422qX5UwP5MDbE=",
        "key": "MFkwEwYHKp", "state": { "retired": { "timestamp": "2026-06-20\tx" } } } ],
    "tiled_logs": [
      { "description": "Cloudflare 'Nimbus2027' (tiled)",
        "log_id": "DleUvPOuqT4zGz7mdbnw+e1E8QMW39A32DNf7pYv4XY=",
        "key": "MFkwEwYHKoZ", "state": { "usable": {} } } ] }
] }
JSON

my @l = main::_ct_json_to_tsv($json);
is( scalar @l, 5, 'five logs: RFC 6962 logs[] + Static-CT tiled_logs[] (dup + short id dropped)' );
ok( ( grep { /Nimbus2027/ } @l ), 'a Static-CT-API tiled log is included' );

my @f0 = split /\t/, $l[0], 5;
like( $f0[0], qr/^[0-9a-f]{64}$/, 'log id is the 64-hex SHA-256 of the key' );
is( $f0[2], 'usable', 'state extracted' );
is( $f0[4], 'Google', 'operator (5th column) extracted' );

my ($cf) = grep { /Nimbus2026/ } @l;
ok( $cf, 'the Cloudflare log is present' );
unlike( ( split /\t/, $cf, 5 )[3], qr/\t/, 'a tab in a description is sanitised away' );
is( ( split /\t/, $cf, 5 )[2], 'retired', 'retired state extracted' );
is( ( split /\t/, $cf, 5 )[4], 'Cloudflare', 'operator column populated' );

# the 6th column: when a log was retired (the tool counts an older SCT of it)
my ($rt) = grep { /Nimbus2025/ } @l;
is( ( split /\t/, $rt )[5], '2026-06-20T00:00:00Z', 'a retired log carries the time of its retirement' );
is( scalar( () = $l[0] =~ /\t/g ), 4, 'a log that is not retired has five columns, as before' );
is( scalar( () = $cf =~ /\t/g ), 4, 'nor has a retired log without a time in the list' );
my ($bd) = grep { /bad date/ } @l;
is( scalar( () = $bd =~ /\t/g ), 4, 'a malformed time is left out' );

my @none = main::_ct_json_to_tsv('{ "operators": [] }');
is( scalar @none, 0, 'an empty list yields no lines' );

#--- list-signature verification: RSA (Google's current key type) + ECDSA ------
# The decoder hardcoded ECDSA at first; Google's log-list key is RSA, so the
# algorithm is now auto-detected / config-selectable. Prove both.
SKIP: {
    my $OSSL = main::find_openssl();
    skip 'no usable openssl', 1 unless $OSSL;
    eval { require Crypt::PK::RSA; require Crypt::PK::ECC; 1 }
        or skip 'CryptX not installed', 1;

    my ($vsub) = $src =~ /(sub _ct_verify_sig_with_key\s*\{.*?\n\})/s;
    ok( $vsub, 'extracted _ct_verify_sig_with_key' );
    { no warnings 'redefine','once'; eval $vsub; die "load: $@" if $@; }   ## no critic

    my $td = tempdir( CLEANUP => 1 );
    sub o { my @a=@_; main::quiet_run($OSSL,@a)==0 or die "openssl @a: $?"; }
    sub rd { my $f=shift; open my $h,'<',$f or die $!; binmode $h; local $/; <$h> }
    my $data = "the exact bytes that were signed\n";
    open my $df,'>',"$td/data" or die $!; binmode $df; print $df $data; close $df;

    # RSA key + SHA-256 PKCS#1 v1.5 signature (what `openssl dgst -sha256 -sign` makes)
    o(qw/genrsa -out/, "$td/rsa.key", '2048');
    o(qw/rsa -in/, "$td/rsa.key", qw/-pubout -out/, "$td/rsa.pub");
    o(qw/dgst -sha256 -sign/, "$td/rsa.key", '-out', "$td/rsa.sig", "$td/data");
    my $rsasig = rd("$td/rsa.sig");

    # EC P-256 key + SHA-256 ECDSA signature
    o(qw/ecparam -name prime256v1 -genkey -noout -out/, "$td/ec.key");
    o(qw/ec -in/, "$td/ec.key", qw/-pubout -out/, "$td/ec.pub");
    o(qw/dgst -sha256 -sign/, "$td/ec.key", '-out', "$td/ec.sig", "$td/data");
    my $ecsig = rd("$td/ec.sig");

    { local %CTCFG = ();                                  # auto
      is( main::_ct_verify_sig_with_key("$td/rsa.pub", $rsasig, $data), 1,
          'auto: RSA signature verifies (the real-world Google case)' );
      is( main::_ct_verify_sig_with_key("$td/rsa.pub", $rsasig, $data.'x'), 0,
          'auto: tampered data fails RSA verification' );
      is( main::_ct_verify_sig_with_key("$td/ec.pub", $ecsig, $data), 1,
          'auto: ECDSA signature verifies (survives a future key-type switch)' );
    }
    { local %CTCFG = ( CT_LOG_SIG_ALG => 'rsa-sha256' );
      is( main::_ct_verify_sig_with_key("$td/rsa.pub", $rsasig, $data), 1,
          'pinned rsa-sha256 verifies an RSA signature' );
      is( main::_ct_verify_sig_with_key("$td/ec.pub", $ecsig, $data), 0,
          'pinned rsa-sha256 rejects an EC key (wrong pinned type)' );
    }
    { local %CTCFG = ( CT_LOG_SIG_ALG => 'ecdsa-sha256' );
      is( main::_ct_verify_sig_with_key("$td/ec.pub", $ecsig, $data), 1,
          'pinned ecdsa-sha256 verifies an ECDSA signature' );
    }

    # signing-key fingerprint equals `openssl pkey -pubin -outform DER | dgst -sha256`
    my ($fsub) = $src =~ /(sub _ct_pubkey_fingerprint\s*\{.*?\n\})/s;
    { no warnings 'redefine','once'; eval $fsub; die "load fp: $@" if $@; }   ## no critic
    ( my $ofp = `$OSSL pkey -pubin -in $td/rsa.pub -outform DER | $OSSL dgst -sha256` ) =~ s/.*=\s*//;
    chomp $ofp;
    is( main::_ct_pubkey_fingerprint("$td/rsa.pub"), $ofp,
        'signing-key fingerprint matches openssl dgst -sha256' );
}

done_testing();
