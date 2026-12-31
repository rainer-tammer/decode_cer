#!/usr/bin/env perl
#
# t/125-jks-list.t - "List entries" of the Java KeyStore form, and K11.
#
# K11: the keystore reader derived every key of a keystore while it read the
# file, before it had checked the store password, and the import read the file
# twice. A JCEKS states its own iteration count per key, so a small file with
# many key entries kept a worker busy for minutes; a wrong store password cost
# the same. Now:
#   - _jks_scan reads the structure only, _jks_mac_ok checks the store password
#     first, and nothing is derived when it is wrong;
#   - _jks_open_key opens ONE key; the import opens the one it needs;
#   - the list (jks_inventory) tests key passwords within a fixed work budget
#     ($JKS_LIST_BUDGET JCEKS iterations per request).
# Derivations are counted here, not timed, so the test says the same on a slow
# host.
#
# "List entries": the button answers with JSON for the page script or with a
# small page for the inline frame (no script). Checked: the rows and the
# password state of every key (store / given / own / untested / refused), the
# JSON (valid, ASCII, nothing from the keystore can end a string or carry
# markup), the frame page, the errors, and that the form carries the button,
# the frame and a script that builds elements from text only.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Encode ();
require "$FindBin::Bin/testlib.pl";
require "$FindBin::Bin/jks-fixtures.pl";

my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX, JSON::PP) not installed'
    unless -f $script && eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::PK::ECC;
                                require Crypt::Digest::SHA1; require Crypt::Digest::MD5; require Crypt::Mode::CBC;
                                require Crypt::PRNG; require MIME::Base64; require JSON::PP; require Time::HiRes; 1 };

main::load_decls( main::exec_decls() );
main::load_decls( main::kdf_decls() );
our ( $HAVE_PK, $JKS_LIST_BUDGET, $JKS_MAC_SALT );
$HAVE_PK = 1;
main::load_decls( main::jks_decls() );
main::load_decls( '%ALG_OID', '%EC_CURVE', '%EC_CURVE_INFO', 'sub _tlv', 'sub _spki_from_cert_der', 'sub _ec_curve_info', 'sub _dsa_key_bits', 'sub _ymd',
                  'sub _jks_cert_brief', 'sub jks_inventory', 'sub _json_ascii', 'sub _jks_pw_text' );
my $src = do { local $/; open my $f, '<', $script or die $!; <$f> };

# count the key derivations: one _jks_kdf call per JCEKS attempt, one _jks_junprotect call per JKS attempt
my ( $KDF, $JUN ) = ( 0, 0 );
{
    no warnings 'redefine';
    my ( $kdf, $jun ) = ( \&main::_jks_kdf, \&main::_jks_junprotect );
    *main::_jks_kdf        = sub { $KDF++; goto &$kdf };
    *main::_jks_junprotect = sub { $JUN++; goto &$jun };
}
sub counted { my $code = shift; ( $KDF, $JUN ) = ( 0, 0 ); my @r = $code->(); return ( $KDF, $JUN, @r ) }

# a key with a certificate from the reference set, to build keystores of our own
my $ref  = main::_jks_parse( main::jks_fixture('kt_ec.jks'), 'storepw', 'keypw1' );
my ($rk) = grep { $_->{kind} eq 'key' } @{ $ref->{entries} };
plan skip_all => 'no reference keystore (t/data/jks)' unless $rk && defined $rk->{pkcs8};
sub key_entry { return { kind => 'key', alias => $_[0], pkcs8 => $rk->{pkcs8}, chain => [ $rk->{chain}[0] ] } }
sub remac { my ( $blob, $pw ) = @_; substr( $blob, -20 ) = Crypt::Digest::SHA1::sha1( main::_jks_pw16($pw) . $JKS_MAC_SALT . substr( $blob, 0, -20 ) ); return $blob }

#--- 1. K11: nothing is derived before the store password is known to be right -----------------
my $five = main::_jks_build( 'JCEKS', [ map { key_entry("key$_") } 1 .. 5 ], 'storepw1', 'storepw1' );
{
    my ( $kdf, $jun, $st ) = counted( sub { main::_jks_scan($five) } );
    is( $kdf + $jun, 0, '_jks_scan: reading the structure derives nothing' );
    is( scalar @{ $st->{entries} }, 5, '... and finds the five key entries' );
    ok( !exists $st->{entries}[0]{pkcs8} && length $st->{entries}[0]{prot}, '... each still protected' );
    ok( main::_jks_mac_ok( $five, $st, 'storepw1' ) && !main::_jks_mac_ok( $five, $st, 'wrongpw1' ), '_jks_mac_ok: tells the store password from a wrong one' );

    ( $kdf, $jun, $st ) = counted( sub { main::_jks_parse( $five, 'wrongpw1', 'wrongpw1' ) } );
    is( $kdf, 0, 'a wrong store password: no key is tried (five were derived before)' );
    ok( !$st->{mac_ok}, '... the store is reported as not verified' );
    is( $st->{entries}[4]{keyerr}, 'not opened: the store password is wrong', '... and each key says why it was not opened' );

    my ( $certs, $ka, $all, $err );
    ( $kdf, $jun, $certs, $ka, $all, $err ) = counted( sub { main::jks_list( $five, 'JCEKS', 'storepw1' ) } );
    is( $kdf, 0, 'jks_list: listing derives nothing' );
    ok( !defined $err && @$ka == 5 && @$certs == 5, '... and lists the five keys with their certificates' );

    no warnings 'redefine', 'once';
    local *main::pem_components = sub { return { blocks => $_[0] } };
    my ( $c, $e );
    ( $kdf, $jun, $c, $e ) = counted( sub { main::jks_extract_key( $five, 'storepw1', 'storepw1', 'key4' ) } );
    is( $kdf, 1, 'jks_extract_key: the import opens ONE key (it took ten derivations before)' );
    ok( $c && !defined $e, '... the one that was asked for' );
    ( $kdf, $jun, $c, $e ) = counted( sub { main::jks_extract_key( $five, 'wrongpw1', 'storepw1', 'key4' ) } );
    ok( $kdf == 0 && !defined $c && $e =~ /^wrong store password/, '... and none when the store password is wrong' );
    ( $kdf, $jun, $c, $e ) = counted( sub { main::jks_extract_key( $five, 'storepw1', 'storepw1', 'nokey' ) } );
    ok( $kdf == 0 && $e eq "no private-key entry for alias 'nokey'", '... nor for an alias that is not there' );
}

#--- 2. the work budget ------------------------------------------------------------------------------
{
    is( $JKS_LIST_BUDGET, 4_000_000, 'the list may spend 4,000,000 JCEKS iterations per request (20 keys as Java writes them)' );
    is( main::_jks_key_cost( main::_jks_scan($five)->{entries}[0] ), 200_000, '_jks_key_cost: a JCEKS key costs the iterations it states' );
    is( main::_jks_key_cost( main::_jks_scan( main::jks_fixture('kt_ec.jks') )->{entries}[0] ), 0, '... a JKS key costs nothing' );
    my ( $kdf, $jun, $st ) = counted( sub { main::_jks_parse( $five, 'storepw1', 'storepw1', 450_000 ) } );
    is( $kdf, 2, '_jks_parse with a budget of 450,000: two keys of 200,000 are opened' );
    is( join( ' ', map { defined $_->{pkcs8} ? 'open' : $_->{untested} ? 'untested' : 'err' } @{ $st->{entries} } ),
        'open open untested untested untested', '... the others are marked untested' );

    local $JKS_LIST_BUDGET = 450_000;
    my ( $rows, $err, $type );
    ( $kdf, $jun, $rows, $err, $type ) = counted( sub { main::jks_inventory( $five, 'JCEKS', 'storepw1', '' ) } );
    is( $kdf, 2, 'jks_inventory: stays within the budget' );
    is( join( ' ', map { $_->{pw} } @$rows ), 'store store untested untested untested', '... and says which keys were not tested' );
    is( $type, 'JCEKS', '... with the store type' );
    # a key password that differs is tried after the store password: two attempts per key
    my $diff = main::_jks_build( 'JCEKS', [ map { key_entry("key$_") } 1 .. 3 ], 'storepw1', 'keypass1' );
    ( $kdf, $jun, $rows ) = counted( sub { main::jks_inventory( $diff, 'JCEKS', 'storepw1', 'keypass1' ) } );
    is( join( ' ', map { $_->{pw} } @$rows ), 'given untested untested', 'a key password of its own: two attempts per key count against the budget' );
    is( $kdf, 2, '... and no more are made' );
    ( $kdf, $jun, $rows, $err ) = counted( sub { main::jks_inventory( $diff, 'JCEKS', 'wrongpw1', 'keypass1' ) } );
    ok( $kdf == 0 && !defined $rows && $err =~ /^wrong store password/, 'jks_inventory: a wrong store password ends it before any attempt' );
}

#--- 3. the password state of every key ------------------------------------------------------------------
{
    # JKS: no budget is used
    my ( $kdf, $jun, $rows ) = counted( sub { main::jks_inventory( main::jks_fixture('kt_two.jks'), 'JKS', 'storepw', 'keypw2' ) } );
    my %pw = map { $_->{alias} => $_->{pw} } @$rows;
    is_deeply( \%pw, { serverkey => 'own', otherkey => 'given', trustca => '' }, 'two keys under different passwords: one opens with the password given, one has its own' );
    is( $kdf, 0, '... JKS keys cost none of the budget' );
    ( undef, undef, $rows ) = counted( sub { main::jks_inventory( main::jks_fixture('kt_two.jks'), 'JKS', 'storepw', '' ) } );
    is( join( ',', sort map { "$_->{alias}=$_->{pw}" } grep { $_->{kind} eq 'key' } @$rows ), 'otherkey=own,serverkey=own', 'without a key password both need their own' );
    my $same = main::_jks_build( 'JKS', [ key_entry('srv') ], 'storepw1', 'storepw1' );
    ( undef, undef, $rows ) = counted( sub { main::jks_inventory( $same, 'JKS', 'storepw1', '' ) } );
    is( $rows->[0]{pw}, 'store', 'a key the store password opens is marked so' );
    is( main::_jks_pw_text( $rows->[0] ), 'store password opens it', '... in words' );

    # a key above the cost limit is refused, and costs nothing
    my $over = $five;
    is( scalar( $over =~ s/\x02\x03\x03\x0D\x40/\x02\x03\x7F\xFF\xFF/ ), 1, 'fixture: the first key now asks for 8,388,607 iterations' );
    $over = remac( $over, 'storepw1' );
    ( $kdf, $jun, $rows ) = counted( sub { main::jks_inventory( $over, 'JCEKS', 'storepw1', '' ) } );
    is( join( ' ', map { $_->{pw} } @$rows ), 'refused store store store store', 'a key above the cost limit is refused, the others are tested' );
    is( $rows->[0]{why}, 'This keystore asks for 8,388,607 key-derivation iterations; more than 5,000,000 are refused.', '... with the reason' );
    is( main::_jks_pw_text( $rows->[0] ), 'refused: above the cost limit', '... and a short text for the list' );
    is( $kdf, 4, '... it is not derived' );

    # what a row says about the entry
    for my $c ( [ 'kt_rsa.jks', qr/^RSA 2048$/, 'CN=kt-rsa' ], [ 'kt_ec.jceks', qr/^EC \S+/, 'CN=kt-ec' ], [ 'kt_dsa.jks', qr/^DSA 2048$/, 'CN=kt-dsa' ] )
    {
        my $blob = main::jks_fixture( $c->[0] ) or next;
        ( $rows ) = main::jks_inventory( $blob, ( $c->[0] =~ /jceks/ ? 'JCEKS' : 'JKS' ), 'storepw', 'keypw1' );
        like( $rows->[0]{key}, $c->[1], "$c->[0]: the key is described ($rows->[0]{key})" );
        is( $rows->[0]{subject}, $c->[2], '... the subject' );
        like( $rows->[0]{until}, qr/^\d{4}-\d\d-\d\d$/, '... the last day of validity' );
        like( $rows->[0]{created}, qr/^\d{4}-\d\d-\d\d$/, '... the day the entry was made' );
        is( "$rows->[0]{kind} $rows->[0]{chain} $rows->[0]{pw}", 'key 1 given', '... kind, chain length, password' );
    }
    SKIP: {
        my $blob = main::jks_fixture('kt_sec.jceks');
        skip 'no JCEKS with secret keys in the reference set', 2 unless defined $blob;
        ( $rows ) = main::jks_inventory( $blob, 'JCEKS', 'storepw', 'keypw1' );
        my %kind = map { $_->{alias} => "$_->{kind}/$_->{pw}/$_->{chain}" } @$rows;
        is_deeply( \%kind, { aeskey => 'secret//0', mackey => 'secret//0', eckey => 'key/given/1', ca => 'cert//1' }, 'a JCEKS with secret keys: each entry as what it is' );
        is( main::_jks_pw_text( ( grep { $_->{alias} eq 'aeskey' } @$rows )[0] ), '', '... a secret key has no password column' );
    }
}

#--- 4. JSON strings ----------------------------------------------------------------------------------------
{
    is( main::_json_ascii('plain alias-1'), '"plain alias-1"', '_json_ascii: plain text as it is' );
    is( main::_json_ascii(qq{a"b\\c}), '"a\\u0022b\\u005cc"', '... quote and backslash cannot end the string' );
    is( main::_json_ascii("</script><b>&"), '"\\u003c/script\\u003e\\u003cb\\u003e\\u0026"', '... no markup character is written literally' );
    is( main::_json_ascii("a\nb\x00"), '"a\\u000ab\\u0000"', '... control characters' );
    is( main::_json_ascii("k\xC3\xA4se"), '"k\\u00e4se"', '... UTF-8 octets become one character' );
    is( main::_json_ascii("\xF0\x9F\x94\x91"), '"\\ud83d\\udd11"', '... a character outside the BMP is a surrogate pair' );
    is( main::_json_ascii("k\xE4se"), '"k\\u00e4se"', '... octets that are not UTF-8 are read as Latin-1' );
    is( main::_json_ascii(undef), '""', '... nothing is an empty string' );
    my $odd = qq{-J "x" </b>\xC3\xA4\x01};
    is( Encode::encode( 'UTF-8', JSON::PP->new->allow_nonref->decode( main::_json_ascii($odd) ) ), $odd, '... and a JSON parser reads back the same octets' );
}

#--- 5. through the tool ----------------------------------------------------------------------------------
my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/$_" for qw(cache crl tmp);
{ open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nTRUSTED_CA_DIR = $d/none\n"; close $c; }
sub run_tool
{
    my ( $env, $body ) = @_;
    open my $bf, '>:raw', "$d/req.body" or die; print $bf $body; close $bf;
    local %ENV = ( %ENV, GATEWAY_INTERFACE => 'CGI/1.1', SERVER_NAME => 'certtool.acme.com', HTTP_HOST => 'certtool.acme.com',
                   SERVER_PORT => 443, SCRIPT_NAME => '/cgi-bin/decode_cer.mpl', HTTP_ORIGIN => 'https://certtool.acme.com',
                   HTTPS => 'on', DECODE_CER_CFG => "$d/t.cfg", %$env );
    delete $ENV{DECODE_CER_BASE_CFG};
    delete $ENV{HTTPS} unless $env->{HTTPS} // 1;
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    my $t   = Time::HiRes::time();
    my $out = main::tool_out( qq{$^X $inc \Q$script\E < \Q$d\E/req.body}, $d );
    my ( $head, $rest ) = split /\r?\n\r?\n/, $out, 2;
    return ( $rest, $head, Time::HiRes::time() - $t );
}
sub post
{
    my ( $opt, @parts ) = @_;
    my $B = 'jlTestBoundary3';
    my $body = join '', map {
        "--$B\r\nContent-Disposition: form-data; name=\"$_->[0]\""
      . ( defined $_->[2] ? "; filename=\"$_->[2]\"\r\nContent-Type: application/octet-stream" : '' )
      . "\r\n\r\n$_->[1]\r\n" } @parts;
    $body .= "--$B--\r\n";
    return run_tool( { REQUEST_METHOD => 'POST', CONTENT_TYPE => "multipart/form-data; boundary=$B", CONTENT_LENGTH => length $body, %$opt }, $body );
}
sub list_json { my ( $blob, @more ) = @_; my ( $b, $h, $t ) = post( {}, [ p_jkslist => 'json' ], ( defined $blob ? [ p_jks => $blob, 'k.jks' ] : () ), @more ); return ( eval { JSON::PP->new->decode($b) }, $b, $h, $t ) }

{
    my ( $j, $raw, $head ) = list_json( main::jks_fixture('kt_two.jks'), [ p_jks_storepass => 'storepw' ], [ p_jks_keypass => 'keypw1' ] );
    ok( $j && $j->{ok}, 'List entries (script): the answer is JSON and says ok' ) or diag( substr( $raw // '', 0, 300 ) );
    like( $head, qr{^Content-Type: application/json; charset=UTF-8}mi, '... sent as application/json' );
    like( $head, qr{^Cache-control: no-store}mi, '... not to be stored' );
    like( $head, qr{^X-Content-Type-Options: nosniff}mi, '... and not to be sniffed' );
    is( "$j->{type} $j->{keys} " . scalar @{ $j->{entries} }, 'JKS 2 3', '... store type, number of keys, number of entries' );
    my %e = map { $_->{alias} => $_ } @{ $j->{entries} };
    is( "$e{serverkey}{pw}/$e{otherkey}{pw}/$e{trustca}{pw}", 'given/own/', '... which password opens which key' );
    is( $e{serverkey}{note}, 'the key password you entered opens it', '... in words for the table' );
    is( "$e{otherkey}{type}|$e{otherkey}{subject}|$e{otherkey}{chain}|$e{trustca}{type}", 'private key|CN=other|1|certificate', '... type, subject and chain length' );
    like( $e{otherkey}{key}, qr/^EC /, '... the key' );
    unlike( $raw, qr/[^\x0a\x20-\x7e]/, '... the JSON is plain ASCII' );
    unlike( $raw, qr/"(?:pkcs8|prot|der|chain_der)"|BEGIN [A-Z ]*PRIVATE KEY|[A-Za-z0-9+\/]{60,}/, '... and holds no key material' );
    is( join( ' ', glob("$d/tmp/*") ), '', 'nothing was written to the temporary directory' );

    ( $j ) = list_json( main::jks_fixture('kt_two.jks'), [ p_jks_storepass => 'nope' ] );
    ok( $j && !$j->{ok} && $j->{error} eq 'Wrong store password (keystore integrity check failed)', 'a wrong store password: ok false and the reason' );
    ( $j ) = list_json( undef, [ p_jks_storepass => 'storepw' ] );
    is( $j->{error}, 'Choose a keystore file first.', 'no file: the reason' );
    ( $j ) = list_json( "\x30\x82\x01\x00rest", [ p_jks_storepass => 'x' ] );
    like( $j->{error}, qr/^This is not a JKS or JCEKS keystore \(bad magic number\)\. It looks like a PKCS\#12 file: use the PKCS\#12 \/ PFX tool/, 'a PKCS#12: named, with the tool to use' );
    ( $j ) = list_json( "garbage that is no keystore", [ p_jks_storepass => 'x' ] );
    like( $j->{error}, qr/^This is not a JKS or JCEKS keystore.*BKS\/UBER/, 'something else: named' );
    my ( $b ) = post( { HTTPS => 0 }, [ p_jkslist => 'json' ], [ p_jks => main::jks_fixture('kt_two.jks'), 'k.jks' ], [ p_jks_storepass => 'storepw' ] );
    like( $b, qr/"ok":false,"error":"A keystore and its store password must be sent over HTTPS/, 'plain HTTP: refused, the keystore is not read' );

    # an alias that tries to be markup or to end the string
    my $evil = qq{"><img src=x onerror=1>\\};
    my $blob = main::_jks_build( 'JKS', [ key_entry($evil), key_entry("k\xC3\xA4se") ], 'storepw1', 'storepw1' );
    my $raw2;
    ( $j, $raw2 ) = list_json( $blob, [ p_jks_storepass => 'storepw1' ] );
    ok( $j && $j->{ok}, 'an alias with quotes, markup and a backslash: still valid JSON' ) or diag( substr( $raw2 // '', 0, 300 ) );
    is( $j->{entries}[0]{alias}, $evil, '... the alias arrives unchanged' );
    is( Encode::encode( 'UTF-8', $j->{entries}[1]{alias} ), "k\xC3\xA4se", '... and so does one with an umlaut' );
    unlike( $raw2, qr/[<>&]/, '... no markup character is in the answer' );

    # without script: the page for the inline frame
    my ( $page, $phead ) = post( {}, [ p_jkslist => 'frame' ], [ p_jks => $blob, 'k.jks' ], [ p_jks_storepass => 'storepw1' ] );
    like( $phead, qr{^Content-Type: text/html; charset=UTF-8}mi, 'List entries (no script): an HTML page' );
    like( $phead, qr{^Content-Security-Policy: default-src 'none'; style-src 'self'; frame-ancestors 'self'}mi, '... that may load the stylesheet and nothing else, framed by the tool only' );
    like( $page, qr{<table class="jks-entries">.*<th>Alias</th><th>Type</th><th>Subject</th><th>Key</th><th>Valid until</th><th>Key password</th>}s, '... with the entry table' );
    is( scalar( () = $page =~ /<tr class="jks-row jks-row--key">/g ), 2, '... one row per key' );
    like( $page, qr{<td><code>&quot;&gt;&lt;img src=x onerror=1&gt;\\</code></td>}, '... the alias escaped' );
    unlike( $page, qr/<script|<form|<img|onerror=1>/i, '... no script, no form, no markup from the keystore' );
    like( $page, qr{<td class="jks-pw jks-pw--store">store password opens it</td>}, '... and the password state of a key' );
    like( $page, qr{To extract a key, type its alias into &ldquo;Key alias&rdquo; above}, '... and what to do with it' );
    ( $page ) = post( {}, [ p_jkslist => 'frame' ], [ p_jks => $blob, 'k.jks' ], [ p_jks_storepass => 'nope' ] );
    like( $page, qr{<div class="cert-error">Wrong store password \(keystore integrity check failed\)</div>}, '... an error is shown in the frame' );
}

#--- 6. K11 through the tool: many keys at the iteration limit ------------------------------------------------
{
    my $blob = main::_jks_build( 'JCEKS', [ map { key_entry("key$_") } 1 .. 6 ], 'storepw1', 'storepw1' );
    my $n = ( $blob =~ s/\x02\x03\x03\x0D\x40/\x02\x03\x4C\x4B\x40/g );
    is( $n, 6, 'fixture: six keys, each now stating 5,000,000 iterations' );
    $blob = remac( $blob, 'storepw1' );
    my ( $page, undef, $took ) = post( {}, [ p_jksbtn => 1 ], [ p_jks => $blob, 'k.jceks' ], [ p_jks_storepass => 'wrongpw1' ] );
    like( $page, qr{<div class="cert-error">wrong store password}, 'import with a wrong store password: refused' );
    cmp_ok( $took, '<', 15, sprintf( '... without deriving six keys first (%.1f s)', $took ) );
    my ( $j, undef, undef, $t2 ) = list_json( $blob, [ p_jks_storepass => 'storepw1' ] );
    is( join( ' ', map { $_->{pw} } @{ $j->{entries} } ), 'untested untested untested untested untested untested',
        'list: a key that alone exceeds the budget is not tried' );
    cmp_ok( $t2, '<', 15, sprintf( '... so the list answers at once (%.1f s)', $t2 ) );
}

#--- 7. the form ---------------------------------------------------------------------------------------------
{
    my ( $page, $head ) = run_tool( { REQUEST_METHOD => 'GET', QUERY_STRING => 'tool=jks' }, '' );
    like( $page, qr{<button type="submit" name="p_jkslist" value="frame" formtarget="jkslist" id="jks-list-btn" class="btn btn-tools">List entries</button>},
          'the form has the button; without script it sends the form into the frame' );
    like( $page, qr{<noscript><iframe name="jkslist" class="jks-list-frame" title="Keystore entries"></iframe></noscript>}, '... the frame exists without script only' );
    like( $page, qr{<div id="jks-list" class="jks-list" aria-live="polite"></div>}, '... and the place for the list with script' );
    my ($nonce)  = $head =~ /script-src 'self' 'nonce-([A-Za-z0-9]+)'/;
    my ($js)     = $page =~ m{<script nonce="\Q$nonce\E">\n(\(function\(\)\{\n  var btn = document\.getElementById\('jks-list-btn'\);.*?)</script>}s;
    ok( $nonce && defined $js, 'the list script carries the nonce of the page' );
    unlike( $js // 'x', qr/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(/, '... and builds the list from text, never from markup' );
    like( $js // '', qr/fd\.append\('p_jkslist', 'json'\);/, '... it asks for JSON' );
    like( $js // '', qr/file\.addEventListener\('change', reset\);\n  sp\.addEventListener\('input', reset\);/, '... and drops the list when the file or the store password changes' );
    like( $head, qr/connect-src 'self'/, 'the page policy allows the request to the tool itself only' );
}

#--- 8. the code paths ----------------------------------------------------------------------------------------
like( $src, qr/elsif \( defined \$query->param\('p_jkslist'\) \)\n\{[\s\S]{0,500}?jks_list_request\(\$query\);\n\}\nelsif \( length\( \$query->param\('p_jks'\) \/\/ '' \) \)/,
      'the list button is answered before the import branch' );
for my $sub (qw/decode_jks jks_list jks_extract_key jks_inventory jks_list_request/)
{
    my ($body) = $src =~ /\nsub \Q$sub\E\b(.*?)\n\}/s;
    ok( defined $body && $body !~ /_jks_parse\(/, "$sub does not use the reader that opens several keys" );
}

done_testing();
