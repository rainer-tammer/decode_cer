#!/usr/bin/env perl
#
# t/129-bundle-json.t - a download bundle is JSON text, not a Storable image.
#
# What a page offers for download (a key in several formats, a PDF report, SSH
# key files) waits on the server in a bundle file, encrypted with a key that
# only the token in the page yields. Up to 1.4.10 the content was a Storable
# image. Reading a Storable image can create Perl objects, so a file that
# reaches the reader from elsewhere could run code; an owner check kept such
# files out. Since 1.4.11 the content is JSON: every string is marked and
# Base64-coded ("b:" bytes, "u:" text with characters above 255), and reading
# it yields plain strings, hashes and arrays, whatever the file holds.
#
# A bundle written by an older release no longer reads: the download says
# "expired" and the page has to be produced again.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Digest::SHA ();
require "$FindBin::Bin/testlib.pl";

BEGIN { eval { require JSON::PP; 1 } or plan skip_all => 'JSON::PP not installed'; }

our $CONV_TMP        = File::Temp::tempdir( CLEANUP => 1 );
our $CONV_TMP_TTL    = 300;
our $CONV_BUNDLE_TTL = 600;
our $HAVE_JSON       = 1;
our $BUNDLE_JSON_WARNED;
chmod 0700, $CONV_TMP;
main::load_decls( 'sub conv_tmp_dir', 'sub conv_rand_token', 'sub _bundle_crypt',
                  'sub _bundle_pack', 'sub _bundle_unpack', 'sub conv_bundle_store', 'sub conv_bundle_load' );
my $src = main::tool_src();
sub bfile { return "$CONV_TMP/cvb_" . Digest::SHA::sha256_hex(shift) . '.dat' }
sub slurp { open my $r, '<:raw', shift or die $!; local $/; return scalar <$r> }
sub plain_only                      # no object anywhere in the structure
{
    my $v = shift;
    return 1 unless ref $v;
    return 0 unless ref $v eq 'HASH' || ref $v eq 'ARRAY';
    for my $c ( ref $v eq 'HASH' ? values %$v : @$v ) { return 0 unless plain_only($c); }
    return 1;
}

#--- 1. every kind of bundle the tool stores comes back as it went in ------------------------
my $allbytes = join '', map { chr } 0 .. 255;
my $wide     = "Z\x{fc}rich \x{2603} \x{1F512}";              # characters above 255
my $utf8     = "Z\xC3\xBCrich";                              # the same name as UTF-8 bytes
my %kinds = (
    'key conversion' => { key => "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                          cert => "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
                          inter => "inter-pem", root => '', cn => 'www.acme.com' },
    'PDF report'     => { pdf => "%PDF-1.4\n$allbytes\n%%EOF\n", pdf_name => 'report www.acme.com.pdf' },
    'SSH key files'  => { ssh => { ppk => "PuTTY-User-Key-File-3: ssh-ed25519\n", priv => "-----BEGIN OPENSSH PRIVATE KEY-----\n",
                                   pub => "ssh-ed25519 AAAA user\@host\n", base => 'id_ed25519' }, cn => 'user@host' },
    'SSH hand-off'   => { ssh_src => "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbg==\n", cn => '' },
    'all certificates' => { certs_pem => "-----BEGIN CERTIFICATE-----\nCCCC\n-----END CERTIFICATE-----\n" x 3, cn => $utf8 },
    'a name with characters above 255' => { cn => $wide, cert => 'x' },
);
for my $k ( sort keys %kinds )
{
    my $tok = conv_bundle_store( $kinds{$k} );
    like( $tok, qr/\A[a-f0-9]{32}\z/, "$k: stored" ) or next;
    my $got = conv_bundle_load($tok);
    # the five basic fields are always there, undef when the page had none
    is_deeply( $got, { ( map { $_ => undef } qw(key cert inter root cn) ), %{ $kinds{$k} } }, "$k: comes back unchanged" );
    ok( plain_only($got), "$k: plain strings, hashes and arrays only" );
    my $txt = _bundle_crypt( slurp( bfile($tok) ), $tok );
    like( $txt, qr/\A\{[\x20-\x7E]*\}\z/, "$k: behind the encryption the file is one line of ASCII JSON" );
    unlike( slurp( bfile($tok) ), qr/PRIVATE KEY|%PDF|CERTIFICATE/, "$k: nothing readable in the file itself" );
}
{
    my $got = conv_bundle_load( conv_bundle_store( { pdf => $allbytes } ) );
    is( length $got->{pdf}, 256, 'binary content keeps its length' );
    ok( !utf8::is_utf8( $got->{pdf} ), 'and is a byte string' );
    is( _bundle_unpack( _bundle_pack( { a => undef, b => '', c => [ 'x', undef, { d => 'y' } ] } ) )->{c}[2]{d}, 'y',
        'undef, the empty string and nested arrays survive as well' );
    is_deeply( _bundle_unpack( _bundle_pack( { a => undef, b => '' } ) ), { a => undef, b => '' }, 'undef stays undef, empty stays empty' );
}

#--- 2. what the writer refuses ---------------------------------------------------------------------
is( _bundle_pack( { key => sub { 1 } } ), undef, 'a code reference is not stored' );
is( _bundle_pack( { key => bless( {}, 'Some::Class' ) } ), undef, 'nor an object' );
is( _bundle_pack( { 'a b' => 'x' } ), undef, 'nor a key that is not a plain name' );
is( _bundle_pack( { a => { b => { c => { d => { e => { f => 'x' } } } } } } ), undef, 'nor a structure deeper than the tool ever builds' );
is( _bundle_pack('text'), undef, 'nor anything but a hash' );

#--- 3. what the reader refuses: everything the writer does not produce ---------------------------
my %bad = (
    'a number'                    => '{"key":123}',
    'true'                        => '{"key":true}',
    'false'                       => '{"key":false}',
    'a string without its mark'   => '{"key":"-----BEGIN PRIVATE KEY-----"}',
    'an unknown mark'             => '{"key":"x:QUFB"}',
    'a mark with text that is no Base64' => '{"key":"b:not base64!"}',
    'text marked "u:" that is not UTF-8' => '{"key":"u:/w=="}',
    'an array at the top'         => '["b:QUFB"]',
    'a bare string'               => '"b:QUFB"',
    'a key that is no plain name' => '{"a b":"b:QUFB"}',
    'nesting beyond four levels'  => '{"a":{"b":{"c":{"d":{"e":{"f":"b:QUFB"}}}}}}',
    'text that is not JSON'       => '{"key":"b:QUFB"',
    'the empty string'            => '',
    'leading white space'         => ' {"key":"b:QUFB"}',
);
is( _bundle_unpack( $bad{$_} ), undef, "refused: $_" ) for sort keys %bad;
is( _bundle_unpack(undef), undef, 'refused: undef' );
is_deeply( _bundle_unpack('{"key":"b:QUFB","n":null,"s":{"p":"u:w7w="}}'), { key => 'AAA', n => undef, s => { p => "\x{fc}" } },
           'accepted: exactly the writer\'s form' );

#--- 4. a bundle of an older release, and a manipulated one --------------------------------------
SKIP: {
    skip 'Storable not installed', 4 unless eval { require Storable; 1 };
    my $tok = conv_rand_token(16);
    my $old = Storable::nfreeze( { key => "-----BEGIN PRIVATE KEY-----\nOLD\n-----END PRIVATE KEY-----\n", cn => 'old' } );
    my $f   = bfile($tok);
    { open my $o, '>:raw', $f or die $!; print $o _bundle_crypt( $old, $tok ); close $o; chmod 0600, $f; }
    is( conv_bundle_load($tok), undef, 'a bundle in the Storable format of 1.4.10 and older is not read (the download says "expired")' );
    # an image that would create an object when thawed; the class counts
    # every object of it that ends, so a second one would show
    { package Evil::Class; our $ended = 0; sub DESTROY { $ended++ } }
    my $obj = do { my $o = bless( { x => 1 }, 'Evil::Class' ); Storable::nfreeze( { key => $o } ) };
    is( $Evil::Class::ended, 1, '(the object the image was made from is gone)' );
    { open my $o, '>:raw', $f or die $!; print $o _bundle_crypt( $obj, $tok ); close $o; }
    my $got = conv_bundle_load($tok);
    is( $got, undef, 'a Storable image with an object in it is not read either' );
    undef $got;
    is( $Evil::Class::ended, 1, 'and no object was created from it' );
}
{
    my $tok = conv_bundle_store( { key => 'KEY', cn => 'x' } );
    my $f   = bfile($tok);
    my $raw = slurp($f);
    substr( $raw, 3, 1 ) = chr( ord( substr( $raw, 3, 1 ) ) ^ 0x20 );      # one bit flipped in the file
    { open my $o, '>:raw', $f or die $!; print $o $raw; close $o; }
    my $got = conv_bundle_load($tok);
    ok( !defined $got || plain_only($got), 'a file changed on disk yields nothing or plain data, never an object' );
    my $other = conv_rand_token(16);
    rename $f, bfile($other) or die $!;
    is( conv_bundle_load($other), undef, 'a bundle renamed to another token does not decrypt to a bundle' );
}

#--- 5. without JSON::PP nothing is stored -----------------------------------------------------------
{
    local $HAVE_JSON = 0;
    local $BUNDLE_JSON_WARNED = 0;
    my @w;
    local $SIG{__WARN__} = sub { push @w, shift };
    my $before = () = glob "$CONV_TMP/cvb_*";
    is( conv_bundle_store( { key => 'KEY' } ), undef, 'JSON::PP missing: no bundle, no token (the page then offers no download)' );
    conv_bundle_store( { key => 'KEY' } );
    my $after = () = glob "$CONV_TMP/cvb_*";
    is( $after, $before, 'and no file' );
    is( scalar @w, 1, 'the error log gets one line for it, not one per request' );
    like( $w[0] // '', qr/JSON::PP is missing: no download can be prepared/, 'which names the missing module' );
}

#--- 6. the wiring -----------------------------------------------------------------------------------
{
    my ($store) = $src =~ /(sub conv_bundle_store\b.*?\n\}\n)/s;
    my ($load)  = $src =~ /(sub conv_bundle_load\b.*?\n\}\n)/s;
    unlike( $store . $load, qr/Storable/, 'neither the writer nor the reader of a bundle uses Storable' );
    like( $store, qr/my \$frozen = _bundle_pack\( \\%bundle \);/, 'the writer packs as JSON' );
    like( $load, qr/return unless \@st && \$st\[4\] == \$> && !\( \$st\[2\] & 0022 \);/, 'the owner and mode check of the file is still in place' );
    my @uses = $src =~ /^[^#\n]*\bStorable::(\w+)/mg;
    is_deeply( [ sort @uses ], [ 'retrieve', 'store_fd' ], 'Storable is left for the CRL serial index only (a cache the tool writes for itself)' );
}

done_testing;
