#!/usr/bin/perl
#
# t/153-nist-catalog.t - the NIST rules of the government ratings against the
# machine-readable catalog of the NIST transition timelines
# (reference-material/crypto-status.json).
#
# Checked here, for every year from 2026 to 2035:
#   - each TLS group and each TLS signature scheme of the catalog: the rule gives
#     the same status as the catalog,
#   - certificate keys, the hash of certificate signatures and the suites with
#     HMAC-SHA-1,
#   - the algorithms of SSH: the catalog has no SSH names, each name is assigned to
#     its record here,
#   - the dates _nist_key_status shows for a key,
#   - a hybrid with ML-KEM stays possible, and X25519 is still not in the catalog.
#
# To check a new edition of the catalog, name it in NIST_CATALOG and run this test:
#   NIST_CATALOG=/path/to/crypto-status.json prove t/153-nist-catalog.t
# A failing line names the algorithm, the status of the catalog and ours.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

plan skip_all => 'JSON::PP is not installed' unless eval { require JSON::PP; 1 };

my $file = $ENV{NIST_CATALOG} || "$FindBin::Bin/../reference-material/crypto-status.json";
open my $fh, '<:raw', $file or die "$file: $!";
my $json = do { local $/; <$fh> };
close $fh;
my $cat = JSON::PP->new->utf8->decode($json);
my %rec = map { $_->{id} => $_ } @{ $cat->{records} };
diag("NIST catalog $cat->{dataset}{version} from $file") if $ENV{NIST_CATALOG};

my $src = main::tool_src();
our ( @GOV_AGENCY, @GOV_SSH_AGENCY, $GOV_RULES, $GOV_SSH_RULES, %GOV_PARSED, $GOV_ASOF );
{
    my ($t) = $src =~ /^(\$GOV_ASOF = .*?^GOVSSH\n)/ms or die 'the rule tables were not found';
    $t =~ s/^our //mg;
    eval "$t; 1" or die $@;                          ## no critic
}
main::load_decls( map { "sub $_" } qw(_gov_rules _gov_rate _nist_key_status) );
my ($nist) = grep { $_->{id} eq 'nist' } @GOV_AGENCY;

like( $cat->{schema_version}, qr/^0\.3\./, 'the schema is the one this test was written for' );
is( $cat->{dataset}{build_mode}, 'published', 'the catalog is a published edition' );

#--- helpers ---------------------------------------------------------------------------------
# does the status entry $s cover the parameter values %$p? A parameter the entry does not
# name covers any value; a range is given with gte, gt, lte, lt.
my $covers = sub {
    my ( $s, $p ) = @_;
    for my $k ( keys %$p )
    {
        my $w = ( $s->{parameters} || {} )->{$k};
        next unless defined $w;
        my $v = $p->{$k};
        if ( ref $w eq 'HASH' )
        {
            return 0 if defined $w->{gte} && $v < $w->{gte} || defined $w->{gt} && $v <= $w->{gt}
                     || defined $w->{lte} && $v > $w->{lte} || defined $w->{lt} && $v >= $w->{lt};
        }
        else { return 0 unless grep { $_ eq $v } ref $w ? @$w : $w; }
    }
    return 1;
};
# the status of record $id for $use in a year: the one that holds on its last day
my $status = sub {
    my ( $id, $use, $p, $year ) = @_;
    my $r = $rec{$id} or return "no record $id";
    my @s = grep { my $s = $_; ( grep { $_ eq $use } @{ $s->{uses} } ) && $covers->( $s, $p || {} ) } @{ $r->{status} };
    return "no single status for $id" unless @s == 1;
    my $day = "$year-12-31";
    my ($ph) = grep { ( $_->{from} // '0' ) le $day && $day le ( $_->{until} // '9' ) } @{ $s[0]{timeline} };
    return $ph ? $ph->{status} : "no status for $id in $year";
};
my %level = ( acceptable => 'ok', deprecated => 'warn', disallowed => 'bad', 'legacy-use' => 'bad' );
my %rank  = ( pq => 0, ok => 1, warn => 2, bad => 3 );
# the level the catalog gives: the worst of the algorithm and, where there is one, its hash
my $want = sub {
    my ( $id, $use, $p, $with, $year ) = @_;
    my $st = $status->( $id, $use, $p, $year );
    my $l  = $level{$st} // return $st;
    $l = 'pq' if $l eq 'ok' && !$rec{$id}{quantum_vulnerable};
    for my $h ( @{ $with || [] } )
    {
        next unless $rec{$id}{quantum_vulnerable};       # the hash inside SLH-DSA is its own affair
        my $m = $level{ $status->( $h, 'sign', {}, $year ) } // return "no status for $h";
        $l = $m if $rank{$m} > $rank{$l};
    }
    return $l;
};
my @years = ( 2026 .. 2035 );
my $ours  = sub { my ( $kind, $v ) = @_; return join ' ', map { ( _gov_rate( $nist, $kind, $v, $_ ) )[0] } @years };
my $nists = sub { my (@a) = @_; return join ' ', map { $want->( @a, $_ ) } @years };

#--- 1. TLS groups and signature schemes, by their IANA names -----------------------------------
{
    my ( $n, @left ) = (0);
    for my $r ( @{ $cat->{records} } )
    {
        my $use = $r->{function} eq 'digital-signature' ? 'sign' : $r->{function} eq 'kem' ? 'key-establish' : 'ke-initiate';
        for my $i ( @{ $r->{identifiers}{iana} || [] } )
        {
            my $kind = { 'tls-supported-group' => 'group', 'tls-signature-scheme' => 'hsig' }->{ $i->{registry} } or next;
            my %p = %{ $i->{parameters} || {} };
            $p{modulus_bits} = 2048 if $r->{id} =~ /^rsassa/;    # the scheme does not fix a size
            my $o = $ours->( $kind, $i->{name} );
            if ( $o !~ /[^none ]/ ) { push @left, $i->{name}; next; }
            is( $o, $nists->( $r->{id}, $use, \%p, $i->{with} ), "$i->{name}: as in the catalog" );
            $n++;
        }
    }
    cmp_ok( $n, '>=', 35, "... $n names compared" );
    # curves that TLS 1.3 does not have: a server cannot offer them in the test for groups
    is_deeply( [ grep { !/^(?:secp(?:192|224)r1|sect\d+[kr]\d)$/ } @left ], [], '... and a rule for each that TLS 1.3 knows' );
}

#--- 2. certificate keys and signatures ------------------------------------------------------------
is( $ours->( 'key', $_->[0] ), $nists->( $_->[1], 'sign', $_->[2], [] ), "key $_->[0]: as in the catalog" )
    for [ 'RSA-2048', 'rsassa-pss', { modulus_bits => 2048 } ], [ 'RSA-4096', 'rsassa-pkcs1-v1_5', { modulus_bits => 4096 } ], [ 'RSA-1024', 'rsassa-pkcs1-v1_5', { modulus_bits => 1024 } ],
        [ 'DSA-3072', 'dsa', {} ], [ 'EC-secp256r1', 'ecdsa', { curve => 'P-256' } ], [ 'EC-secp384r1', 'ecdsa', { curve => 'P-384' } ],
        [ 'Ed25519', 'eddsa', { curve => 'edwards25519' } ], [ 'Ed448', 'eddsa', { curve => 'edwards448' } ],
        [ 'ML-DSA-65', 'ml-dsa', { parameter_set => 'ML-DSA-65' } ], [ 'SLH-DSA-SHA2-128s', 'slh-dsa', { parameter_set => 'SLH-DSA-SHA2-128s' } ];
# P-521: SP 800-52 names P-256 and P-384 only, so it is never better than "warn"
( my $p521 = $nists->( 'ecdsa', 'sign', { curve => 'P-521' }, [] ) ) =~ s/ok/warn/g;
is( $ours->( 'key', 'EC-secp521r1' ), $p521, 'key EC-secp521r1: the end as in the catalog' );

for my $h ( [ 'SHA-1', 'sha-1' ], [ 'SHA-224', 'sha-224' ], [ 'SHA-256', 'sha-256' ], [ 'SHA-384', 'sha-384' ], [ 'SHA-512', 'sha-512' ] )
{
    my $w = join ' ', map { $level{ $status->( $h->[1], 'sign', {}, $_ ) } // '?' } @years;
    is( $ours->( 'csig', "$_-$h->[0]" ), $w, "signature $_ with $h->[0]: the hash as in the catalog" ) for qw(RSA-PKCS1 ECDSA);
}
is( $ours->( 'suite', 'ECDHE-RSA-AES128-SHA' ), join( ' ', map { $level{ $status->( 'hmac', 'mac-generate', { hash => 'SHA-1', key_strength => 128 }, $_ ) } // '?' } @years ),
    'a suite with HMAC-SHA-1: as in the catalog' );
is( $status->( 'tdea', 'encrypt', {}, 2027 ) . ' ' . $ours->( 'suite', 'ECDHE-RSA-DES-CBC3-SHA' ), 'disallowed' . ' bad' x @years, '3DES: disallowed in both' );

#--- 2b. SSH: name => record, use, parameters, hashes used for signing or for the exchange ------------------
{
    my ($ssh) = grep { $_->{id} eq 'nist' } @GOV_SSH_AGENCY;
    my $our = sub { my ( $kind, $v ) = @_; return join ' ', map { ( _gov_rate( $ssh, $kind, $v, $_ ) )[0] } @years };
    my %dh = map { $_->[0] => { p_bits => $_->[1], domain_parameters => 'safe-prime' } } [ 1, 1024 ], [ 14, 2048 ], [ 15, 3072 ], [ 16, 4096 ], [ 17, 6144 ], [ 18, 8192 ];
    for my $c (
        [ 'skex', 'ecdh-sha2-nistp256', 'ecdh', 'ke-initiate', { curve => 'P-256' } ], [ 'skex', 'ecdh-sha2-nistp384', 'ecdh', 'ke-initiate', { curve => 'P-384' } ], [ 'skex', 'ecdh-sha2-nistp521', 'ecdh', 'ke-initiate', { curve => 'P-521' } ],
        ( map { [ 'skex', "diffie-hellman-group$_->[0]-$_->[1]", 'ffdh', 'ke-initiate', $dh{ $_->[0] } ] } [ 1, 'sha1' ], [ 14, 'sha256' ], [ 15, 'sha512' ], [ 16, 'sha512' ], [ 17, 'sha512' ], [ 18, 'sha512' ] ),
        ( map { [ 'skex', $_, 'ml-kem', 'key-establish', {} ] } qw(mlkem768x25519-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384 mlkem1024-sha384) ),
        [ 'skex', 'curve25519-sha256', 'ecc-ka-nonconforming', 'ke-initiate', {} ], [ 'skex', 'curve448-sha512', 'ecc-ka-nonconforming', 'ke-initiate', {} ],
        [ 'skex', 'diffie-hellman-group-exchange-sha256 (4096 bits)', 'ffc-ka-nonconforming', 'ke-initiate', {} ],
        [ 'skey', 'ecdsa-sha2-nistp256', 'ecdsa', 'sign', { curve => 'P-256' }, ['sha-256'] ], [ 'skey', 'ecdsa-sha2-nistp384', 'ecdsa', 'sign', { curve => 'P-384' }, ['sha-384'] ], [ 'skey', 'ecdsa-sha2-nistp521', 'ecdsa', 'sign', { curve => 'P-521' }, ['sha-512'] ],
        [ 'skey', 'ssh-ed25519', 'eddsa', 'sign', { curve => 'edwards25519' } ], [ 'skey', 'ssh-ed448', 'eddsa', 'sign', { curve => 'edwards448' } ],
        [ 'skey', 'rsa-sha2-256 (2048 bits)', 'rsassa-pkcs1-v1_5', 'sign', { modulus_bits => 2048 }, ['sha-256'] ], [ 'skey', 'rsa-sha2-512 (4096 bits)', 'rsassa-pkcs1-v1_5', 'sign', { modulus_bits => 4096 }, ['sha-512'] ],
        [ 'skey', 'rsa-sha2-512 (1024 bits)', 'rsassa-pkcs1-v1_5', 'sign', { modulus_bits => 1024 }, ['sha-512'] ], [ 'skey', 'ssh-rsa (4096 bits)', 'rsassa-pkcs1-v1_5', 'sign', { modulus_bits => 4096 }, ['sha-1'] ],
        [ 'skey', 'ssh-dss', 'dsa', 'sign', {}, ['sha-1'] ], ( map { [ 'skey', "ssh-mldsa-$_", 'ml-dsa', 'sign', { parameter_set => "ML-DSA-$_" } ] } 44, 65, 87 ),
      )
    {
        my ( $kind, $name, @a ) = @$c;
        is( $our->( $kind, $name ), $nists->( @a, @a < 4 ? [] : () ), "SSH, $name: as in the catalog" );
    }
    # encryption and MAC: acceptable is "ok" here, nothing in them is about quantum computers
    for my $c ( [ 'senc', 'aes256-ctr', 'ctr', 'encrypt', { block_cipher => 'AES' } ], [ 'senc', 'aes128-cbc', 'cbc', 'encrypt', { block_cipher => 'AES' } ], [ 'senc', 'aes256-gcm@openssh.com', 'gcm', 'encrypt', {} ],
        [ 'senc', '3des-cbc', 'cbc', 'encrypt', { block_cipher => 'TDEA' } ], [ 'senc', '3des-ctr', 'ctr', 'encrypt', { block_cipher => 'TDEA' } ],
        [ 'smac', 'hmac-sha2-256', 'hmac', 'mac-generate', { hash => 'SHA-256', key_strength => 256 } ], [ 'smac', 'hmac-sha2-512-etm@openssh.com', 'hmac', 'mac-generate', { hash => 'SHA-512', key_strength => 256 } ],
        [ 'smac', 'hmac-sha1', 'hmac', 'mac-generate', { hash => 'SHA-1', key_strength => 160 } ] )
    {
        my ( $kind, $name, $id, $use, $p ) = @$c;
        is( $our->( $kind, $name ), join( ' ', map { $level{ $status->( $id, $use, $p, $_ ) } // '?' } @years ), "SSH, $name: as in the catalog" );
    }
    # SHA-1 in the key exchange is no signature
    is( $our->( 'skex', 'diffie-hellman-group14-sha1' ), join( ' ', map { $level{ $status->( 'sha-1', 'apply', {}, $_ ) } // '?' } @years ), 'SSH, diffie-hellman-group14-sha1: as SHA-1 in the catalog' );
    unlike( $json, qr/ChaCha|UMAC|sntrup/i, 'the catalog still names neither ChaCha20 nor UMAC nor sntrup' );
    is( $our->( $_->[0], $_->[1] ), join( ' ', ('bad') x @years ), "... so $_->[1] is not approved" ) for [ 'senc', 'chacha20-poly1305@openssh.com' ], [ 'smac', 'umac-128-etm@openssh.com' ], [ 'skex', 'sntrup761x25519-sha512@openssh.com' ];
    unlike( $json, qr/\bSSH\b/, 'the catalog still has no SSH names of its own' );
}

#--- 3. the dates shown for a key --------------------------------------------------------------------
for my $k ( [ 'rsa', 2048, '', 'rsassa-pss', { modulus_bits => 2048 } ], [ 'ec', 256, 'P-256', 'ecdsa', { curve => 'P-256' } ], [ 'ec', 384, 'P-384', 'ecdsa', { curve => 'P-384' } ],
            [ 'ed25519', 256, '', 'eddsa', { curve => 'edwards25519' } ], [ 'ed448', 448, '', 'eddsa', { curve => 'edwards448' } ] )
{
    my ( $type, $bits, $curve, $id, $p ) = @$k;
    my ( $state, undef, $long ) = _nist_key_status( $type, $bits, $curve, 2027 );
    is( $state, $status->( $id, 'sign', $p, 2027 ), "_nist_key_status, $type $bits: the state of 2027" );
    # the state follows the year: every year of the catalog, and the one after its last date
    is( join( ' ', map { ( _nist_key_status( $type, $bits, $curve, $_ ) )[0] } 2027 .. 2034 ), join( ' ', map { $status->( $id, 'sign', $p, $_ ) } 2027 .. 2034 ),
        "... and of every year to 2034, as in the catalog" );
    my ($s) = grep { ( grep { $_ eq 'sign' } @{ $_->{uses} } ) && $covers->( $_, $p ) } @{ $rec{$id}{status} };
    my @to = map { substr $_->{until}, 0, 4 } grep { $_->{until} } @{ $s->{timeline} };
    my $last = pop @to;
    ok( $long =~ /disallowed (?:after $last|from @{[ $last + 1 ]})/, "... disallowed after $last" );
    ok( $long =~ /acceptable through $_\b/, "... acceptable through $_" ) for @to;
}

#--- 4. hybrids, and what the catalog does not name -----------------------------------------------------
{
    my @c = map { @{ $_->{conditions} || [] } } grep { $covers->( $_, { curve => 'P-256' } ) && $_->{uses}[0] eq 'ke-initiate' } @{ $rec{ecdh}{status} };
    ok( ( grep { $_->{text} =~ /hybrid/ && $_->{text} =~ /ML-KEM/ } @c ), 'a disallowed curve may still be one part of a hybrid with ML-KEM' );
    is( $ours->( 'group', $_ ), join( ' ', ('pq') x @years ), "... $_ has no end date" ) for qw(SecP256r1MLKEM768 X25519MLKEM768 SecP384r1MLKEM1024);
    unlike( $json, qr/X25519|X448/, 'the catalog still names neither X25519 nor X448' );
    is( $status->( 'ecc-ka-nonconforming', 'ke-initiate', {}, 2027 ), 'disallowed', '... and disallows key agreement outside SP 800-56A' );
    is( $ours->( 'group', $_ ), join( ' ', ('bad') x @years ), "... so $_ alone fails" ) for qw(X25519 X448);
}
done_testing();
