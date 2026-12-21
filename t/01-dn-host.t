#
# t/01-dn-host.t - DN normalisation (chain-link matching) and hostname <-> SAN/CN matching.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub _dnkey', 'sub host_matches' );

# ---- _dnkey: used to link issuer==subject in the chain diagram ------------
# Different code paths build DN strings with ", " or "," separators; the
# normalised key must be equal for the same DN and different for others.
is( _dnkey('C=GB, O=Sectigo Limited, CN=Root R46'),
    _dnkey('C=GB,O=Sectigo Limited,CN=Root R46'),
    '_dnkey: ", " and "," separators normalise equal' );

is( _dnkey('CN=Example'), _dnkey('cn=example'),
    '_dnkey: case-insensitive' );

is( _dnkey("  CN=A , O=B  "), _dnkey('CN=A,O=B'),
    '_dnkey: surrounding/space-around-separator whitespace ignored' );

isnt( _dnkey('CN=A,O=X'), _dnkey('CN=B,O=X'),
    '_dnkey: genuinely different DNs stay distinct' );

is( _dnkey(undef), '', '_dnkey: undef -> empty' );
is( _dnkey(''),    '', '_dnkey: empty -> empty' );

# ---- host_matches: RFC 6125 single-label wildcards ------------------------
my @san = ( '*.acme.com', 'acme.com', 'mail.example.net' );

ok(  host_matches( 'acme.com',      \@san ), 'exact apex matches' );
ok(  host_matches( 'www.acme.com',  \@san ), 'wildcard matches one label' );
ok(  host_matches( 'WWW.Acme.COM',  \@san ), 'match is case-insensitive' );
ok(  host_matches( 'mail.example.net',      \@san ), 'second SAN entry matches' );

ok( !host_matches( 'a.b.acme.com',  \@san ), 'wildcard does not span two labels' );
ok( !host_matches( 'acme.com.evil', \@san ), 'suffix trickery does not match' );
ok( !host_matches( 'example.net',           \@san ), 'bare parent of a host does not match' );
ok( !host_matches( 'nope.example.org',      \@san ), 'unrelated host does not match' );
ok( !host_matches( 'www.acme.com',  [] ),    'no SAN names -> no match' );

# trailing dot in a SAN entry is tolerated
ok( host_matches( 'acme.com', ['acme.com.'] ),
    'trailing dot in SAN entry still matches' );

done_testing();
