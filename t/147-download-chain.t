#!/usr/bin/env perl
#
# t/147-download-chain.t - the chain in the downloads (PFX, keystore, PEM and
# PKCS#7) is the chain of the input; the CA cache only fills a gap.
#
# A PFX with leaf, intermediate, cross-certificate and old root lost the last two
# when the cache held the self-signed twin of the cross-certificate: the chain
# was built anew instead of being completed. Whoever wants the other chain
# decodes the key and the leaf alone; the cache then completes it.
#
#        leaf <- int <- cross (key of root, issued by legacy) <- legacy
#                  \<- root (self-signed)
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
my $o   = find_openssl();
plan skip_all => 'openssl not found' unless $o;
plan skip_all => 'Crypt::X509 or CryptX not installed' unless eval { require Crypt::X509; require Crypt::PK::RSA; require MIME::Base64; require Digest::SHA; 1 };

my $d     = File::Temp::tempdir( CLEANUP => 1 );
my $quiet = sub { my @c = @_; my $pid = fork(); die "fork: $!" unless defined $pid;
                  if ( !$pid ) { open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null'; exec @c; exit 127 }
                  waitpid $pid, 0; return $? == 0 };
my $put   = sub { my ( $n, $t ) = @_; open my $f, '>', "$d/$n" or die; print $f $t; close $f };
my %cn    = ( root => 'Acme Root', legacy => 'Acme Legacy Root', int => 'Acme Issuing CA', leaf => 'www.acme.com', stray => 'Acme Other Root' );
$put->( "$_.cnf", "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=$cn{$_}\n"
                . "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" ) for keys %cn;
$put->( 'ca.ext',   "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n" );
$put->( 'leaf.ext', "basicConstraints=critical,CA:FALSE\nauthorityKeyIdentifier=keyid\n" );
my $ok = 1;
$ok &&= $quiet->( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$d/$_.key", '-out', "$d/$_.crt", '-days', '3', '-config', "$d/$_.cnf", '-sha256' )
    for qw(root legacy stray);
my $sign = sub { my ( $n, $key, $cnf, $ca, $ext ) = @_;
    return $quiet->( $o, 'req', '-new', '-key', "$d/$key.key", '-out', "$d/$n.csr", '-config', "$d/$cnf.cnf" )
        && $quiet->( $o, 'x509', '-req', '-in', "$d/$n.csr", '-CA', "$d/$ca.crt", '-CAkey', "$d/$ca.key", '-CAcreateserial', '-out', "$d/$n.crt",
                     '-days', '2', '-sha256', '-extfile', "$d/$ext.ext" ) };
$ok &&= $quiet->( $o, 'genrsa', '-out', "$d/$_.key", '2048' ) for qw(int leaf);
$ok &&= $sign->( 'int', 'int', 'int', 'root', 'ca' ) && $sign->( 'leaf', 'leaf', 'leaf', 'int', 'leaf' ) && $sign->( 'cross', 'root', 'root', 'legacy', 'ca' );
plan skip_all => 'openssl could not make the test certificates' unless $ok;

my %pem = map { my $n = $_; $n => do { local $/; open my $f, '<', "$d/$n.crt" or die; my ($p) = <$f> =~ /(-----BEGIN CERT.*?-----END CERTIFICATE-----)/s; "$p\n" } }
          qw(root legacy int leaf cross stray);
my %der = map { $_ => do { ( my $b = $pem{$_} ) =~ s/-----[^\n]*-----//g; MIME::Base64::decode_base64($b) } } keys %pem;

our ( $HAVE_PK, $CA_CACHE, %REQ_SUBJ_SKI, %CERT_SIGNED_MEMO, %CERT_SIG_WHY, @CACHE ) = ( 1, '/cache' );
main::load_decls( '%SIGALG', map { "sub $_" } qw(cache_complete_components _download_chain find_issuer_candidates find_issuer_der resolve_chain
    _issuer_reaches_anchor ca_enabled _cert_subj_ski _self_signed _fp _dnkey _cn_of_der cert_der_from_pem cert_pem_from_der) );
{
    no warnings qw(redefine once);
    *main::ca_cache_list       = sub { [ map { { der => $_ } } @CACHE ] };
    *main::customer_trust_ders = sub { [] };
    *main::ca_bundle_fps       = sub { {} };
    *main::cert_is_ca          = sub { $_[0] ne $der{leaf} };
    # who signed whom, by construction (the signature check has its own tests)
    my %by = map { $_ => 1 } "$der{leaf}|$der{int}", "$der{int}|$der{root}", "$der{int}|$der{cross}", "$der{cross}|$der{legacy}";
    *main::cert_signed_by      = sub { $by{"$_[0]|$_[1]"} ? 1 : 0 };
}
my %name = map { _fp( $der{$_} ) => $_ } keys %der;
sub names { join ' ', map { defined $_ ? $name{ _fp( cert_der_from_pem($_) ) } // '?' : '-' } @_ }
# run( [ supplied besides the leaf ], [ cache ] ) -> the component set
sub run
{
    my ( $in, $cache ) = @_;
    @CACHE = map { $der{$_} } @$cache;
    %REQ_SUBJ_SKI = ();
    my ( @inter, @roots );
    for (@$in) { if (/^(?:root|legacy|stray)$/) { push @roots, $pem{$_} } else { push @inter, $pem{$_} } }
    return cache_complete_components( { key => 'k', cert => $pem{leaf}, inter => \@inter, root => $roots[-1], roots => \@roots, cn => 'x' } );
}

{
    my $c = run( [qw(int cross legacy)], [qw(root int)] );
    is( names( @{ $c->{inter} } ), 'int cross', 'complete chain with a cross-certificate, its self-signed twin in the cache: the intermediates of the input' );
    is( names( $c->{root} ), 'legacy', '... and its root' );
    is( $c->{from_cache}, 0, '... nothing comes from the cache' );
    is_deeply( $c->{left_out}, [], '... nothing is left out' );
    is( $c->{other_root}, 'Acme Root', '... and the page can name the other chain' );
}
{
    my $c = run( [qw(legacy cross int)], [] );
    is( names( @{ $c->{inter} }, $c->{root} ), 'int cross legacy', 'the input in reverse order: put into chain order' );
    is( $c->{other_root}, undef, '... an empty cache has no other chain' );
}
{
    my $c = run( [], [qw(int root legacy cross)] );
    is( names( @{ $c->{inter} }, $c->{root} ), 'int root', 'the leaf alone: completed from the cache, up to the self-signed root' );
    is( $c->{from_cache}, 1, '... marked as such' );
    is( $c->{other_root}, undef, '... that is the chain of the cache, there is no other' );
}
{
    my $c = run( [qw(int cross)], [qw(root legacy)] );
    is( names( @{ $c->{inter} }, $c->{root} ), 'int cross legacy', 'the root is missing: the cache fills it, the cross-certificate stays' );
    is( $c->{from_cache}, 1, '... marked as such' );
}
{
    my $c = run( [qw(cross legacy)], [qw(int root)] );
    is( names( @{ $c->{inter} }, $c->{root} ), 'int cross legacy', 'the intermediate is missing: filled, then the chain of the input goes on' );
}
{
    my $c = run( [qw(int cross)], [qw(root int)] );
    is( names( @{ $c->{inter} } ), 'int cross', 'the issuer of the cross-certificate is not known: the chain of the input stays' );
    is( $c->{root}, undef, '... without a root (the twin would not fit above it)' );
    is( $c->{other_root}, 'Acme Root', '... and the page names the chain of the cache' );
    $c = run( [qw(int cross)], [qw(root)] );
    is( $c->{other_root}, undef, '... not when the leaf alone could not be completed (the cache lacks the intermediate)' );
}
{
    my $c = run( [qw(int root cross legacy)], [] );
    is( names( @{ $c->{inter} }, $c->{root} ), 'int root', 'both ways in the input: the self-signed root, a chain has one line only' );
    is_deeply( $c->{left_out}, [ 'Acme Root', 'Acme Legacy Root' ], '... the others are named' );
}
{
    my $c = run( [qw(int root stray)], [] );
    is( names( @{ $c->{inter} }, $c->{root} ), 'int root', 'an unrelated root in the input does not take the place of the real one' );
    is_deeply( $c->{left_out}, ['Acme Other Root'], '... it is named' );
}
{
    my $c = run( [qw(stray)], [] );
    is( names( $c->{root} ), 'stray', 'no issuer known at all: the input is not touched' );
    local $CA_CACHE = '';
    $c = run( [qw(int cross legacy)], [qw(root)] );
    is( names( @{ $c->{inter} }, $c->{root} ), 'int cross legacy', 'without a CA cache: the input as it is' );
}

#--- the builders and the panel ------------------------------------------------------
is( scalar( () = $src =~ /cache_complete_components\( \{ key => \$key_trad, cert => \$leaf, inter => \\\@inter, root => \$root, roots => \\\@roots, cn => \$cn \} \)/g ), 2,
    'both builders (PFX, PEM / keystore) hand over every self-signed certificate' );
my ($panel) = $src =~ /^(sub conversion_panel\b.*?^\})/ms;
like( $panel, qr/The downloads keep the chain of the input/, 'the panel says whose chain it is when there is another one' );
like( $panel, qr/download the private key and the certificate and decode only these two/, '... and how to get the other' );
like( $panel, qr/Not in the downloads, because not part of the chain of this certificate/, 'and it names what is left out' );
done_testing();
