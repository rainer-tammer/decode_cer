#
# t/27-pfx-components.t - pfx_components() must call
# Crypt::OpenSSL::PKCS12->new_from_string with ONLY the DER (the password goes
# to the accessors). Passing the password there makes the real XS croak, so the
# function returned undef and the conversion panel never appeared for a PFX.
# A mock that croaks on the wrong arg count stands in for the XS module.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

our $HAVE_PKCS12 = 1;
our @NFS_ARGS;
{
    package Crypt::OpenSSL::PKCS12;
    sub new_from_string {
        my $class = shift;
        @main::NFS_ARGS = @_;
        die "Usage: Crypt::OpenSSL::PKCS12::new_from_string(class, str)\n"
            if @_ != 1;                         # the real XS takes exactly one arg
        bless {}, $class;
    }
    sub certificate    { 'LEAFPEM' }
    sub ca_certificate { '' }
    sub private_key    { 'KEYPEM' }
}

require "$FindBin::Bin/testlib.pl";
main::load_decls( main::exec_decls() );
main::load_decls( main::kdf_decls() );

no warnings 'redefine', 'once';
*main::load_pk                  = sub { (1) };
*main::key_traditional          = sub { 'KEYTRAD' };
*main::cert_cn_selfsigned       = sub { ( 'leaf.example', 0 ) };
*main::split_pem                = sub { () };
*main::cache_complete_components= sub { $_[0] };
use warnings 'redefine', 'once';

main::load_decls('sub pfx_components');

my $c = pfx_components( "DERBYTES", "secret" );

ok( defined $c && ref $c eq 'HASH', 'pfx_components returns components (no croak)' );
is( scalar @NFS_ARGS, 1,            'new_from_string called with exactly one arg (the DER)' );
is( $NFS_ARGS[0], 'DERBYTES',      'that one arg is the DER' );
is( $c->{key},  'KEYTRAD',         'private key carried into components' );
is( $c->{cert}, 'LEAFPEM',         'leaf certificate carried into components' );

# undef password must not break it (defaults to '')
{
    @NFS_ARGS = ();
    my $c2 = pfx_components( "DERBYTES", undef );
    ok( defined $c2 && $c2->{key} eq 'KEYTRAD', 'works with undef password' );
}

done_testing();
