#
# t/82-sct-issuer-source.t - SCT/CRL issuer resolution must use THIS submission's certificates, not only the
# persistent CA cache. A precert SCT needs the issuer's key (issuer_key_hash); if
# the issuer lookup passes an empty $known it can only find the issuer in the CA
# cache, which is cold on a fresh container and is written only on a same-origin
# POST ($REQ_WRITE_OK). A pasted/uploaded chain must resolve regardless, so the
# per-request submission set @REQ_CERT_DERS is passed as the issuer candidates.
#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin;

my $src = do {
    my $f = "$FindBin::Bin/../decode_cer.mpl";
    open my $h, '<', $f or die "open $f: $!";
    local $/; <$h>;
};

# 1. request-scoped submission set exists and is reset per request
like( $src, qr/our\s+\@REQ_CERT_DERS;/,
      '@REQ_CERT_DERS is declared request-scoped' );
like( $src, qr/\@REQ_CERT_DERS\s*=\s*\(\);/,
      '@REQ_CERT_DERS is reset at the start of each request' );

# 2. the SCT issuer lookup uses the submission set, never an empty list
like( $src, qr/find_issuer_der\(\s*\$der,\s*\\\@REQ_CERT_DERS\s*\)\s*:\s*undef/,
      'the SCT issuer lookup passes \@REQ_CERT_DERS' );

# 3. the CRL issuer lookup uses the submission set too
like( $src, qr/\$crl_issuer\s*=\s*find_issuer_der\(\s*\$der,\s*\\\@REQ_CERT_DERS\s*\)/,
      'the CRL issuer lookup passes \@REQ_CERT_DERS' );

# 4. neither check still uses the old empty-known form
unlike( $src, qr/find_issuer_der\(\s*\$der,\s*\[\]\s*\)/,
        'no issuer lookup is left with an empty $known' );

# 5. every submission path populates the set before decoding (paste, online
#    check, PFX, JKS) - at least four push sites
my $pushes = () = $src =~ /push\s+\@REQ_CERT_DERS/g;
cmp_ok( $pushes, '>=', 4,
        "every submission path fills \@REQ_CERT_DERS (found $pushes push sites)" );

# 6. find_issuer_candidates still unions $known with the CA cache + customer roots,
#    so the submission set is ADDITIVE to the cache, not a replacement
like( $src, qr/sub find_issuer_candidates\b[\s\S]{0,600}\@\$known[\s\S]{0,200}ca_cache_list\(\)/,
      'find_issuer_candidates unions the submission set with the CA cache' );

done_testing();
