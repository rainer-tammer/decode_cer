#
# t/jks-fixtures.pl - the reference keystores of the test suite.
#
# decode_cer reads and writes Java keystores (JKS / JCEKS) itself and starts
# no Java, and its tests start none either. Java is the reference all the
# same, as data: keystores that Java's own keytool wrote are kept in
# t/data/jks/<set>.fix, one set per Java (openjdk21, ibm8, ...). A set is
# written by tools/gen_reference_keystore.pl, the only part of the package
# that needs Java; it is run by hand on a host that has one.
#
# A set is a text file: comment lines, then for each keystore a line
# "== name" followed by its Base64 lines. What the stores hold and under
# which passwords is described in tools/gen_reference_keystore.pl:
#   kt_rsa.jks kt_rsa.jceks kt_ec.jks kt_ec.jceks kt_dsa.jks kt_dsa.jceks
#       one key entry "mykey", store password storepw, key password keypw1
#   kt_two.jks    serverkey (keypw1), otherkey (keypw2), trustca (certificate)
#   kt_sec.jceks  aeskey and mackey (secret keys), eckey (keypw1), ca
#   kt_uml.jks    non-ASCII store and key password: uml_store(), uml_key()
# A set need not hold every store (a Java may be unable to write one); the
# tests take what is there.
#
use strict;
use warnings;
use FindBin ();
require MIME::Base64;

my %SET;        # set name => { info => "...", store => { name => Base64 } }
{
    for my $file ( sort glob("$FindBin::Bin/data/jks/*.fix") )
    {
        ( my $set = $file ) =~ s{.*/}{};
        $set =~ s/\.fix\z//;
        open my $f, '<', $file or die "$file: $!\n";
        my $cur;
        while ( my $l = <$f> )
        {
            $l =~ s/\r?\n\z//;
            if    ( $l =~ /\A# Java: (.*)\z/ )   { $SET{$set}{info} = $1; }
            elsif ( $l =~ /\A#/ || $l eq '' )    { next; }
            elsif ( $l =~ /\A== (\S+)\z/ )       { $cur = $1; $SET{$set}{store}{$cur} = ''; }
            elsif ( defined $cur )               { $SET{$set}{store}{$cur} .= $l; }
        }
        close $f;
    }
}

# The names of the sets, in alphabetical order.
sub jks_fixture_sets { return sort keys %SET }

# What a set says about the Java that wrote it.
sub jks_fixture_info { my $set = shift; return ( $SET{$set} && $SET{$set}{info} ) || 'unknown Java' }

# The bytes of one keystore of a set, or undef when the set does not hold it.
# Without a set name: from the first set that holds it.
sub jks_fixture
{
    my ( $name, $set ) = @_;
    for my $s ( defined $set ? ($set) : jks_fixture_sets() )
    {
        my $b64 = $SET{$s} && $SET{$s}{store}{$name};
        return MIME::Base64::decode_base64($b64) if defined $b64 && length $b64;
    }
    return undef;
}

# The passwords of kt_uml.jks as the browser sends them (UTF-8 octets):
# "pässwörd" + U+1F511, and "schlüßel€1".
sub uml_store { return "p\xC3\xA4ssw\xC3\xB6rd\xF0\x9F\x94\x91" }
sub uml_key   { return "schl\xC3\xBC\xC3\x9Fel\xE2\x82\xAC1" }

1;
