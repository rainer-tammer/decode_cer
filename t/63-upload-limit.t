#
# t/63-upload-limit.t - the upload-size helpers (label + hint) and the presence
# of the client-side size guard and the per-form hints in the source. The guard
# itself runs in the browser; here we assert the plumbing is wired.
#
use strict; use warnings;
use Test::More;
use FindBin ();

no warnings 'redefine', 'once';
*main::esc = sub { my $s = $_[0]; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s };
use warnings 'redefine', 'once';

our $MAX_POST;
require "$FindBin::Bin/testlib.pl";
main::load_decls( map { "sub $_" } qw/_upload_max_bytes _upload_max_label _upload_limit_hint/ );

#--- the label tracks $MAX_POST (integer MiB without a decimal, else one dp) ----
{
    local $MAX_POST = 4 * 1024 * 1024;
    is( main::_upload_max_bytes(), 4194304, 'byte limit is $MAX_POST' );
    is( main::_upload_max_label(), '4 MiB', 'a whole number of MiB has no decimal' );
}
{
    local $MAX_POST = int( 4.5 * 1024 * 1024 );
    is( main::_upload_max_label(), '4.5 MiB', 'a fractional MiB shows one decimal' );
}

#--- the hint shows the maximum and carries the (hidden) error container --------
{
    local $MAX_POST = 4 * 1024 * 1024;
    my $h = main::_upload_limit_hint();
    like( $h, qr/Maximum upload size: 4 MiB/, 'hint states the maximum size' );
    like( $h, qr/class="upload-size-error"/,  'hint includes the error container' );
    like( $h, qr/\bhidden\b/,                 'the error container starts hidden' );
    like( $h, qr/role="alert"/,               'the error container is an alert region' );
}

#--- a second group of file inputs in one form: hint with a note, no container --
{
    local $MAX_POST = 4 * 1024 * 1024;
    my $h = main::_upload_limit_hint('key, signature & signed file together');
    like( $h, qr/Maximum upload size: 4 MiB \(key, signature &amp; signed file together\)/, 'hint with a note, escaped' );
    unlike( $h, qr/upload-size-error/, 'the repeated hint has no second error container' );
}

#--- the client-side guard and the per-form hints are wired in the source -------
{
    local $/;
    open my $fh, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!;
    my $src = <$fh>;
    close $fh;

    like( $src, qr/addEventListener\('submit'.*e\.preventDefault\(\)/s,
          'a submit handler can block an oversize upload' );
    like( $src, qr/input\[type=file\]/,       'the guard inspects file inputs' );
    like( $src, qr/upload-size-error/,         'the guard targets the error container' );

    # every upload form prints the hint
    my $n = () = $src =~ /_upload_limit_hint\(\)/g;
    cmp_ok( $n, '>=', 4, 'the hint is emitted on all four upload forms (decode, pfx, jks, cms)' );

    # every form with a file input has the hint with the error container once;
    # a form with a second group of file inputs repeats the hint there, with a
    # note and directly after the first file input of that group
    my @forms = grep { /type="file"/ } $src =~ /(start_multipart_form\(.*?end_form)/sg;
    cmp_ok( scalar @forms, '>=', 8, 'found the upload forms (' . scalar(@forms) . ')' );
    for my $f (@forms)
    {
        my ($name) = $f =~ /type="file" name="(\w+)"/;
        my $plain = () = $f =~ /_upload_limit_hint\(\)/g;
        is( $plain, 1, "form with $name: the size hint with the error container, once" );
        like( $f, qr/type="file" name="$name"[^\n]*\n(?:[^\n]*\n){0,3}?\s*print _upload_limit_hint\(\);/, "form with $name: hint directly after the first file input" );
    }
    like( $src, qr/name="p_pgp_sigfile"[^\n]*\n\s*print _upload_limit_hint\('key, signature and signed file together'\);/,
          'OpenPGP form: "Verify a signature" states the size limit too' );
    like( $src, qr/name="p_sshcert_cafile"[^\n]*\n\s*print _upload_limit_hint\('certificate and CA key together'\);/,
          'SSH certificate form: the CA key input states the size limit too' );
}

done_testing();
