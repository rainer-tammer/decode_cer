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
}

done_testing();
