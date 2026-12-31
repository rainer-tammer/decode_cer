#
# t/49-security-stage4.t - Stage 4: F6 (CA-cache poisoning / CSRF), F7 (Storable thaw of planted data)
# and L5 (keystore handling is HTTPS-only).
#
use strict;
use warnings;
use Test::More;
use FindBin;
require "$FindBin::Bin/testlib.pl";

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- F6: state-writing actions are gated behind a same-origin POST --------------
like( $src, qr/our \$REQ_WRITE_OK\s*=\s*0;/,
      'REQ_WRITE_OK starts closed each request' );
like( $src, qr/\$REQ_WRITE_OK = _same_origin_post\(\$query\);/,
      'REQ_WRITE_OK is set from the request origin' );
like( $src, qr/sub ca_cache_harvest\b[\s\S]{0,320}?return unless \$REQ_WRITE_OK;/,
      'ca_cache_harvest refuses to write unless the request is same-origin' );

# functional: _same_origin_post classifies method + origin headers
main::load_decls('sub _same_origin_post');
{
  # keep the ENV fallbacks from leaking into the object-driven cases
  local %ENV = %ENV;
  delete @ENV{qw/REQUEST_METHOD HTTP_SEC_FETCH_SITE HTTP_ORIGIN HTTP_HOST HTTP_REFERER/};

  is( _same_origin_post( FakeQ->new( method => 'GET' ) ), 0,
      'a GET never gets write access' );
  is( _same_origin_post(
        FakeQ->new( method => 'POST', 'Sec-Fetch-Site' => 'same-origin' ) ), 1,
      'a same-origin POST is accepted' );
  is( _same_origin_post(
        FakeQ->new( method => 'POST', 'Sec-Fetch-Site' => 'cross-site' ) ), 0,
      'a cross-site POST is rejected' );
  is( _same_origin_post(
        FakeQ->new( method => 'POST', 'Sec-Fetch-Site' => 'same-site' ) ), 0,
      'a same-site POST (sibling subdomain) is now rejected (F6)' );
  is( _same_origin_post( FakeQ->new(
        method => 'POST', Origin => 'https://evil.example', Host => 'tools.local' ) ), 0,
      'a POST whose Origin host != Host is rejected' );
  is( _same_origin_post( FakeQ->new(
        method => 'POST', Origin => 'https://tools.local', Host => 'tools.local' ) ), 1,
      'a POST whose Origin host == Host is accepted' );
  # a POST with none of the three headers: nothing vouches for its origin
  our $ALLOW_HEADERLESS_POST;
  like( $src, qr/^our \$ALLOW_HEADERLESS_POST = 0;/m, 'ALLOW_HEADERLESS_POST is off by default' );
  like( $src, qr/^\s*ALLOW_HEADERLESS_POST\s*=>\s*'b',/m, 'ALLOW_HEADERLESS_POST is a config key (boolean)' );
  {
    local $ALLOW_HEADERLESS_POST = 0;
    is( _same_origin_post( FakeQ->new( method => 'POST' ) ), 0,
        'a header-less POST (a script) is not same-origin by default' );
    is( _same_origin_post( FakeQ->new( method => 'POST', Host => 'tools.local' ) ), 0,
        '... a Host header alone does not change that' );
    is( _same_origin_post( FakeQ->new( method => 'POST', Origin => 'https://tools.local', Host => 'tools.local' ) ), 1,
        '... the same script with an Origin header for this host is accepted' );
    local $ALLOW_HEADERLESS_POST = 1;
    is( _same_origin_post( FakeQ->new( method => 'POST' ) ), 1,
        'ALLOW_HEADERLESS_POST = 1: a header-less POST is accepted' );
    is( _same_origin_post( FakeQ->new( method => 'GET' ) ), 0,
        '... a GET still is not' );
    is( _same_origin_post( FakeQ->new( method => 'POST', Origin => 'https://evil.example', Host => 'tools.local' ) ), 0,
        '... and a POST that names a foreign origin is still rejected' );
  }
  # an older browser sends no Origin with a form POST, but it does send Referer
  is( _same_origin_post( FakeQ->new(
        method => 'POST', Referer => 'https://evil.example/page', Host => 'tools.local' ) ), 0,
      'a POST with only a foreign Referer is rejected' );
  is( _same_origin_post( FakeQ->new(
        method => 'POST', Referer => 'https://tools.local/cgi-bin/decode_cer.mpl?tool=online', Host => 'tools.local' ) ), 1,
      'a POST with only a same-host Referer is accepted' );
  is( _same_origin_post( FakeQ->new(
        method => 'POST', Referer => 'https://tools.local.evil.example/', Host => 'tools.local' ) ), 0,
      'a look-alike Referer host is rejected' );
  is( _same_origin_post( FakeQ->new(
        method => 'POST', Origin => 'https://tools.local', Referer => 'https://evil.example/', Host => 'tools.local' ) ), 1,
      'Origin decides when both are present' );
  is( _same_origin_post( FakeQ->new(
        method => 'POST', Origin => 'null', Referer => 'https://tools.local/', Host => 'tools.local' ) ), 0,
      'Origin "null" is rejected whatever Referer says' );
}

#--- F7: temp dir and bundle are used only when we own them, not group/world --
like( $src, qr/: \$st\[4\] != \$>\s+\? 'it does not belong to the web server user'\s+: \( \$st\[2\] & 0022 \) \? 'it is group- or world-writable'/,
      'conv_tmp_dir falls back when the dir is foreign-owned or writable (run in t/122-conv-tmp-fallback.t)' );
like( $src, qr/return unless \@st && \$st\[4\] == \$> && !\( \$st\[2\] & 0022 \);/,
      'conv_bundle_load thaws only a bundle we own and that is not world-writable' );
{
    # 1.4.11: the bundle is JSON; reading it cannot create a Perl object
    my ($load) = $src =~ /(sub conv_bundle_load\b.*?\n\}\n)/s;
    like( $load, qr/_bundle_unpack\( _bundle_crypt\( \$blob, \$tok \) \)/,
          'the bundle is read as JSON text (_bundle_unpack)' );
    unlike( $load, qr/Storable/, 'and no longer with Storable' );
}

#--- L5: a keystore and its store password are HTTPS-only ----------------------
like( $src, qr/avail => \( is_https\(\$query\) && \$HAVE_JKS \),/,
      'the JKS tile is offered only over HTTPS' );
like( $src, qr/elsif \( !is_https\(\$query\) \)[\s\S]{0,400}?sent over HTTPS/,
      'the JKS handler refuses a plaintext connection' );

done_testing();

#--- a minimal CGI.pm-shaped stand-in for _same_origin_post --------------------
package FakeQ;
sub new { my ( $c, %h ) = @_; bless { %h }, $c }
sub request_method { $_[0]->{method} }
sub http { my ( $s, $k ) = @_; return $s->{$k} }
