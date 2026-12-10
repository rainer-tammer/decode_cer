#
# t/95-email-config.t - prime_trust.pl --email config fallback (_merge_smtp_cfg).
#
# A bare --email (or one with only some fields) must take the rest from the shared
# config's SMTP_* keys + PRIMER_EMAIL_TO, so a scheduled run can be just
# `prime_trust.pl --run --email`. Values given on --email always win.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

my $src_file = "$FindBin::Bin/../prime_trust.pl";
plan skip_all => "prime_trust.pl not found" unless -f $src_file;
my $src = do { open my $f, '<', $src_file or die $!; local $/; <$f> };

sub grab_sub {
    my $name = shift;
    return "$1\n" if $src =~ /^(sub \Q$name\E\b[^\n]*\})[ \t]*$/m;
    $src =~ /^sub \Q$name\E\b.*?^\}/sm or die "sub $name not found";
    return "$&\n";
}

our %SMTPCFG;
eval "no strict 'vars';\n" . grab_sub('_merge_smtp_cfg');
die "load _merge_smtp_cfg: $@" if $@;

#--- 1. bare --email: everything from the config ------------------------------
%SMTPCFG = (
    PRIMER_EMAIL_TO    => 'ops@example.com',
    SMTP_ENVELOPE_FROM => 'certcache@example.com',
    SMTP_SERVER        => 'mail.example.com',
    SMTP_PORT          => '587',
    SMTP_TLS           => 'starttls',
    SMTP_USER          => 'svc',
);
{
    my %cfg;                       # bare --email -> empty
    _merge_smtp_cfg( \%cfg );
    is( $cfg{to},   'ops@example.com',       'to= from PRIMER_EMAIL_TO' );
    is( $cfg{from}, 'certcache@example.com', 'from= from SMTP_ENVELOPE_FROM' );
    is( $cfg{smtp}, 'mail.example.com:587',  'smtp= from SMTP_SERVER:SMTP_PORT' );
    is( $cfg{tls},  'starttls',              'tls= from SMTP_TLS' );
    is( $cfg{user}, 'svc',                   'user= from SMTP_USER' );
}

#--- 2. explicit --email values win -------------------------------------------
{
    my %cfg = ( to => 'me@example.org', smtp => 'relay.example.org:2525' );
    _merge_smtp_cfg( \%cfg );
    is( $cfg{to},   'me@example.org',          'explicit to= is kept' );
    is( $cfg{smtp}, 'relay.example.org:2525',  'explicit smtp= (with port) is kept' );
    is( $cfg{from}, 'certcache@example.com',   'from= still filled from config' );
}

#--- 3. SMTP_SERVER already has a port: SMTP_PORT not appended -----------------
{
    local %SMTPCFG = ( SMTP_SERVER => 'mail.example.com:465', SMTP_PORT => '25' );
    my %cfg;
    _merge_smtp_cfg( \%cfg );
    is( $cfg{smtp}, 'mail.example.com:465', 'explicit port in SMTP_SERVER wins over SMTP_PORT' );
}

#--- 4. no config: nothing invented -------------------------------------------
{
    local %SMTPCFG = ();
    my %cfg = ( to => 'x@example.com' );
    _merge_smtp_cfg( \%cfg );
    is( $cfg{to},   'x@example.com', 'to= preserved' );
    ok( !defined $cfg{from}, 'from= stays unset with no config' );
    ok( !defined $cfg{smtp}, 'smtp= stays unset with no config' );
}

done_testing();
