#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : gen_ssh_audit_db.pl                                                 #
# Purpose: - build the SSH algorithm rating table from ssh-audit's database    #
#          - keep the existing table when the source structure changed         #
#          - optionally e-mail a summary with the diff against the prior table #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2026 by Rainer Tammer.                                         #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it      #
# under the terms of the GNU General Public License as published by the Free   #
# Software Foundation, either version 3 of the License, or (at your option)    #
# any later version.                                                           #
#                                                                              #
# This program is distributed in the hope that it will be useful, but WITHOUT  #
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or        #
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for    #
# more details.                                                                #
#                                                                              #
# You should have received a copy of the GNU General Public License along with #
# this program.  If not, see <https://www.gnu.org/licenses/>.                  #
#------------------------------------------------------------------------------#

# gen_ssh_audit_db.pl - build decode_cer's SSH algorithm rating table.
#
# Downloads ssh-audit's algorithm database (ssh2_kexdb.py) from GitHub and
# distils it into the compact, pipe-delimited table the "SSH cipher test"
# tile loads at run time. SSHv1 entries are protocol constants and are added
# directly. The ratings and reason texts are DERIVED FROM ssh-audit, which
# is MIT-licensed (Copyright (C) Joe Testa); see COPYING.md for the notice.
#
# Output format (one row per algorithm):
#     category|algname|tier|since|reason
#   category : kex | key | enc | mac | ssh1
#   tier     : good | legacy | weak
#   since    : earliest OpenSSH version (informational; may be empty)
#
# Tier mapping (ssh-audit's verdict lists):
#   - any failure            -> weak
#   - else any HARD warning  -> legacy
#   - else                   -> good
# "Soft" warnings (post-quantum only) never demote a key below good; they
# ride along as the reason note instead.
#
# Safety: the downloaded source is STRUCTURE-CHECKED before anything is
# written. If ssh-audit changes ssh2_kexdb.py in a way this parser no longer
# understands (missing categories, far fewer algorithms than before, verdict
# constants gone), the existing table is KEPT UNCHANGED, a warning is logged
# and - with --email - mailed, and the script exits non-zero. --force writes
# anyway. With --email a summary (counts + the diff against the prior table +
# the full table) is sent using the same SMTP_* config keys as prime_trust.pl.
#
# Weekly from cron (like prime_trust.pl) - Mondays 04:20, mailing a summary;
# the SMTP password comes from the environment, never the command line:
#
#   20 4 * * 1  CERTCACHE_SMTP_PASSWORD=... \
#       /usr/bin/perl /path/gen_ssh_audit_db.pl \
#       --config /etc/decode_cer.cfg --run --email
#
#   (--run is REQUIRED to do any work - a bare call just prints help, so an
#    accidental cron entry never touches the network. --dry-run previews.)
#
#   (URL, target dir, proxy and the SMTP_* / PRIMER_EMAIL_TO mail keys come
#    from the config. A bare --email needs from=/to=/smtp= there, or give
#    them inline: --email=from=a@x,to=b@y,smtp=mail . Run as the user that
#    owns the ratings-table dir - usually root/admin, as it is admin-owned
#    reference data the web app only READS. Exit 2 = source structure
#    changed, old table KEPT.)

use strict;
use warnings;

our $VERSION = '1.2';

# ---- embedded logo (100x100 PNG of decode_cer.svg) -------------------------
# Referenced as cid:ctblogo in the e-mail summary (multipart/related), so the
# primer needs no external image asset. To regenerate after changing the icon:
#   rsvg-convert -w 100 -h 100 decode_cer.svg -o decode_cer-100.png
#   imageconvert.pl decode_cer-100.png - LOGO_PNG_BASE64   # paste the block below
my $LOGO_PNG_BASE64 = do {
    local $/;
    my $raw = <<'B64';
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
KVOmfKH/A54jQpbS7Kf3AAAAAElFTkSuQmCC
B64
    $raw =~ s/\s+//g;
    $raw;
};

my $DEFAULT_URL =
    'https://raw.githubusercontent.com/jtesta/ssh-audit/master/src/ssh_audit/ssh2_kexdb.py';

# Warnings that describe a forward-looking property, not a present weakness:
# they annotate but do not lower the tier.
my %SOFT_WARN = map { $_ => 1 } qw( WARN_NOT_PQ_SAFE WARN_PQ_NOT_HYBRID );

# Structural-sanity floors. A healthy ssh2_kexdb.py yields a few hundred
# algorithms across all four categories; values far below these mean the format
# changed and the parse can no longer be trusted.
my %MIN_PER_CAT = ( kex => 5, key => 3, enc => 10, mac => 5 );
my $MIN_TOTAL   = 80;      # minimum SSHv2 algorithms parsed from the source
my $MIN_REASONS = 10;      # minimum FAIL_/WARN_ reason constants parsed
my $SHRINK_FLOOR = 0.60;   # new count must be >= this fraction of the prior count

#--- CLI --------------------------------------------------------------------#
my ( $url, $target_dir, $proxy, $config, $want_help, $want_version, $force, $run, $dry_run );
my $email;   # undef = no mail; '' = bare --email (all from config); else spec
while ( @ARGV ) {
    my $a = shift @ARGV;
    if    ( $a eq '-h' || $a eq '--help' )    { $want_help = 1; }
    elsif ( $a eq '-V' || $a eq '--version' ) { $want_version = 1; }
    elsif ( $a eq '--run' )        { $run = 1; }
    elsif ( $a eq '--dry-run' )    { $dry_run = 1; }
    elsif ( $a eq '--force' )      { $force = 1; }
    elsif ( $a eq '--url' )        { $url = shift @ARGV; }
    elsif ( $a eq '--target-dir' ) { $target_dir = shift @ARGV; }
    elsif ( $a eq '--proxy' )      { $proxy = shift @ARGV; }
    elsif ( $a eq '--config' )     { $config = shift @ARGV; }
    # --email takes an optional value: a following token that is not another
    # option is the spec (so `--email "from=..,to=..,smtp=.."` works, like the
    # primer); otherwise a bare --email takes everything from the config.
    elsif ( $a eq '--email' )      { $email = ( @ARGV && $ARGV[0] !~ /^-/ ) ? shift @ARGV : ''; }
    elsif ( $a =~ /^--url=(.*)/ )        { $url = $1; }
    elsif ( $a =~ /^--target-dir=(.*)/ ) { $target_dir = $1; }
    elsif ( $a =~ /^--proxy=(.*)/ )      { $proxy = $1; }
    elsif ( $a =~ /^--config=(.*)/ )     { $config = $1; }
    elsif ( $a =~ /^--email=(.*)/ )      { $email = $1; }
    else { die "unknown option '$a' (try --help)\n"; }
}

if ( $want_version ) { print "gen_ssh_audit_db.pl $VERSION\n"; exit 0; }
# Like prime_trust.pl: a bare invocation just prints this help and does nothing,
# so an accidental run never touches the network or the table. One of --run /
# --dry-run is required to proceed.
if ( $want_help || ( !$run && !$dry_run ) ) {
    print <<"USAGE";
gen_ssh_audit_db.pl $VERSION - build decode_cer's SSH rating table from ssh-audit.

Usage: gen_ssh_audit_db.pl [options]

  --run               Perform the fetch and update the table. Required to do any
                      work - a bare invocation just prints this help, so an
                      accidental run never touches the network or the table.
  --dry-run           Fetch and verify but write nothing (a safe preview; with
                      --email, print the HTML instead of sending it).
  --url URL           Source of ssh2_kexdb.py
                      (default: $DEFAULT_URL)
  --target-dir DIR    Where to write ssh_audit_db.txt (default: current dir)
  --proxy URL         HTTP(S) proxy, e.g. http://proxy.acme.com:3128
  --config FILE       Read SSH_AUDIT_DB_URL, SSH_AUDIT_DB, proxy settings, the
                      target dir and (for --email) the SMTP_* / PRIMER_EMAIL_TO
                      keys from this decode_cer config file. CLI options
                      override the config; the config overrides the defaults.
                      When omitted, auto-discovered (\$DECODE_CER_CFG, then
                      /etc/decode_cer.cfg); --config='' skips auto-discovery.
  --email ["to=..,from=..,header_from=..,smtp=..,user=..,tls=auto|require|off"]
                      Mail a summary (counts, the diff against the prior table,
                      and the full table) - or, if the source structure changed
                      and the table was kept, a warning. The value is optional
                      and may be a following argument or --email=...: a bare
                      --email takes everything from the config's SMTP_* keys
                      (to <- PRIMER_EMAIL_TO, from <- SMTP_ENVELOPE_FROM [envelope
                      MAIL FROM], header_from <- PRIMER_EMAIL_FROM [From: header;
                      falls back to from], smtp <- SMTP_SERVER[:SMTP_PORT],
                      tls <- SMTP_TLS, user <- SMTP_USER); inline wins.
                      Password: \$CERTCACHE_SMTP_PASSWORD, then
                      SMTP_PASSWORD_FILE, then SMTP_PASSWORD.
  --force             Write the table even if the structural check fails
                      (overrides the keep-the-old-version safety).
  -h, --help          This help.
  -V, --version       Print version and exit.

Exit status: 0 = written/previewed OK; 2 = structural change, table KEPT.
The ratings are derived from ssh-audit (MIT, Copyright (C) Joe Testa).
USAGE
    exit 0;
}

#--- config file (optional) -------------------------------------------------#
# Reads "KEY = value" (decode_cer config style) and "\$KEY = 'value';" (env/perl
# style). Value handling mirrors decode_cer.mpl's load_config: a quoted value is
# taken verbatim (an inner '#' survives); an unquoted value drops a trailing
# inline comment introduced by whitespace + '#'. This matters because admins
# annotate config lines - e.g. `SMTP_SERVER = mail.acme.com  # relay` - and
# without stripping the comment the SMTP target would be mis-read.
# Auto-discover the admin config when --config was not given (like prime_trust.pl):
# $DECODE_CER_CFG, then /etc/decode_cer.cfg - the same file the CGI reads. This is
# why a bare `gen_ssh_audit_db.pl --run --email` works off the installed config.
# --config='' (empty) opts out; an explicit --config PATH overrides.
my $config_auto = 0;
if ( !defined $config ) {
    for my $cand ( ( $ENV{DECODE_CER_CFG} // '' ), '/etc/decode_cer.cfg' ) {
        next unless length $cand && -r $cand;
        $config = $cand; $config_auto = 1; last;
    }
}
warn "gen_ssh_audit_db.pl: using auto-discovered config $config "
    . "(pass --config to override, --config='' to skip)\n"
    if $config_auto;

my %cfg;
if ( defined $config && length $config ) {
    open my $fh, '<', $config or die "cannot read config '$config': $!\n";
    while ( my $ln = <$fh> ) {
        $ln =~ s/\r?\n\z//;
        $ln =~ s/^\s+//;
        next if $ln eq '' || $ln =~ /^#/;
        my ( $k, $v ) = $ln =~ /^\$?(\w+)\s*=\s*(.*)$/ or next;
        if ( $v =~ /^(["'])(.*)\1\s*;?\s*(?:#.*)?$/ ) {
            $v = $2;                                 # quoted: inner text, '#' kept
        } else {
            $v =~ s/\s+#.*\z//;                       # unquoted: strip inline comment
            $v =~ s/\s*;\s*\z//;                       # trailing ';' ($K = v; style)
            $v =~ s/\s+\z//;                           # trailing whitespace
        }
        $cfg{$k} = $v;
    }
    close $fh;
}
# precedence: CLI > config > default
$url        //= $cfg{SSH_AUDIT_DB_URL} // $DEFAULT_URL;
# Proxy: CLI --proxy wins; otherwise read the config the SAME way prime_trust.pl
# does, so both tools behave identically - ENABLE_PROXY=0/off/false/no disables
# it, and PROXY_USER/PROXY_PASSWD fold into the URL. HTTPS_PROXY/HTTP_PROXY/
# SSH_AUDIT_PROXY remain accepted fallbacks. '' means "disabled" (use no proxy).
if ( !defined $proxy ) {
    if ( defined $cfg{ENABLE_PROXY} && $cfg{ENABLE_PROXY} =~ /^(?:0|off|false|no)$/i ) {
        $proxy = '';                                        # proxy disabled in cfg
    } else {
        my $p = $cfg{PROXY} // $cfg{HTTPS_PROXY} // $cfg{HTTP_PROXY} // $cfg{SSH_AUDIT_PROXY};
        if ( defined $p && length $p && length( $cfg{PROXY_USER} // '' ) ) {
            my ( $pu, $pw ) = ( $cfg{PROXY_USER}, $cfg{PROXY_PASSWD} // '' );
            $p =~ s{^(\w+://)}{$1$pu:$pw\@};                # fold proxy auth into the URL
        }
        $proxy = $p;
    }
}
$target_dir //= $cfg{SSH_AUDIT_DB_DIR};
if ( !defined $target_dir && defined $cfg{SSH_AUDIT_DB} ) {
    ( $target_dir = $cfg{SSH_AUDIT_DB} ) =~ s{/[^/]*$}{};   # dir of the DB path
    $target_dir = '.' if $target_dir eq '';
}
$target_dir //= '.';
my $out = "$target_dir/ssh_audit_db.txt";

#--- download ---------------------------------------------------------------#

#------------------------------------------------------------------------------#
# function name: fetch()                                                       #
#                                                                              #
# Return the content at $u. A local path or file:// URL is read directly;      #
# anything else is downloaded with LWP (through the proxy $px when set),       #
# falling back to curl, then wget. Dies when no method works.                  #
#------------------------------------------------------------------------------#
sub fetch {
    my ( $u, $px ) = @_;
    # A local path or file:// URL is read directly (handy for offline builds or
    # pointing at a checked-out copy of ssh-audit).
    ( my $path = $u ) =~ s{^file://}{};
    if ( $u !~ m{^[a-z][a-z0-9+.-]*://}i || $u =~ m{^file://} ) {
        open my $f, '<', $path or die "cannot read '$path': $!\n";
        local $/; my $d = <$f>; close $f; return $d;
    }
    # An empty proxy means "disabled" (ENABLE_PROXY=0): use no explicit proxy and
    # fall back to the environment, exactly as prime_trust.pl does.
    my $has_proxy = defined $px && length $px;
    # Prefer LWP (honours $px / env proxy); fall back to curl, then wget.
    if ( eval { require LWP::UserAgent; 1 } ) {
        my $ua = LWP::UserAgent->new( timeout => 30, agent => "gen_ssh_audit_db/$VERSION" );
        if   ( $has_proxy ) { $ua->proxy( [ 'http', 'https' ], $px ); }
        else                { $ua->env_proxy; }
        my $r = $ua->get($u);
        return $r->decoded_content if $r->is_success;
        die "download failed (LWP): " . $r->status_line . "\n";
    }
    for my $tool (
        [ 'curl', '-fsSL', ( $has_proxy ? ( '--proxy', $px ) : () ), '--', $u ],
        [ 'wget', '-qO-',  ( $has_proxy ? ("--proxy=on") : () ), $u ],
      )
    {
        my ($bin) = $tool->[0];
        next unless _have($bin);
        local $ENV{https_proxy} = $px if $has_proxy;
        local $ENV{http_proxy}  = $px if $has_proxy;
        open my $p, '-|', @$tool or next;
        local $/; my $data = <$p>; close $p;
        return $data if defined $data && length $data && $? == 0;
    }
    die "no usable download method (need LWP::UserAgent, curl or wget)\n";
}

#------------------------------------------------------------------------------#
# function name: _have()                                                       #
#                                                                              #
# True when an executable named $b is found in PATH.                           #
#------------------------------------------------------------------------------#
sub _have { my $b = shift; for ( split /:/, ( $ENV{PATH} // '' ) ) { return 1 if -x "$_/$b" } 0 }

#------------------------------------------------------------------------------#
# function name: load_prior()                                                  #
#                                                                              #
# Load the prior table, for the diff and the shrink check. Returns ( \%rows,   #
# \@meta_lines ), where %rows is "cat|name" => { tier, since, reason }; (      #
# undef, undef ) when the file cannot be read.                                 #
#------------------------------------------------------------------------------#
sub load_prior {
    my ($file) = @_;
    my %r;
    open my $f, '<', $file or return ( undef, undef );
    while ( my $ln = <$f> ) {
        chomp $ln;
        next if $ln =~ /^\s*#/ || $ln !~ /\S/;
        my ( $cat, $name, $tier, $since, $reason ) = split /\|/, $ln, 5;
        next unless defined $tier;
        $r{"$cat|$name"} = { tier => $tier, since => $since // '', reason => $reason // '' };
    }
    close $f;
    return \%r;
}

my ( $prior ) = load_prior($out);

#--- fetch + structural check of the source ---------------------------------#
print STDERR "Fetching $url ...\n";
my $src = fetch( $url, $proxy );

my @problems;
push @problems, "source does not contain the ALGORITHMS/MASTER_DB dict"
    unless $src =~ /(?:ALGORITHMS|MASTER_DB)\b/;

#--- parse reason constants: NAME = 'text' ----------------------------------#
my %REASON;
while ( $src =~ /\b((?:FAIL|WARN|INFO)_[A-Z0-9_]+)\s*=\s*'((?:[^'\\]|\\.)*)'/g ) {
    ( my $t = $2 ) =~ s/\\'/'/g;
    $REASON{$1} = $t;
}
push @problems, sprintf( "only %d reason constants parsed (expected >= %d)",
    scalar keys %REASON, $MIN_REASONS )
    if keys %REASON < $MIN_REASONS;

#--- parse the ALGORITHMS dict ----------------------------------------------#
# Track the current category by its "'kex': {" style section header; each
# algorithm is one line: 'name': [[since], [fail], [warn], [info]],
my $cat = '';
my @rows;                   # structured: { cat,name,tier,since,reason }
my %cat_count;
for my $ln ( split /\n/, $src ) {
    if ( $ln =~ /^\s*'(kex|key|enc|mac)'\s*:\s*\{/ ) { $cat = $1; next; }
    next unless $cat;
    next unless $ln =~ /^\s*'([^']+)'\s*:\s*\[(.*?)\]\s*,?\s*$/;
    my ( $name, $body ) = ( $1, $2 );
    next if $name =~ /\*/;                       # skip GSS wildcard pseudo-entries
    # split the top-level [ ... ] groups inside $body
    my @groups;
    { my $depth = 0; my $cur = ''; my $started = 0;
      for my $ch ( split //, $body ) {
          if ( $ch eq '[' ) { $depth++; $started = 1; $cur = '' if $depth == 1; next if $depth == 1; }
          if ( $ch eq ']' ) { $depth--; if ( $depth == 0 ) { push @groups, $cur; $cur = ''; next; } }
          $cur .= $ch if $depth >= 1;
      }
    }
    my $since = '';
    if ( defined $groups[0] && $groups[0] =~ /'([0-9][^',]*)/ ) { ( $since = $1 ) =~ s/,.*//; }
    my @fails = $groups[1] ? ( $groups[1] =~ /\b(FAIL_[A-Z0-9_]+)\b/g ) : ();
    my @warns = $groups[2] ? ( $groups[2] =~ /\b(WARN_[A-Z0-9_]+)\b/g ) : ();
    my @infos = $groups[3] ? ( $groups[3] =~ /\b(INFO_[A-Z0-9_]+)\b/g ) : ();
    my @hard_warns = grep { !$SOFT_WARN{$_} } @warns;

    my ( $tier, $reason );
    if (@fails)          { $tier = 'weak';   $reason = $REASON{ $fails[0] }; }
    elsif (@hard_warns)  { $tier = 'legacy'; $reason = $REASON{ $hard_warns[0] }; }
    else                 { $tier = 'good';
                           my ($soft) = ( @warns, @infos );
                           $reason = $soft ? $REASON{$soft} : ''; }
    $reason //= '';
    $reason =~ s/[|\r\n]+/ /g;                    # keep the field delimiter safe
    push @rows, { cat => $cat, name => $name, tier => $tier, since => $since, reason => $reason };
    $cat_count{$cat}++;
}

#--- structural verdict over the parse --------------------------------------#
my $src_total = scalar @rows;
push @problems, "no algorithms parsed at all" unless $src_total;
for my $c ( sort keys %MIN_PER_CAT ) {
    push @problems, sprintf( "category '%s' has %d algorithms (expected >= %d)",
        $c, ( $cat_count{$c} || 0 ), $MIN_PER_CAT{$c} )
        if ( $cat_count{$c} || 0 ) < $MIN_PER_CAT{$c};
}
push @problems, sprintf( "only %d SSHv2 algorithms parsed (expected >= %d)",
    $src_total, $MIN_TOTAL )
    if $src_total && $src_total < $MIN_TOTAL;

# Shrink check against the prior table (SSHv2 rows only).
if ( $prior ) {
    my $prior_v2 = grep { $_ !~ /^ssh1\|/ } keys %$prior;
    push @problems, sprintf(
        "parsed %d SSHv2 algorithms, less than %.0f%% of the prior %d - possible format change",
        $src_total, $SHRINK_FLOOR * 100, $prior_v2 )
        if $prior_v2 && $src_total < $SHRINK_FLOOR * $prior_v2;
}

#--- SSHv1: fixed protocol constants (not in a maintained DB) ----------------#
# The protocol itself is broken (CRC-32 integrity -> insertion attack) and was
# removed from modern SSH; it is always weak, and so are its ciphers.
my @ssh1 = (
    [ 'protocol', 'weak', '',
      'SSHv1 - broken integrity (CRC-32 insertion attack, CVE-1999-1085); removed from modern SSH, disable it' ],
    [ 'none',     'weak', '', 'no encryption' ],
    [ 'idea',     'weak', '', 'deprecated IDEA cipher in the broken SSHv1 protocol' ],
    [ 'des',      'weak', '', 'broken 56-bit DES cipher in the broken SSHv1 protocol' ],
    [ '3des',     'weak', '', '3DES in the broken SSHv1 protocol' ],
    [ 'rc4',      'weak', '', 'broken RC4 cipher in the broken SSHv1 protocol' ],
    [ 'blowfish', 'weak', '', 'Blowfish in the broken SSHv1 protocol' ],
);
push @rows, { cat => 'ssh1', name => $_->[0], tier => $_->[1], since => $_->[2], reason => $_->[3] }
    for @ssh1;

#--- build the new-table map + the diff against the prior table --------------#
my %newmap; $newmap{"$_->{cat}|$_->{name}"} = $_ for @rows;
my ( @added, @removed, @changed );
if ( $prior ) {
    for my $k ( sort keys %newmap ) {
        if ( !exists $prior->{$k} ) { push @added, $k; }
        elsif ( $prior->{$k}{tier} ne $newmap{$k}{tier} ) {
            push @changed, [ $k, $prior->{$k}{tier}, $newmap{$k}{tier} ];
        }
    }
    @removed = sort grep { !exists $newmap{$_} } keys %$prior;
}
my $changes = @added + @removed + @changed;

#--- timestamp + counts -----------------------------------------------------#
my @tm = gmtime; my $ts = sprintf '%04d-%02d-%02dT%02d:%02d:%02dZ',
    $tm[5] + 1900, $tm[4] + 1, @tm[ 3, 2, 1, 0 ];
my %tier_count;
$tier_count{ $_->{tier} }++ for @rows;

#--- structural failure: KEEP the old table ---------------------------------#
if ( @problems && !$force ) {
    my $msg = "STRUCTURE CHANGE - the downloaded ssh2_kexdb.py no longer matches "
        . "this parser:\n" . join( '', map { "  - $_\n" } @problems );
    print STDERR $msg;
    if ( $prior ) {
        print STDERR "Kept the existing table unchanged: $out\n";
    } else {
        print STDERR "No existing table to keep ($out is absent); nothing written.\n";
    }
    print STDERR "Re-run with --force to write anyway once the parser is updated.\n";
    if ( defined $email ) {
        send_summary(
            kept     => 1,
            problems => \@problems,
        );
    }
    exit 2;
}

#--- write the table (atomically) - skipped under --dry-run -----------------#
if ( $dry_run ) {
    printf STDERR "Dry run: would write %s (%d algorithms: %d good / %d legacy / %d weak) at %s\n",
        $out, scalar @rows, ( $tier_count{good} || 0 ), ( $tier_count{legacy} || 0 ),
        ( $tier_count{weak} || 0 ), $ts;
}
else {
    unless ( -d $target_dir ) {
        require File::Path;
        File::Path::make_path( $target_dir, { mode => 0755 } )
            or die "cannot create target dir '$target_dir': $!\n";
    }
    my @lines = map { join( '|', @{$_}{qw/cat name tier since reason/} ) } @rows;
    my $tmp = "$out.new.$$";
    open my $w, '>', $tmp or die "cannot write '$tmp': $!\n";
    print $w "# decode_cer SSH algorithm rating table\n";
    print $w "# generated: $ts\n";
    print $w "# source: $url\n";
    print $w "# source-project: ssh-audit (jtesta) - MIT, (C) Joe Testa; see COPYING.md\n";
    print $w "# format: category|algname|tier|since|reason\n";
    print $w "$_\n" for sort @lines;
    close $w;
    chmod 0644, $tmp;                          # admin-owned, world-readable reference data
    rename $tmp, $out or do { unlink $tmp; die "cannot replace '$out': $!\n"; };

    printf STDERR "Wrote %s (%d algorithms: %d good / %d legacy / %d weak) at %s\n",
        $out, scalar @rows, ( $tier_count{good} || 0 ), ( $tier_count{legacy} || 0 ),
        ( $tier_count{weak} || 0 ), $ts;
}
if ( !$prior ) {
    print STDERR "Initial table (no prior version to compare).\n";
} elsif ( !$changes ) {
    print STDERR "No rating changes versus the prior table.\n";
} else {
    printf STDERR "Changes vs prior: %d added, %d removed, %d re-rated.\n",
        scalar @added, scalar @removed, scalar @changed;
}
if ( @problems && $force ) {
    print STDERR "WARNING: structural checks failed but --force was given:\n";
    print STDERR "  - $_\n" for @problems;
}

send_summary( kept => 0, problems => \@problems ) if defined $email;
exit 0;

#------------------------------------------------------------------------------#
# function name: send_summary()                                                #
#                                                                              #
# Mail a summary (or, when the table was kept, a warning). Uses the same       #
# SMTP_* config keys as prime_trust.pl, so a bare --email works off the        #
# shared decode_cer config.                                                    #
#------------------------------------------------------------------------------#
sub send_summary {
    my %a       = @_;
    my $kept    = $a{kept};
    my @probs   = @{ $a{problems} || [] };

    my %m = _mail_cfg($email);
    # Under --dry-run the message is printed, not sent, so a complete SMTP target
    # is not required; only a real send needs to/from/smtp.
    if ( !$dry_run
        && !( length( $m{to} // '' ) && length( $m{from} // '' ) && length( $m{smtp} // '' ) ) ) {
        warn "--email: need at least to=, from= and smtp= (give them on --email "
            . "or set PRIMER_EMAIL_TO / SMTP_ENVELOPE_FROM / SMTP_SERVER in the config)\n";
        return;
    }

    my ( $subj, $html, $text, $subtitle, $inner );
    my $font = 'font-family: sans-serif; line-height: 100%;';

    if ( $kept ) {
        $subtitle = 'SSH ratings refresh &ndash; NOT updated';
        $subj = "[decode_cer] SSH rating table NOT updated - source structure changed";
        $text = "Certificate Toolbox - SSH ratings refresh\r\n\r\n"
            . "The SSH rating table was NOT regenerated (source structure changed) at $ts.\r\n\r\n"
            . "The downloaded ssh2_kexdb.py no longer matches the parser:\r\n"
            . join( '', map { "  - $_\r\n" } @probs )
            . "\r\nSource: $url\r\n"
            . ( $prior ? "The existing table was kept unchanged.\r\n"
                       : "No existing table was present; nothing was written.\r\n" )
            . "Update the parser, then re-run (--force to override).\r\n";
        $inner = qq{<div style="$font font-size:13px;color:#333;padding:4px 0 10px;">}
            . qq{<span style="color:#c0272d;font-weight:600">The SSH rating table was not regenerated</span> }
            . qq{&ndash; the downloaded source no longer matches the parser.</div>}
            . _ssh_warn_block( \@probs, $font, 'The parser could not understand the source:' )
            . qq{<div style="$font font-size:13px;color:#333;padding:8px 0;">Source: <code>}
            . _esc($url) . qq{</code>. }
            . ( $prior ? qq{The existing table was <b>kept unchanged</b>.}
                       : qq{No existing table was present; nothing was written.} )
            . qq{ Update the parser, then re-run (<code>--force</code> to override).</div>};
    }
    else {
        my $head = $changes ? "SSH rating table updated ($changes change"
            . ( $changes == 1 ? '' : 's' ) . ")"
            : ( $prior ? "SSH rating table refreshed (no rating changes)"
                       : "SSH rating table generated (initial)" );
        $subtitle = 'SSH ratings refresh';
        $subj = "[decode_cer] $head";

        # text part (no hostname)
        $text = "Certificate Toolbox - SSH ratings refresh\r\n\r\n"
            . "$head at $ts.\r\n"
            . sprintf( "%d algorithms: %d good / %d legacy / %d weak.\r\n", scalar @rows,
                ( $tier_count{good} || 0 ), ( $tier_count{legacy} || 0 ), ( $tier_count{weak} || 0 ) )
            . "Source: $url\r\n\r\n";
        if ( @probs ) {
            $text .= "WARNING (written anyway, --force): structural checks failed:\r\n"
                . join( '', map { "  - $_\r\n" } @probs ) . "\r\n";
        }
        if ( !$prior ) { $text .= "Initial table - no prior version to compare.\r\n"; }
        elsif ( !$changes ) { $text .= "No changes versus the prior table.\r\n"; }
        else {
            $text .= "Added ("   . scalar @added   . "):\r\n" . join( '', map { "  + $_\r\n" } @added )   if @added;
            $text .= "Removed (" . scalar @removed . "):\r\n" . join( '', map { "  - $_\r\n" } @removed ) if @removed;
            $text .= "Re-rated (". scalar @changed . "):\r\n" . join( '', map { "  ~ $_->[0]: $_->[1] -> $_->[2]\r\n" } @changed ) if @changed;
        }

        # html part (primer-style card body)
        my $changeline =
              !$prior   ? qq{Initial table &ndash; no prior version to compare.}
            : !$changes ? qq{No rating changes versus the prior table.}
            : sprintf( qq{Changes vs prior: <b>%d</b> added, <b>%d</b> removed, <b>%d</b> re-rated.},
                scalar @added, scalar @removed, scalar @changed );
        $inner = qq{<div style="$font font-size:13px;color:#333;padding:4px 0 2px;">}
            . sprintf( qq{<b>%d</b> algorithms: <span style="color:#2e7d32;font-weight:600">%d good</span> / }
                     . qq{<span style="color:#9a6700;font-weight:600">%d legacy</span> / }
                     . qq{<span style="color:#c0272d;font-weight:600">%d weak</span>.},
                scalar @rows, ( $tier_count{good} || 0 ), ( $tier_count{legacy} || 0 ), ( $tier_count{weak} || 0 ) )
            . qq{ Source: <code>} . _esc($url) . qq{</code>.</div>}
            . qq{<div style="$font font-size:13px;color:#333;padding:0 0 10px;">$changeline</div>}
            . ( @probs ? _ssh_warn_block( \@probs, $font, 'Written anyway (--force) despite failed structural checks:' ) : '' )
            . _ssh_diff_block($font)
            . _ssh_full_table($font);
    }

    $inner .= qq{<div style="$font font-size:11px;color:#8a929b;padding:10px 0 2px;">}
        . qq{Ratings derived from ssh-audit (jtesta) &ndash; MIT, (C) Joe Testa; see COPYING.md.</div>};
    $html = _ssh_mail_card( $subtitle, $inner );

    if ( $dry_run ) {
        # Preview mode: print the resolved envelope + the HTML instead of sending
        # it (like the primer), so the config-derived to=/from=/smtp= are visible.
        my $hfrom = length( $m{header_from} // '' ) ? $m{header_from} : $m{from};
        print "----- e-mail preview (dry-run; not sent) -----\n";
        printf "To:       %s\nFrom:     %s\n",
            ( length( $m{to} // '' ) ? $m{to} : '(unset)' ),
            ( length( $hfrom  // '' ) ? $hfrom : '(unset)' );
        # Show the envelope sender separately only when it differs from From:.
        printf "Envelope: %s\n", ( length( $m{from} // '' ) ? $m{from} : '(unset)' )
            if ( $m{from} // '' ) ne ( $hfrom // '' );
        printf "SMTP:     %s%s\nSubject:  %s\n\n",
            ( length( $m{smtp} // '' ) ? $m{smtp} : '(unset)' ),
            ( length( $m{tls}  // '' ) ? " (tls=$m{tls})" : '' ),
            $subj;
        print $html, "\n";
    }
    else {
        eval { _send_mail( \%m, $subj, $html, $text ); 1 }
            or warn "--email: sending failed: $@";
    }
}

#------------------------------------------------------------------------------#
# function name: _mail_cfg()                                                   #
#                                                                              #
# Resolve the mail settings: the --email spec (comma-separated key=value       #
# pairs) over the config's SMTP_* keys.                                        #
#------------------------------------------------------------------------------#
sub _mail_cfg {
    my ($spec) = @_;
    my %m;
    if ( defined $spec && length $spec ) {
        for my $kv ( split /\s*,\s*/, $spec ) {
            next unless $kv =~ /^(\w+)=(.*)$/;
            $m{ lc $1 } = $2;
        }
    }
    $m{to}   //= $cfg{PRIMER_EMAIL_TO};
    $m{from} //= $cfg{SMTP_ENVELOPE_FROM};              # envelope MAIL FROM
    # Optional distinct From: header (PRIMER_EMAIL_FROM); envelope stays {from}.
    # A spec header_from= wins; otherwise PRIMER_EMAIL_FROM; else the envelope.
    $m{header_from} //= $cfg{PRIMER_EMAIL_FROM};
    if ( !defined $m{smtp} && defined $cfg{SMTP_SERVER} ) {
        $m{smtp} = $cfg{SMTP_SERVER};
        $m{smtp} .= ":$cfg{SMTP_PORT}"
            if $cfg{SMTP_PORT} && $m{smtp} !~ /:\d+$/;
    }
    $m{tls}  //= $cfg{SMTP_TLS};
    $m{user} //= $cfg{SMTP_USER};
    if ( !defined $m{password} ) {
        if ( length( $ENV{CERTCACHE_SMTP_PASSWORD} // '' ) ) {
            $m{password} = $ENV{CERTCACHE_SMTP_PASSWORD};
        } elsif ( length( $cfg{SMTP_PASSWORD_FILE} // '' ) && open my $pf, '<', $cfg{SMTP_PASSWORD_FILE} ) {
            local $/; my $p = <$pf>; close $pf; $p =~ s/\r?\n\z//; $m{password} = $p;
        } elsif ( length( $cfg{SMTP_PASSWORD} // '' ) ) {
            $m{password} = $cfg{SMTP_PASSWORD};
        }
    }
    return %m;
}

#------------------------------------------------------------------------------#
# function name: _send_mail()                                                  #
#                                                                              #
# Minimal SMTP sender for the summary, mirroring prime_trust.pl's TLS and      #
# authentication handling: STARTTLS before authentication when the server      #
# offers it (tls=require forces it, tls=off disables it), SMTP AUTH when a     #
# user is set.                                                                 #
#------------------------------------------------------------------------------#
sub _send_mail {
    my ( $m, $subject, $html, $text ) = @_;
    require Net::SMTP;
    my ( $host, $port ) = ( $m->{smtp}, undef );
    ( $host, $port ) = ( $1, $2 ) if $m->{smtp} =~ /^(.*):(\d+)$/;
    my $smtp = Net::SMTP->new( $host, ( $port ? ( Port => $port ) : () ), Timeout => 30 )
        or die "SMTP connect to $m->{smtp} failed\n";
    my $tls = lc( $m->{tls} // 'auto' );
    if ( $tls ne 'off' && $smtp->can('starttls') && ( $smtp->supports('STARTTLS') || $tls eq 'require' ) ) {
        unless ( $smtp->starttls ) {
            die "STARTTLS failed (tls=require)\n" if $tls eq 'require';
            warn "STARTTLS not established; continuing without TLS\n";
        }
    } elsif ( $tls eq 'require' ) {
        die "tls=require but this Net::SMTP has no STARTTLS support\n";
    }
    if ( defined $m->{user} && length $m->{user} ) {
        $smtp->auth( $m->{user}, $m->{password} ) or die "SMTP auth failed\n";
    }
    $smtp->mail( $m->{from} ) or die "MAIL FROM rejected\n";   # envelope sender
    my @to = split /\s*[;, ]\s*/, $m->{to};
    $smtp->to(@to) or die "RCPT TO rejected\n";

    require MIME::QuotedPrint;                 # core (MIME-Base64 dist), like prime_trust.pl
    ( my $t = $text ) =~ s/\r?\n/\r\n/g;
    my $qp = MIME::QuotedPrint::encode_qp( $html, "\r\n" );
    # From: header may differ from the envelope sender (PRIMER_EMAIL_FROM).
    my $hfrom = length( $m->{header_from} // '' ) ? $m->{header_from} : $m->{from};
    $smtp->data;
    $smtp->datasend("From: $hfrom\r\n");
    $smtp->datasend( "To: " . join( ', ', @to ) . "\r\n" );
    $smtp->datasend("Subject: $subject\r\n");
    $smtp->datasend("MIME-Version: 1.0\r\n");

    my $rnd = sub { sprintf '%08x%08x%08x', int(rand 0xffffffff), int(rand 0xffffffff), int(rand 0xffffffff) };
    ( my $logo = defined $LOGO_PNG_BASE64 ? $LOGO_PNG_BASE64 : '' ) =~ s/\s+//g;
    if ( length $logo ) {
        # multipart/related (same structure as prime_trust.pl) so the cid:ctblogo
        # header logo renders inline.
        my $rb = 'sshR-' . $rnd->(); my $ab = 'sshA-' . $rnd->();
        $smtp->datasend(qq{Content-Type: multipart/related;\r\n\tboundary="$rb"\r\n\r\n});
        $smtp->datasend("--$rb\r\n");
        $smtp->datasend(qq{Content-Type: multipart/alternative;\r\n\tboundary="$ab"\r\n\r\n});
        $smtp->datasend("--$ab\r\n");
        $smtp->datasend("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
        $smtp->datasend( $t . "\r\n" );
        $smtp->datasend("--$ab\r\n");
        $smtp->datasend("Content-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n");
        $smtp->datasend( $qp . "\r\n" );
        $smtp->datasend("--$ab--\r\n");
        $smtp->datasend("--$rb\r\n");
        $smtp->datasend("Content-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n");
        $smtp->datasend("Content-ID: <ctblogo>\r\nContent-Disposition: inline; filename=\"logo.png\"\r\n\r\n");
        ( my $b64 = $logo ) =~ s/(.{1,76})/$1\r\n/g;
        $smtp->datasend($b64);
        $smtp->datasend("--$rb--\r\n");
    }
    else {
        my $ab = 'sshA-' . $rnd->();
        $smtp->datasend(qq{Content-Type: multipart/alternative;\r\n\tboundary="$ab"\r\n\r\n});
        $smtp->datasend("--$ab\r\n");
        $smtp->datasend("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n");
        $smtp->datasend( $t . "\r\n" );
        $smtp->datasend("--$ab\r\n");
        $smtp->datasend("Content-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n");
        $smtp->datasend( $qp . "\r\n" );
        $smtp->datasend("--$ab--\r\n");
    }
    $smtp->dataend;
    $smtp->quit;
}

#------------------------------------------------------------------------------#
# function name: _esc()                                                        #
#                                                                              #
# HTML-escape &, < and >.                                                      #
#------------------------------------------------------------------------------#
sub _esc {
    my $s = shift; $s = '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; return $s;
}

#------------------------------------------------------------------------------#
# function name: _ssh_tier()                                                   #
#                                                                              #
# A rating tier as a coloured, bold HTML span (inline style) for the summary   #
# e-mail.                                                                      #
#------------------------------------------------------------------------------#
sub _ssh_tier {
    my $t = shift // '';
    my %col = ( good => '#2e7d32', legacy => '#9a6700', weak => '#c0272d' );
    return qq{<span style="color:} . ( $col{$t} || '#555' )
        . qq{;font-weight:600">} . _esc($t) . qq{</span>};
}

#------------------------------------------------------------------------------#
# function name: _ssh_mail_card()                                              #
#                                                                              #
# Primer-style e-mail card: logo header, subtitle, timestamp, body, footer.    #
# Table-based (fixed-width centred card, bgcolor= attrs) so Outlook renders    #
# the same contained card as other clients.                                    #
#------------------------------------------------------------------------------#
sub _ssh_mail_card {
    my ( $subtitle, $inner ) = @_;
    my $font = 'font-family: sans-serif; line-height: 100%;';
    my @t = localtime;
    my $when = sprintf '%04d-%02d-%02d %02d:%02d:%02d', $t[5] + 1900, $t[4] + 1, @t[ 3, 2, 1, 0 ];
    return qq{<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8">}
        . qq{<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch></o:OfficeDocumentSettings></xml><![endif]--></head>}
        . qq{<body style="margin:0;padding:0;background-color:#f4f5f7;">}
        . qq{<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" bgcolor="#f4f5f7" style="background-color:#f4f5f7;"><tr>}
        . qq{<td align="center" style="padding:20px 12px;">}
        . qq{<table role="presentation" width="860" cellpadding="0" cellspacing="0" border="0" bgcolor="#ffffff" style="width:860px;max-width:860px;background-color:#ffffff;border:1px solid #e1e4e8;border-radius:8px;">}
        . qq{<tr><td style="padding:16px 20px 6px;">}
        . qq{<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>}
        . qq{<td style="vertical-align:middle;"><img src="cid:ctblogo" alt="" width="40" height="40" style="display:block;border-radius:8px;"></td>}
        . qq{<td style="vertical-align:middle;padding-left:12px;">}
        . qq{<span style="$font font-size:18px;font-weight:600;color:#1f4e79;">Certificate Toolbox</span><br>}
        . qq{<span style="$font color:#555;font-size:13px;">$subtitle</span></td>}
        . qq{</tr></table></td></tr>}
        . qq{<tr><td style="padding:0 20px 12px;color:#555;font-size:13px;$font">$when</td></tr>}
        . qq{<tr><td style="padding:0 20px 4px;">$inner</td></tr>}
        . qq{<tr><td style="padding:10px 20px 16px;color:#8a929b;font-size:12px;$font">gen_ssh_audit_db.pl $VERSION &middot; decode_cer</td></tr>}
        . qq{</table></td></tr></table></body></html>};
}

#------------------------------------------------------------------------------#
# function name: _ssh_warn_block()                                             #
#                                                                              #
# Amber warning block listing the structural problems.                         #
#------------------------------------------------------------------------------#
sub _ssh_warn_block {
    my ( $probs, $font, $lead ) = @_;
    return '' unless $probs && @$probs;
    return qq{<table width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;margin:4px 0 10px;"><tr>}
        . qq{<td bgcolor="#fff3cd" style="background-color:#fff3cd;border:1px solid #ffe69c;padding:8px 12px;$font font-size:13px;color:#664d03;">}
        . qq{<b>} . _esc($lead) . qq{</b><br>}
        . join( '<br>', map { '&bull; ' . _esc($_) } @$probs )
        . qq{</td></tr></table>};
}

#------------------------------------------------------------------------------#
# function name: _ssh_diff_block()                                             #
#                                                                              #
# Diff summary (added / removed / re-rated) as compact styled lines. Uses the  #
# file-scoped @added / @removed / @changed and $prior / $changes.              #
#------------------------------------------------------------------------------#
sub _ssh_diff_block {
    my ($font) = @_;
    return '' unless $prior && $changes;
    my $h = '';
    $h .= qq{<div style="$font font-size:13px;color:#333;padding:2px 0;"><b>Added (} . scalar @added . qq{):</b> }
        . join( ', ', map { '<code>' . _esc($_) . '</code>' } @added ) . qq{</div>} if @added;
    $h .= qq{<div style="$font font-size:13px;color:#333;padding:2px 0;"><b>Removed (} . scalar @removed . qq{):</b> }
        . join( ', ', map { '<code>' . _esc($_) . '</code>' } @removed ) . qq{</div>} if @removed;
    if ( @changed ) {
        $h .= qq{<div style="$font font-size:13px;color:#333;padding:2px 0;"><b>Re-rated (} . scalar @changed . qq{):</b> }
            . join( '; ', map { '<code>' . _esc( $_->[0] ) . '</code> ' . _ssh_tier( $_->[1] ) . ' &rarr; ' . _ssh_tier( $_->[2] ) } @changed )
            . qq{</div>};
    }
    return $h;
}

#------------------------------------------------------------------------------#
# function name: _ssh_full_table()                                             #
#                                                                              #
# The full algorithm table, primer-styled (blue header, zebra rows) with a     #
# change-marker column. Uses the file-scoped @rows / @added / @changed.        #
#------------------------------------------------------------------------------#
sub _ssh_full_table {
    my ($font) = @_;
    my $HEAD = '#1f4e79'; my @ZEBRA = ( '#e9ebee', '#d8dce1' );
    my %changedk = map { ( $_->[0] => 1 ) } @changed;
    my %addedk   = map { ( $_ => 1 ) } @added;
    my @hdr = ( 'Category', 'Algorithm', 'Tier', 'Since', 'Reason', 'Change' );
    my $thead = '<tr>' . join( '', map {
        qq{<th bgcolor="$HEAD" style="background-color:$HEAD;color:#fff;padding:5px 10px;text-align:left;white-space:nowrap;$font">} . _esc($_) . '</th>'
    } @hdr ) . '</tr>';
    my $i = 0; my $tbody = '';
    for my $r ( sort { "$a->{cat}|$a->{name}" cmp "$b->{cat}|$b->{name}" } @rows ) {
        my $k  = "$r->{cat}|$r->{name}";
        my $bg = $ZEBRA[ $i++ % 2 ];
        my $mark = $addedk{$k}   ? qq{<span style="color:#2e7d32;font-weight:700">NEW</span>}
                 : $changedk{$k} ? qq{<span style="color:#2451c4;font-weight:700">CHANGED</span>}
                 : '';
        my @c = ( _esc( $r->{cat} ), '<code>' . _esc( $r->{name} ) . '</code>',
                  _ssh_tier( $r->{tier} ), _esc( $r->{since} ), _esc( $r->{reason} ), $mark );
        $tbody .= qq{<tr bgcolor="$bg" style="background-color:$bg;">}
            . join( '', map { qq{<td bgcolor="$bg" style="background-color:$bg;padding:4px 10px;vertical-align:top;$font font-size:12px;">$_</td>} } @c )
            . "</tr>\n";
    }
    return qq{<div style="$font font-size:13px;font-weight:600;color:#1f4e79;padding:10px 0 4px;">Full table (} . scalar @rows . qq{ algorithms)</div>}
        . qq{<table width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;$font">}
        . $thead . $tbody . qq{</table>};
}
