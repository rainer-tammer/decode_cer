#!/bin/sh
# gen-help-pdf.sh - regenerate the printable A3 diagram PDFs under ./help from
# the ```mermaid blocks in README.md. One PDF per diagram, each a single A3 page
# (portrait/landscape chosen from the diagram's aspect ratio) with a title header
# and a version footer.
#
# README.md is the SINGLE SOURCE OF TRUTH for the diagrams; these PDFs are a
# pre-generated convenience for printing. The normal docs build (make doc /
# render-doc.pl) does NOT produce or need them - render-doc.pl is core-Perl only
# and embeds the mermaid source for the browser to draw. Run this only to refresh
# ./help/*.pdf after the README diagrams change.
#
# PREREQUISITES (a dev/build host only - NOT AIX/SLES/the container runtime):
#   - mermaid-cli (mmdc):   npm install -g @mermaid-js/mermaid-cli@12.2.0
#       (pinned; bundles mermaid 12.4.x, matching the client js/mermaid.min.js)
#   - a Chrome/Chromium:    google-chrome | chromium | chromium-browser | chrome
#   - perl (core modules):  already required by the project
# See help-pdf.md for the full write-up.
#
# Guarded: if mmdc or Chrome is missing it prints a notice and exits 0 (skip), so
# `make help-pdf` never breaks a build on a host without the tooling.
#
# Env overrides: MMDC=/path/to/mmdc  CHROME=/path/to/chrome
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/.." && pwd)
readme="$root/README.md"
outdir="$root/help"

# Ordered list of the README mermaid blocks: "slug|A3 title".
# ONE entry per ```mermaid block, in document order. Update this (and the links
# in README.md) when a diagram is added, removed or reordered. The number in a
# slug is the file's stable name, not its position: README.md describes the
# tools first (Cisco 11, JWK 08, JWT 13, OpenPGP 12 and 14, cipher rating 09),
# then the checks (01 to 07) and, with the setup, CRL priming (10).
set -- \
  "11-cisco-extraction|Cisco configuration certificate extraction" \
  "08-jwk-jwks-decode|JWK / JWKS decode" \
  "13-jwt-jws-decode|JWT / JWS decode" \
  "12-openpgp-key-decode|OpenPGP key decode" \
  "14-openpgp-signature-verify|OpenPGP signature verification" \
  "09-cipher-rating|Cipher-suite rating (Mozilla SST) - per-suite verdict" \
  "01-input-pipeline|Input pipeline" \
  "02-chain-building|Chain building & cache completion (AIA)" \
  "03-revocation-crl|Revocation - CRL" \
  "04-revocation-ocsp|Revocation - OCSP" \
  "05-sct-verification|SCT signature verification (Certificate Transparency, RFC 6962)" \
  "06-ct-log-list-prime|CT log list acquisition (prime_trust.pl)" \
  "07-trust-verification|Trust verification & RFC 5280 path validation" \
  "10-crl-priming|CRL priming (prime_trust.pl --crl)"

note() { printf '%s\n' "$*" >&2; }

MMDC=${MMDC:-mmdc}
find_chrome() {
  for c in ${CHROME:-} google-chrome google-chrome-stable chromium chromium-browser chrome; do
    [ -n "$c" ] || continue
    command -v "$c" >/dev/null 2>&1 && { command -v "$c"; return 0; }
  done
  return 1
}

if ! command -v "$MMDC" >/dev/null 2>&1 || ! chrome=$(find_chrome); then
  note "help-pdf: mermaid-cli (mmdc) and/or a Chrome binary not found - skipping."
  note "help-pdf: the committed ./help/*.pdf are used as-is. See help-pdf.md to install the tools."
  exit 0
fi

version=$(sed -n "s/^our \$VERSION *= *'\\([^']*\\)'.*/\\1/p" "$root/decode_cer.mpl" | head -n1)
version=${version:-?}

# drift check: README mermaid-block count vs the list above
total=$(grep -c '^```mermaid[[:space:]]*$' "$readme" 2>/dev/null || true)
count=0; for e in "$@"; do count=$((count+1)); done
[ "$total" = "$count" ] || note "help-pdf: WARNING - README has $total mermaid blocks but this script lists $count; filenames may be stale."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$outdir"

cat > "$work/puppeteer.json" <<JSON
{ "executablePath": "$chrome", "args": ["--no-sandbox"] }
JSON
cat > "$work/mermaid.json" <<'JSON'
{ "theme": "default", "flowchart": { "htmlLabels": true, "useMaxWidth": false } }
JSON

# extract the Nth (1-based) ```mermaid block from README -> stdout
extract_block() {
  perl -e '
    my ($file,$want)=@ARGV; open my $f,"<",$file or die $!;
    my ($in,$n)=(0,0);
    while(<$f>){
      if(!$in && /^```mermaid\s*$/){ $in=1; $n++; next }
      if($in && /^```\s*$/){ $in=0; next }
      print if $in && $n==$want;
    }
  ' "$readme" "$1"
}

ok=0
i=0
for e in "$@"; do
  i=$((i+1))
  slug=${e%%|*}; title=${e#*|}
  mmd="$work/$slug.mmd"; svg="$work/$slug.svg"; html="$work/$slug.html"; pdf="$outdir/$slug.a3.pdf"
  extract_block "$i" > "$mmd"
  if [ ! -s "$mmd" ]; then note "help-pdf: block $i ($slug) empty - skipped"; continue; fi
  "$MMDC" -i "$mmd" -o "$svg" -b white -p "$work/puppeteer.json" -c "$work/mermaid.json" >/dev/null 2>&1 \
    || { note "help-pdf: mmdc failed for $slug"; continue; }
  # wrapper HTML: orientation from the SVG aspect ratio, A3 page, header + footer
  TITLE="$title" VER="$version" SVG="$svg" HTML="$html" perl -e '
    my $svg = do { local(@ARGV,$/)=($ENV{SVG}); <> };
    my ($w,$h)=(800,600);
    if   ($svg=~/viewBox="[\d.]+\s+[\d.]+\s+([\d.]+)\s+([\d.]+)"/){ ($w,$h)=($1,$2) }
    elsif($svg=~/\bwidth="([\d.]+)".*?\bheight="([\d.]+)"/s)      { ($w,$h)=($1,$2) }
    my $o = ($h > $w*1.05) ? "portrait" : "landscape";
    my ($t,$v)=($ENV{TITLE},$ENV{VER});
    open my $fh,">",$ENV{HTML} or die $!;
    print $fh <<HTML;
<!doctype html><html><head><meta charset="utf-8"><style>
\@page{size:A3 $o;margin:0;}
html,body{margin:0;padding:0;}
.page{box-sizing:border-box;width:100vw;height:100vh;padding:12mm;display:flex;flex-direction:column;overflow:hidden;font-family:"IBM Plex Sans",Arial,sans-serif;color:#1a2a3a;}
header{flex:0 0 auto;border-bottom:1.5px solid #c9d4df;padding-bottom:6px;margin-bottom:10px;}
header .t{font-size:18pt;font-weight:600;line-height:1.15;}
header .s{font-size:10pt;color:#5a6b7b;margin-top:3px;}
.diagram{flex:1 1 auto;display:flex;align-items:center;justify-content:center;min-height:0;}
.diagram svg{max-width:100% !important;max-height:100% !important;width:auto !important;height:auto !important;}
footer{flex:0 0 auto;border-top:1px solid #d7e0e8;margin-top:10px;padding-top:5px;font-size:8.5pt;color:#7a8794;display:flex;justify-content:space-between;}
</style></head><body><div class="page">
<header><div class="t">$t</div><div class="s">decode_cer $v &middot; Certificate Toolbox &mdash; Validation &amp; check flows</div></header>
<div class="diagram">$svg</div>
<footer><span>decode_cer $v</span><span>A3 $o &middot; generated from README.md</span></footer>
</div></body></html>
HTML
    close $fh;
  '
  "$chrome" --headless=new --no-sandbox --disable-gpu --no-pdf-header-footer \
            --virtual-time-budget=3000 --print-to-pdf="$pdf" "file://$html" >/dev/null 2>&1 \
    || { note "help-pdf: chrome print failed for $slug"; continue; }
  if [ -s "$pdf" ]; then printf '  %-28s -> help/%s\n' "$slug" "$(basename "$pdf")"; ok=$((ok+1)); fi
done

note "help-pdf: wrote $ok PDF(s) to $outdir (decode_cer $version)"
