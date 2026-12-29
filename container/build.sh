#!/bin/sh
#------------------------------------------------------------------------------#
# build.sh - build the decode_cer container image with Podman (RHEL/SLES host) #
#                                                                              #
# Assembles a self-contained build context under ./container/build (app files, #
# the OpenSSL 3.5.9 source, cpanm, and the image's config files), then runs    #
# `podman build`. The source dir (./container) stays clean; everything         #
# generated lives under ./container/build, which is safe to delete.            #
#                                                                              #
# Usually invoked as `make container`. Direct use:                             #
#   ./build.sh                      # build :<version> (and :latest)           #
#   WITH_JAVA=0 ./build.sh          # omit the JRE (no JKS tab, smaller image) #
#   OPENSSL_SHA256=<hex> ./build.sh # verify the OpenSSL tarball checksum      #
#                                                                              #
# Drop your own openssl-3.5.9.tar.gz into ./container to use it as-is (e.g. the#
# exact source you already trust on AIX); otherwise it is downloaded.          #
#------------------------------------------------------------------------------#
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/preflight.sh"                 # refuse non-Linux / no-podman hosts (e.g. AIX)
PKG="$(cd "$HERE/.." && pwd)"
BUILD="$HERE/build"

IMAGE="${IMAGE:-decode_cer}"
# Default the tag to the application version ($VERSION in decode_cer.mpl) so the
# image tag tracks the source and cannot drift. Override with TAG=... if needed.
TAG="${TAG:-$(awk -F"'" '/^our \$VERSION/{print $2; exit}' "$PKG/decode_cer.mpl")}"
: "${TAG:=1.0.9}"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.9}"
WITH_JAVA="${WITH_JAVA:-1}"
BASE_IMAGE="${BASE_IMAGE:-registry.access.redhat.com/ubi9/ubi:latest}"

# S8: pin the base image to an immutable digest so every layer builds against a
# known ubi9 snapshot - reproducible, and immune to a moved :latest tag. This is
# automatic on every `make container` / build.sh run:
#   - a BASE_IMAGE already given as ...@sha256:<hex> is used verbatim (no lookup);
#   - a tag (the default :latest, or any BASE_IMAGE=...:<tag>) is pulled and
#     resolved to its current registry digest, then pinned for this build;
#   - PIN_BASE=0 disables it (build straight from the tag - e.g. an air-gapped
#     host with a locally tagged base image that has no RepoDigest).
# A tag that cannot be resolved (no registry access, or a local-only image with
# no RepoDigest) is a warning, not an error: the build falls back to the tag.
pin_base_image() {
    case "$BASE_IMAGE" in
        *@sha256:*)
            echo ">> base image already digest-pinned: $BASE_IMAGE"
            return 0
            ;;
    esac
    if [ "${PIN_BASE:-1}" = "0" ]; then
        echo ">> base image pinning disabled (PIN_BASE=0): $BASE_IMAGE"
        return 0
    fi
    echo ">> resolving base image digest for $BASE_IMAGE"
    if ! podman pull -q "$BASE_IMAGE" >/dev/null 2>&1; then
        echo "   (registry pull failed; trying a local copy of $BASE_IMAGE)"
    fi
    _pinned="$(podman image inspect "$BASE_IMAGE" \
                 --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' 2>/dev/null || true)"
    if [ -n "$_pinned" ]; then
        BASE_IMAGE="$_pinned"
        echo "   pinned: $BASE_IMAGE"
    else
        echo "   WARNING: could not resolve a digest; building from the tag $BASE_IMAGE" >&2
    fi
    return 0
}
pin_base_image

# S8: known-good OpenSSL source checksums (from the openssl.org release .sha256
# files). The download is ALWAYS verified: OPENSSL_SHA256 wins when set, else the
# built-in value for OPENSSL_VERSION is used, and an unknown version with no
# OPENSSL_SHA256 is a hard error - the tarball is never built unverified.
known_openssl_sha256() {
    case "$1" in
        3.5.9) echo 603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a ;;
        *)     echo '' ;;
    esac
}
OPENSSL_SHA256="${OPENSSL_SHA256:-$(known_openssl_sha256 "$OPENSSL_VERSION")}"

OSSL_TARBALL="openssl-${OPENSSL_VERSION}.tar.gz"

echo ">> preparing build context under ./container/build"
# Refresh the staged context from the current sources every run: drop the staged
# app tree and image-config files so a stale Containerfile or app file from a
# previous build can never be reused. Cached downloads (the OpenSSL source and
# cpanm, which live directly under $BUILD) are kept to avoid re-fetching.
rm -rf "$BUILD/app"
rm -f "$BUILD"/Containerfile "$BUILD"/Containerfile.openssl "$BUILD"/entrypoint.sh \
      "$BUILD"/httpd-decode_cer.conf "$BUILD"/openssl.cnf "$BUILD"/openssl-tls-enum.cnf \
      "$BUILD"/decode_cer.base.cfg
mkdir -p "$BUILD/app"

echo ">> copying image config into the context"
for f in Containerfile Containerfile.openssl entrypoint.sh httpd-decode_cer.conf \
         openssl.cnf decode_cer.base.cfg; do
    cp -f "$HERE/$f" "$BUILD/$f"
done
# The TLS-enum probe config is the canonical top-level sample (shipped for
# system-OpenSSL native installs); the image reuses the same bytes.
cp -f "$PKG/openssl-tls-enum.cnf" "$BUILD/openssl-tls-enum.cnf"

echo ">> staging application files"
for f in decode_cer.mpl decode_cer.css favicon.ico README.html CHANGELOG.html \
         CONTAINER.install.html help-pdf.html prime_trust.pl diag_cache.pl jks_probe.pl; do
    cp -f "$PKG/$f" "$BUILD/app/$f"
done
cp -f "$PKG/js/mermaid.min.js" "$BUILD/app/mermaid.min.js"
echo ">> staging printable A3 diagram PDFs (help/)"
rm -rf "$BUILD/app/help"
mkdir -p "$BUILD/app/help"
cp -f "$PKG/help/"*.a3.pdf "$BUILD/app/help/"
echo ">> staging IBM Plex web fonts"
rm -rf "$BUILD/app/fonts"
cp -R "$PKG/fonts" "$BUILD/app/fonts"

# SSH cipher test: ship the ratings table and its generator into the image.
mkdir -p "$BUILD/app/data" "$BUILD/app/tools"
cp -f "$PKG/data/ssh_audit_db.txt"      "$BUILD/app/data/ssh_audit_db.txt"
cp -f "$PKG/tools/gen_ssh_audit_db.pl"  "$BUILD/app/tools/gen_ssh_audit_db.pl"

echo ">> staging OpenSSL ${OPENSSL_VERSION} source"
if   [ -f "$HERE/$OSSL_TARBALL" ]; then
    echo "   using ./container/$OSSL_TARBALL"
    cp -f "$HERE/$OSSL_TARBALL" "$BUILD/$OSSL_TARBALL"
elif [ -f "$BUILD/$OSSL_TARBALL" ]; then
    echo "   using cached build/$OSSL_TARBALL"
else
    echo "   downloading $OSSL_TARBALL"
    curl -fsSL -o "$BUILD/$OSSL_TARBALL" \
        "https://github.com/openssl/openssl/releases/download/openssl-${OPENSSL_VERSION}/${OSSL_TARBALL}"
fi
if [ -z "$OPENSSL_SHA256" ]; then
    echo "ERROR: no known SHA-256 for OpenSSL ${OPENSSL_VERSION}; refusing to build" >&2
    echo "       an unverified tarball. Set OPENSSL_SHA256=<hex> (from the" >&2
    echo "       openssl.org release .sha256 file) or add it to known_openssl_sha256()." >&2
    exit 1
fi
echo "   verifying checksum"
echo "${OPENSSL_SHA256}  $BUILD/$OSSL_TARBALL" | sha256sum -c -

echo ">> staging cpanm"
# S8: prefer a vetted local cpanm checked in beside this script; the unverified
# network bootstrap from cpanmin.us is only a last resort and is flagged loudly.
# To pin it: curl -fsSL https://cpanmin.us -o container/cpanm, review it, commit.
if   [ -f "$HERE/cpanm" ]; then cp -f "$HERE/cpanm" "$BUILD/cpanm"
elif [ -f "$BUILD/cpanm" ]; then :
else
    echo "   WARN: no vetted container/cpanm found - bootstrapping from cpanmin.us" >&2
    echo "         UNVERIFIED. Stage a reviewed copy at container/cpanm to pin it." >&2
    curl -fsSL -o "$BUILD/cpanm" https://cpanmin.us
fi

# Pin the mtime of the large COPY'd inputs to a fixed timestamp. Classic buildah
# (the engine behind `podman build`) keys the COPY-layer cache partly on mtime,
# so a re-staged - but byte-identical - OpenSSL tarball would otherwise bust that
# layer and force OpenSSL to RECOMPILE from scratch on every build (minutes). A
# constant mtime keeps the COPY layer, and the expensive compile layer beneath
# it, cache-stable across rebuilds. Harmless if the engine is content-addressed.
for f in "$BUILD/$OSSL_TARBALL" "$BUILD/cpanm"; do
    [ -f "$f" ] && touch -d '2020-01-01T00:00:00Z' "$f" 2>/dev/null || true
done

# --format docker: the Containerfile has a HEALTHCHECK, which the default OCI
# image format silently drops ("HEALTHCHECK is not supported for OCI image
# format"). Building in docker format bakes it in so `podman run`, the classic
# systemd unit and Quadlet all honour it. (podman kube play uses the manifest's
# own livenessProbe instead, so it works either way.) Override with
# BUILD_FORMAT=oci if you deliberately want an OCI image and no HEALTHCHECK.
BUILD_FORMAT="${BUILD_FORMAT:-docker}"

# OpenSSL is compiled ONCE into its own base image and reused on every app
# rebuild (the main Containerfile COPY --from's it). It is (re)built only when
# missing - first build, an OPENSSL_VERSION bump, or a change to the build RECIPE
# (Containerfile.openssl, e.g. new Configure flags) - or when you force it with
# REBUILD_OPENSSL=1. This is what keeps `make container` from recompiling OpenSSL
# every time, while still rebuilding automatically when the recipe really changed.
#
# The recipe is folded into the image tag as a short content hash, so the moment
# Containerfile.openssl changes (new enable-/no- flags, a patched build) - or the
# base image FAMILY changes (e.g. ubi9 -> ubi10) - the tag no longer exists and
# the base image rebuilds; an unchanged recipe and base family reuse it.
#
# The hash deliberately uses the base image's repo:tag WITHOUT its @sha256:...
# digest. PIN_BASE (on by default) re-resolves "ubi9/ubi:latest" to its current
# digest on every run, and that digest moves whenever Red Hat ships a UBI patch
# (often). Folding the digest in would then force a multi-minute OpenSSL recompile
# on an otherwise-unchanged build - which is exactly what we want to avoid. OpenSSL
# stays ABI-compatible across UBI patch updates, so reusing it is safe; the main
# app image still builds on the freshly-pinned digest. Force a recompile with
# REBUILD_OPENSSL=1 (e.g. after a base major bump you want baked into OpenSSL).
# (Old hash-tagged base images are left in place; `podman image prune` clears
# any that are no longer referenced.)
BASE_ID="${BASE_IMAGE%%@sha256:*}"     # repo:tag without the volatile pinned digest
RECIPE_HASH=""
if command -v sha256sum >/dev/null 2>&1; then
    RECIPE_HASH="$( { cat "$BUILD/Containerfile.openssl"; printf '%s\n' "$BASE_ID"; } \
                   | sha256sum | cut -c1-12)"
fi
OPENSSL_IMAGE="localhost/decode_cer-openssl:${OPENSSL_VERSION}${RECIPE_HASH:+-$RECIPE_HASH}"
if [ "${REBUILD_OPENSSL:-0}" = "1" ] || ! podman image exists "$OPENSSL_IMAGE"; then
    echo ">> building OpenSSL base image $OPENSSL_IMAGE (one-time per version)"
    podman build \
        --format "${BUILD_FORMAT}" \
        --build-arg "BASE_IMAGE=${BASE_IMAGE}" \
        --build-arg "OPENSSL_VERSION=${OPENSSL_VERSION}" \
        -t "$OPENSSL_IMAGE" \
        -f "$BUILD/Containerfile.openssl" \
        "$BUILD"
else
    echo ">> reusing OpenSSL base image $OPENSSL_IMAGE (REBUILD_OPENSSL=1 to recompile)"
fi

echo ">> podman build ${IMAGE}:${TAG} (WITH_JAVA=${WITH_JAVA}, format=${BUILD_FORMAT})"
podman build \
    --format "${BUILD_FORMAT}" \
    --build-arg "BASE_IMAGE=${BASE_IMAGE}" \
    --build-arg "OPENSSL_VERSION=${OPENSSL_VERSION}" \
    --build-arg "OPENSSL_IMAGE=${OPENSSL_IMAGE}" \
    --build-arg "WITH_JAVA=${WITH_JAVA}" \
    -t "${IMAGE}:${TAG}" \
    -t "${IMAGE}:latest" \
    -f "$BUILD/Containerfile" \
    "$BUILD"

echo ">> done: ${IMAGE}:${TAG}"
if [ "${WITH_JAVA}" != "1" ]; then
    echo "   note: built WITHOUT Java - the JKS keystore tab will NOT appear."
    echo "         Rebuild with  make container WITH_JAVA=1  (or WITH_JAVA=1 ./build.sh)"
    echo "         to include a JRE and enable it."
fi
echo "   next: provision cfg + TLS + trust dir, then run (see CONTAINER.install.md)"
