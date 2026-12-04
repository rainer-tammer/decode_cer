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
OPENSSL_SHA256="${OPENSSL_SHA256:-}"

OSSL_TARBALL="openssl-${OPENSSL_VERSION}.tar.gz"

echo ">> preparing build context under ./container/build"
# Refresh the staged context from the current sources every run: drop the staged
# app tree and image-config files so a stale Containerfile or app file from a
# previous build can never be reused. Cached downloads (the OpenSSL source and
# cpanm, which live directly under $BUILD) are kept to avoid re-fetching.
rm -rf "$BUILD/app"
rm -f "$BUILD"/Containerfile "$BUILD"/Containerfile.openssl "$BUILD"/entrypoint.sh \
      "$BUILD"/httpd-decode_cer.conf "$BUILD"/openssl.cnf "$BUILD"/openssl-tls-enum.cnf
mkdir -p "$BUILD/app"

echo ">> copying image config into the context"
for f in Containerfile Containerfile.openssl entrypoint.sh httpd-decode_cer.conf \
         openssl.cnf openssl-tls-enum.cnf; do
    cp -f "$HERE/$f" "$BUILD/$f"
done

echo ">> staging application files"
for f in decode_cer.mpl decode_cer.css README.html CHANGELOG.html \
         CONTAINER.install.html prime_trust.pl diag_cache.pl jks_probe.pl; do
    cp -f "$PKG/$f" "$BUILD/app/$f"
done
cp -f "$PKG/js/mermaid.min.js" "$BUILD/app/mermaid.min.js"
echo ">> staging IBM Plex web fonts"
rm -rf "$BUILD/app/fonts"
cp -R "$PKG/fonts" "$BUILD/app/fonts"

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
if [ -n "$OPENSSL_SHA256" ]; then
    echo "   verifying checksum"
    echo "${OPENSSL_SHA256}  $BUILD/$OSSL_TARBALL" | sha256sum -c -
else
    echo "   WARN: OPENSSL_SHA256 not set - skipping checksum verification" >&2
fi

echo ">> staging cpanm"
if   [ -f "$HERE/cpanm" ]; then cp -f "$HERE/cpanm" "$BUILD/cpanm"
elif [ -f "$BUILD/cpanm" ]; then :
else curl -fsSL -o "$BUILD/cpanm" https://cpanmin.us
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
# Containerfile.openssl changes (new enable-/no- flags, a patched build) the tag
# no longer exists and the base image rebuilds; an unchanged recipe reuses it.
# (Old hash-tagged base images are left in place; `podman image prune` clears
# any that are no longer referenced.)
RECIPE_HASH=""
if command -v sha256sum >/dev/null 2>&1; then
    RECIPE_HASH="$(sha256sum "$BUILD/Containerfile.openssl" | cut -c1-12)"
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
