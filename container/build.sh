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
#   WITH_JAVA=1 ./build.sh          # include a JRE to read JKS keystores      #
#   OPENSSL_SHA256=<hex> ./build.sh # verify the OpenSSL tarball checksum      #
#                                                                              #
# Drop your own openssl-3.5.9.tar.gz into ./container to use it as-is (e.g. the#
# exact source you already trust on AIX); otherwise it is downloaded.          #
#------------------------------------------------------------------------------#
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
PKG="$(cd "$HERE/.." && pwd)"
BUILD="$HERE/build"

IMAGE="${IMAGE:-decode_cer}"
# Default the tag to the application version ($VERSION in decode_cer.mpl) so the
# image tag tracks the source and cannot drift. Override with TAG=... if needed.
TAG="${TAG:-$(awk -F"'" '/^our \$VERSION/{print $2; exit}' "$PKG/decode_cer.mpl")}"
: "${TAG:=1.0.5}"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.9}"
WITH_JAVA="${WITH_JAVA:-0}"
BASE_IMAGE="${BASE_IMAGE:-registry.access.redhat.com/ubi9/ubi:latest}"
OPENSSL_SHA256="${OPENSSL_SHA256:-}"

OSSL_TARBALL="openssl-${OPENSSL_VERSION}.tar.gz"

echo ">> preparing build context under ./container/build"
mkdir -p "$BUILD/app"

echo ">> copying image config into the context"
for f in Containerfile entrypoint.sh httpd-decode_cer.conf openssl.cnf; do
    cp -f "$HERE/$f" "$BUILD/$f"
done

echo ">> staging application files"
for f in decode_cer.mpl decode_cer.css decode_cer.svg decode_cer-50.png \
         decode_cer-100.png README.html CHANGELOG.html CONTAINER.install.html \
         prime_trust.pl diag_cache.pl jks_probe.pl; do
    cp -f "$PKG/$f" "$BUILD/app/$f"
done
cp -f "$PKG/js/mermaid.min.js" "$BUILD/app/mermaid.min.js"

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

echo ">> podman build ${IMAGE}:${TAG} (WITH_JAVA=${WITH_JAVA})"
podman build \
    --build-arg "BASE_IMAGE=${BASE_IMAGE}" \
    --build-arg "OPENSSL_VERSION=${OPENSSL_VERSION}" \
    --build-arg "WITH_JAVA=${WITH_JAVA}" \
    -t "${IMAGE}:${TAG}" \
    -t "${IMAGE}:latest" \
    -f "$BUILD/Containerfile" \
    "$BUILD"

echo ">> done: ${IMAGE}:${TAG}"
echo "   next: provision cfg + TLS + trust dir, then run (see CONTAINER.install.md)"
