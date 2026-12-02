# Sourced by build.sh / install.sh / configure.sh. Refuses to run the container
# tooling unless the host is Linux with a Quadlet-capable podman, so a native
# (e.g. AIX) checkout fails fast with a clear message instead of deep inside a
# podman/dnf/systemctl call. Override nothing here - fix the host instead.
_os="$(uname -s 2>/dev/null || echo unknown)"
if [ "$_os" != "Linux" ]; then
    echo "error: the container tooling (make container*) requires Linux + podman." >&2
    echo "       This host is '$_os'. The native install uses no containers -" >&2
    echo "       see INSTALL / README for the native (non-container) setup." >&2
    exit 1
fi
if ! command -v podman >/dev/null 2>&1; then
    echo "error: 'podman' was not found on PATH." >&2
    echo "       Install it first (CONTAINER.install.md section 2.1), then retry." >&2
    exit 1
fi
# Quadlet needs podman >= 4.4; warn rather than hard-fail (the classic systemd
# unit in CONTAINER.install.md 8.1 works on older podman).
_pv="$(podman version --format '{{.Client.Version}}' 2>/dev/null || true)"
case "$_pv" in
    ''|0.*|1.*|2.*|3.*|4.0.*|4.1.*|4.2.*|4.3.*)
        echo "warning: podman '${_pv:-unknown}' is older than 4.4 - Quadlet units may not work." >&2
        echo "         Use the classic systemd unit (CONTAINER.install.md 8.1) on old podman." >&2
        ;;
esac
