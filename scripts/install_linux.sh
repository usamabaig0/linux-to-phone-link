#!/usr/bin/env bash
# Install Linux to Phone Link companion binaries, icons, desktop entry, and systemd user unit.
# Usage: ./scripts/install_linux.sh [--dry-run] [--copy]

set -euo pipefail

DRY_RUN=0
USE_COPY=0

for arg in "$@"; do
    case "$arg" in
        --dry-run)
            DRY_RUN=1
            ;;
        --copy)
            USE_COPY=1
            ;;
        -h|--help)
            echo "Usage: $0 [--dry-run] [--copy]"
            echo "  --dry-run  Print planned installation actions without modifying files."
            echo "  --copy     Copy executables instead of symlinking from the repo."
            exit 0
            ;;
        *)
            echo "Unknown option: $arg" >&2
            exit 2
            ;;
    esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

BIN_DIR="${XDG_BIN_HOME:-${HOME}/.local/bin}"
DATA_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}"
ICON_DIR="${DATA_DIR}/icons/hicolor/scalable/apps"
APP_DIR="${DATA_DIR}/applications"
BUNDLE_DIR="${DATA_DIR}/bridgelink/app"
SYSTEMD_USER_DIR="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"

run_cmd() {
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run]'
        for token in "$@"; do
            printf ' %q' "$token"
        done
        printf '\n'
    else
        "$@"
    fi
}

install_copy_bundle() {
    run_cmd rm -rf "${BUNDLE_DIR}"
    run_cmd mkdir -p "${BUNDLE_DIR}/apps" "${BUNDLE_DIR}/adapters" "${BUNDLE_DIR}/core" "${BUNDLE_DIR}/brand"
    run_cmd install -m 0644 "${REPO_ROOT}/brand_config.json" "${BUNDLE_DIR}/brand_config.json"
    run_cmd cp -a "${REPO_ROOT}/brand/." "${BUNDLE_DIR}/brand/"
    run_cmd cp -a "${REPO_ROOT}/core/." "${BUNDLE_DIR}/core/"
    run_cmd cp -a "${REPO_ROOT}/adapters/." "${BUNDLE_DIR}/adapters/"
    run_cmd cp -a "${REPO_ROOT}/apps/linux" "${BUNDLE_DIR}/apps/linux"
    if [[ "${DRY_RUN}" -eq 0 ]]; then
        chmod 0755 \
            "${BUNDLE_DIR}/apps/linux/bridgelink-daemon" \
            "${BUNDLE_DIR}/apps/linux/bridgelink-cli" \
            "${BUNDLE_DIR}/apps/linux/bridgelink-desktop"
    fi
}

install_wrapper() {
    local name="$1"
    local target="${BUNDLE_DIR}/apps/linux/${name}"
    local dst="${BIN_DIR}/${name}"
    if [[ "${DRY_RUN}" -eq 1 ]]; then
        printf '[dry-run] write-wrapper %q -> %q\n' "$dst" "$target"
    else
        local tmp
        tmp="$(mktemp "${BIN_DIR}/.${name}.XXXXXX")"
        cat > "$tmp" <<EOF
#!/usr/bin/env bash
exec "${target}" "\$@"
EOF
        chmod 0755 "$tmp"
        mv -f "$tmp" "$dst"
    fi
}

install_bin() {
    local src="$1"
    local name
    name="$(basename "$src")"
    local dst="${BIN_DIR}/${name}"
    if [[ "${USE_COPY}" -eq 1 ]]; then
        install_wrapper "$name"
    else
        run_cmd ln -sfn "$src" "$dst"
    fi
}

echo "Linux to Phone Link Installer"
echo "  repo:    ${REPO_ROOT}"
echo "  bin:     ${BIN_DIR}"
echo "  icons:   ${ICON_DIR}"
echo "  desktop: ${APP_DIR}"
echo "  systemd: ${SYSTEMD_USER_DIR}"
if [[ "${USE_COPY}" -eq 1 ]]; then
    echo "  bundle:  ${BUNDLE_DIR}"
fi
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  mode:    dry-run"
fi

run_cmd mkdir -p "${BIN_DIR}" "${ICON_DIR}" "${APP_DIR}" "${SYSTEMD_USER_DIR}"

# Self-contained bundle when --copy is requested
if [[ "${USE_COPY}" -eq 1 ]]; then
    install_copy_bundle
fi

# Executables
install_bin "${REPO_ROOT}/apps/linux/bridgelink-daemon"
install_bin "${REPO_ROOT}/apps/linux/bridgelink-cli"
install_bin "${REPO_ROOT}/apps/linux/bridgelink-desktop"

# PNG icons (flagship rendered icon set)
for size in 48 64 128 256 512; do
    PNG_SRC="${REPO_ROOT}/brand/linux_to_phone_link_${size}.png"
    PNG_DIR="${DATA_DIR}/icons/hicolor/${size}x${size}/apps"
    if [[ -f "${PNG_SRC}" ]]; then
        run_cmd mkdir -p "${PNG_DIR}"
        run_cmd install -m 0644 "${PNG_SRC}" "${PNG_DIR}/org.bridgelink.desktop.linux.png"
    fi
done

# SVG icons (scalable fallback and symbolic tray icon)
if [[ -f "${REPO_ROOT}/brand/icon_master.svg" ]]; then
    run_cmd install -m 0644 "${REPO_ROOT}/brand/icon_master.svg" "${ICON_DIR}/org.bridgelink.desktop.linux.svg"
fi
if [[ -f "${REPO_ROOT}/brand/tray_icon.svg" ]]; then
    run_cmd install -m 0644 "${REPO_ROOT}/brand/tray_icon.svg" "${ICON_DIR}/org.bridgelink.desktop.linux-symbolic.svg"
fi

# FreeDesktop .desktop entry
run_cmd install -m 0644 \
    "${REPO_ROOT}/apps/linux/packaging/org.bridgelink.desktop.linux.desktop" \
    "${APP_DIR}/org.bridgelink.desktop.linux.desktop"

# systemd --user service unit
run_cmd install -m 0644 \
    "${REPO_ROOT}/apps/linux/packaging/bridgelink-daemon.service" \
    "${SYSTEMD_USER_DIR}/bridgelink-daemon.service"

if command -v update-desktop-database >/dev/null 2>&1; then
    run_cmd update-desktop-database "${APP_DIR}" || true
fi

if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    run_cmd gtk-update-icon-cache -f -t "${XDG_DATA_HOME:-${HOME}/.local/share}/icons/hicolor" || true
fi

if command -v systemctl >/dev/null 2>&1; then
    run_cmd systemctl --user daemon-reload || true
fi

echo "Done."
echo "Next steps:"
echo "  systemctl --user enable --now bridgelink-daemon.service"
echo "  bridgelink-desktop"
