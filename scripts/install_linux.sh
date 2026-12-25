#!/usr/bin/env bash
# Install BridgeLink Linux companion binaries, icons, desktop entry, and systemd user unit.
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
ICON_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/icons/hicolor/scalable/apps"
APP_DIR="${XDG_DATA_HOME:-${HOME}/.local/share}/applications"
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

install_bin() {
    local src="$1"
    local name
    name="$(basename "$src")"
    local dst="${BIN_DIR}/${name}"
    if [[ "${USE_COPY}" -eq 1 ]]; then
        run_cmd install -m 0755 "$src" "$dst"
    else
        run_cmd ln -sfn "$src" "$dst"
    fi
}

echo "BridgeLink Linux Installer"
echo "  repo:    ${REPO_ROOT}"
echo "  bin:     ${BIN_DIR}"
echo "  icons:   ${ICON_DIR}"
echo "  desktop: ${APP_DIR}"
echo "  systemd: ${SYSTEMD_USER_DIR}"
if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "  mode:    dry-run"
fi

run_cmd mkdir -p "${BIN_DIR}" "${ICON_DIR}" "${APP_DIR}" "${SYSTEMD_USER_DIR}"

# Executables
install_bin "${REPO_ROOT}/apps/linux/bridgelink-daemon"
install_bin "${REPO_ROOT}/apps/linux/bridgelink-cli"
install_bin "${REPO_ROOT}/apps/linux/bridgelink-desktop"

# SVG icons
run_cmd install -m 0644 "${REPO_ROOT}/brand/icon_master.svg" "${ICON_DIR}/org.bridgelink.desktop.linux.svg"
run_cmd install -m 0644 "${REPO_ROOT}/brand/tray_icon.svg" "${ICON_DIR}/org.bridgelink.desktop.linux-symbolic.svg"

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
