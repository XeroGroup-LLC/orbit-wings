#!/bin/bash
# Actualiza Orbit Wings a la última release de XeroHost/orbit-wings.
# Uso: curl -fsSL https://raw.githubusercontent.com/XeroHost/orbit-wings/main/update_orbit.sh | sudo bash
# Opcional: WINGS_VERSION=v1.13.6 para instalar una versión concreta.

set -euo pipefail

REPO="XeroHost/orbit-wings"
BIN="/usr/local/bin/wings"

if [ "$(id -u)" -ne 0 ]; then
    echo "Ejecuta este script como root." >&2
    exit 1
fi

case "$(uname -m)" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) echo "Arquitectura no soportada: $(uname -m)" >&2; exit 1 ;;
esac

if [ -n "${WINGS_VERSION:-}" ]; then
    URL="https://github.com/${REPO}/releases/download/${WINGS_VERSION}/wings_linux_${ARCH}"
else
    URL="https://github.com/${REPO}/releases/latest/download/wings_linux_${ARCH}"
fi

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

echo "Descargando Wings (${ARCH}) desde ${URL}..."
curl -fL --retry 3 -o "$TMP" "$URL"
chmod 755 "$TMP"

NEW_VERSION="$("$TMP" version 2>/dev/null | head -n1 | awk '{print $2}')"
if [ -z "$NEW_VERSION" ]; then
    echo "El binario descargado no es válido; no se cambió nada." >&2
    exit 1
fi

CUR_VERSION=""
if [ -x "$BIN" ]; then
    CUR_VERSION="$("$BIN" version 2>/dev/null | head -n1 | awk '{print $2}' || true)"
fi

if [ "$CUR_VERSION" = "$NEW_VERSION" ] && [ -z "${FORCE:-}" ]; then
    echo "Wings ya está en ${CUR_VERSION}; nada que hacer."
    exit 0
fi

echo "Actualizando Wings ${CUR_VERSION:-(no instalado)} -> ${NEW_VERSION}..."

if [ -f "$BIN" ]; then
    cp -p "$BIN" "${BIN}.bak"
fi

systemctl stop wings 2>/dev/null || true
install -m 755 "$TMP" "$BIN"
systemctl start wings

sleep 5
if ! systemctl is-active --quiet wings; then
    echo "Wings no arrancó con ${NEW_VERSION}." >&2
    if [ -f "${BIN}.bak" ]; then
        echo "Restaurando la versión anterior (${CUR_VERSION})..." >&2
        install -m 755 "${BIN}.bak" "$BIN"
        systemctl restart wings || true
    fi
    echo "Revisa: journalctl -u wings -n 50 --no-pager" >&2
    exit 1
fi

echo "Wings ${NEW_VERSION} instalado y en ejecución 🚀"
