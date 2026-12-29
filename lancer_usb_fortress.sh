#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -x "${SCRIPT_DIR}/usb_fortress" ]]; then
    exec "${SCRIPT_DIR}/usb_fortress" "$@"
elif [[ -x "${SCRIPT_DIR}/target/release/usb_fortress" ]]; then
    exec "${SCRIPT_DIR}/target/release/usb_fortress" "$@"
else
    echo "Binaire introuvable. Compilation en cours..."
    (cd "${SCRIPT_DIR}" && cargo build --release)
    exec "${SCRIPT_DIR}/target/release/usb_fortress" "$@"
fi
