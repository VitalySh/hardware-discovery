#!/bin/sh
# Signs a standalone PXE/iPXE vmlinuz (or EFI binary) with a custom MOK/DB keypair using sbsign.
# Usage: scripts/sign-efi.sh <input-efi-or-vmlinuz> <key.pem> <cert.pem> [output-path]
set -eu

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
    echo "Usage: $0 <input-efi-or-vmlinuz> <key.pem> <cert.pem> [output-path]" >&2
    exit 1
fi

INPUT="$1"
KEY="$2"
CERT="$3"
OUTPUT="${4:-${INPUT}.signed}"

if ! command -v sbsign >/dev/null 2>&1; then
    echo "error: sbsign not found (install sbsigntool / sbsigntools)" >&2
    exit 1
fi

sbsign --key "$KEY" --cert "$CERT" --output "$OUTPUT" "$INPUT"
echo "Signed $INPUT -> $OUTPUT"
