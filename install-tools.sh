#!/usr/bin/env bash
# Optional basic system tools. Review this script, then run explicitly.
set -euo pipefail
if command -v apt-get >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y file binutils libimage-exiftool-perl poppler-utils openssl
elif command -v dnf >/dev/null; then
  sudo dnf install -y file binutils perl-Image-ExifTool poppler-utils openssl
else
  echo 'Install file, binutils, ExifTool, Poppler, and OpenSSL using your system package manager.'
  exit 1
fi
python3 -m ctf_workbench doctor
