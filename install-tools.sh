#!/usr/bin/env bash
# Optional basic system tools. Review this script, then run explicitly.
set -euo pipefail
if command -v apt-get >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y file binutils libimage-exiftool-perl poppler-utils openssl tesseract-ocr tesseract-ocr-eng python3-pil
elif command -v dnf >/dev/null; then
  sudo dnf install -y file binutils perl-Image-ExifTool poppler-utils openssl tesseract tesseract-langpack-eng python3-pillow
else
  echo 'Install file, binutils, ExifTool, Poppler, OpenSSL, Tesseract (English), and Pillow using your system package manager.'
  exit 1
fi
python3 -m ctf_workbench doctor
