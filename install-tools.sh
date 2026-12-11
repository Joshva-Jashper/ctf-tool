#!/usr/bin/env bash
# Install supported analyzers from OS repositories and upstream tool projects.
# Review this script before running: system installs use sudo; --all adds a local virtualenv.
set -euo pipefail

INSTALL_PYTHON_EXTRAS=0
case "${1:-}" in
  '') ;;
  --all) INSTALL_PYTHON_EXTRAS=1 ;;
  *) echo 'Usage: ./install-tools.sh [--all]' >&2; exit 2 ;;
esac

if command -v apt-get >/dev/null; then
  sudo apt-get update
  sudo apt-get install -y \
    file binutils libimage-exiftool-perl poppler-utils openssl \
    tesseract-ocr tesseract-ocr-eng python3-pil \
    binwalk radare2 tshark ruby ruby-dev python3-venv
elif command -v dnf >/dev/null; then
  sudo dnf install -y \
    file binutils perl-Image-ExifTool poppler-utils openssl \
    tesseract tesseract-langpack-eng python3-pillow python3-virtualenv
  if ! sudo dnf install -y binwalk radare2 wireshark-cli ruby ruby-devel; then
    echo 'Some optional system tools are unavailable from enabled DNF repositories.' >&2
  fi
else
  echo 'Install file, binutils, ExifTool, Poppler, OpenSSL, Tesseract, Pillow, Binwalk, radare2, TShark, and Ruby using your package manager.'
  exit 1
fi

if command -v gem >/dev/null; then
  if ! command -v zsteg >/dev/null; then
    sudo gem install zsteg --no-document
  fi
fi

if (( INSTALL_PYTHON_EXTRAS )); then
  python3 -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -e '.[extras,ocr]'
  .venv/bin/python -m pip install \
    'git+https://github.com/RsaCtfTool/RsaCtfTool.git@7b0dc136f3c4c5ac6f28bd57a90f6a28b51d89ac'
  export PATH="$PWD/.venv/bin:$PATH"
  .venv/bin/python -m ctf_workbench doctor
else
  python3 -m ctf_workbench doctor
fi
