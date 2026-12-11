# CTF Workbench

A local crypto and reverse-engineering toolkit built for Joshva. Paste encoded text or inspect a challenge file, follow the evidence, and export a JSON report. The core needs only Python 3.10+; Python 3.11 or 3.12 is a practical choice when adding third-party libraries.

## Start

Clone the repository, open a terminal in its folder, and run:

```bash
git clone https://github.com/Joshva-Jashper/ctf-tool.git
cd ctf-tool
python3 -m ctf_workbench doctor
python3 -m ctf_workbench serve
```

Open [http://127.0.0.1:8765/](http://127.0.0.1:8765/) in your browser. The dashboard runs on your own computer and connects automatically. Keep the terminal running; Ctrl+C stops it. Choose another port with `serve --port 8888`.

No API key, account, package installation, or internet connection is required for built-in checks. External tools must be installed separately. Installed tools relevant to the file run by default. Clear the checkbox in **Optional external tools** for a Python-only scan. After restarting the server, click **Analyze file** to reconnect automatically.

## What works

| Area | Built-in checks | Result |
| --- | --- | --- |
| Automatic text triage | Base64, Base64url, Base32, Base58, checksum-verified Base58Check, hex, binary and decimal bytes; URL/HTML, hex/octal escapes, uuencode, zlib, Morse, Atbash, reversal, ROT1–25, ROT47 | Ranked candidates with the transformation chain |
| XOR | Single-byte key search and known repeating-key XOR | Text, hex, key, flag candidates |
| Classical crypto | Caesar search and known-key Vigenère encryption/decryption | Candidate plaintext |
| Weak RSA | Small factors below 10000, perfect-square modulus, shared prime with a second modulus, Wiener’s attack, Fermat’s close-factor search, ciphertext GCD, exact low-exponent root | Recovered factors, private exponent when applicable, plaintext candidates |
| Hashes | MD5/SHA-1/SHA-256/SHA-512 length hints; local wordlist matching via CLI | Algorithm-qualified dictionary match, not general hash reversal |
| File analysis | SHA-256, entropy, strings, signature offsets, layered decoding, ZIP/TAR members, embedded gzip/zlib, and PNG text/pixel data | Flag candidates with source, decoding path and offset |
| ELF | Class, architecture ID, entry point, ELF type, GNU_STACK, GNU_RELRO | Protection hints; presence of a symbol or flag is not proof of vulnerability |
| External tools | Type-based automatic selection (including Ghidra when configured), explicit selection, timeouts and output bounds | Per-tool status, command, exit code and captured output |
| Reporting | Browser download or CLI `--out` | Reproducible JSON evidence |

Auto mode does not promise to identify every weakness or solve every challenge. It performs bounded checks and reports coverage. A secure cipher or properly padded RSA will not yield a solution just because the tool ran. Flag detection uses printable `prefix{...}` patterns with a prefix of 2–32 characters; common prefixes include `flag`, `picoCTF`, `HTB`, and `L3m0n`. A custom prefix match is case-sensitive. Flags in other formats require manual inspection. Matches, including plausible decoys, are candidates until the CTF accepts them.

The browser also includes a **Crypto Lab** for automatic decoding (up to five layers, with decoded candidates downloadable as local `.bin` files), textbook RSA triage, known-key XOR, known-key Vigenère, and hash comparison against a wordlist you provide. Inputs are processed by the local server; wordlists are not uploaded to a third-party service. Automatic file checks are read-only transformations and metadata probes: they do not execute challenge binaries or send exploit payloads to targets.

## Tool connections and GitHub projects

These are **real subprocess adapters**. They run if their executable is installed and visible on PATH. Missing tools produce `missing`, not a successful check. Nonzero exits produce `error`. Some versions or file formats may not support a given invocation; inspect the captured output.

| Adapter | Official project | Use |
| --- | --- | --- |
| `file` | https://www.darwinsys.com/file/ | File identification |
| `readelf`, `objdump`, `nm` | https://sourceware.org/binutils/ | ELF metadata, disassembly and symbols |
| `rabin2`, `radare2` | https://github.com/radareorg/radare2 | Binary information and function analysis |
| `ghidra` | https://github.com/NationalSecurityAgency/ghidra | Headless analysis and decompilation through the included Java script |
| `binwalk` | https://github.com/ReFirmLabs/binwalk | Signature scanning; extraction is not enabled |
| `exiftool` | https://exiftool.org/ | Metadata |
| `tesseract` | https://github.com/tesseract-ocr/tesseract | English OCR on PNG and JPEG images, including ZIP and TAR members |
| `zsteg` | https://github.com/zed-0xff/zsteg | PNG/BMP steganography checks |
| `ropgadget` | https://github.com/JonathanSalwan/ROPgadget | ROP gadget listing |
| `pdfinfo`, `pdftotext` | https://poppler.freedesktop.org/ | PDF metadata and searchable text |
| `strings` | https://sourceware.org/binutils/ | Printable binary strings and their file offsets |
| `openssl` | https://docs.openssl.org/3.0/man1/openssl-pkey/ | PEM public-key metadata |
| `tshark` | https://www.wireshark.org/ | Capture summaries with name resolution disabled |
| `rsactftool` | https://github.com/RsaCtfTool/RsaCtfTool | Wiener attack on an uploaded RSA public-key file |

Companions are distinguished from runnable adapters:

- [CyberChef](https://gchq.github.io/CyberChef/): browser companion; not embedded or called by the core.
- [pwntools](https://github.com/Gallopsled/pwntools): installation detection and the static `examples/pwntools_inspect.py` helper.
- [angr](https://github.com/angr/angr): installation detection and the opt-in `examples/angr_solve.py` symbolic-execution template; provide success/failure addresses from your analysis.
- [pwndbg](https://github.com/pwndbg/pwndbg): debugger companion; not launched automatically.
- RsaCtfTool supports many additional attacks beyond this adapter. Follow its upstream documentation for those workflows.

The built-in Base58 decoder uses the MIT-licensed Python implementation from [keis/base58 v2.1.1](https://github.com/keis/base58/tree/11c293f4479fafffbc7b766fcb703a835c02dccd). Its source and license ship in `ctf_workbench/_vendor`. The scanner checks individual Bitcoin-alphabet tokens of 8–1024 characters. When the four-byte checksum verifies, it strips the checksum before following the next encoding layer.

## Optional setup on Linux

Review and run `./install-tools.sh --all` to install system analyzers plus the optional Python libraries and RsaCtfTool in `.venv`; `./install-tools.sh` installs system tools only. Both modes use sudo for OS packages. The script uses APT/RubyGems on Ubuntu/Debian and attempts supported DNF packages on Fedora. After `--all`, activate `.venv` before running the workbench so Python adapters are visible. Ghidra remains a separate upstream download because it is a large standalone distribution:

```bash
# Fedora
sudo dnf install file binutils perl-Image-ExifTool poppler-utils openssl tesseract tesseract-langpack-eng python3-pillow
```

If you run the workbench in a virtual environment, install Pillow there with `python -m pip install ".[ocr]"`. OCR uses the local Tesseract executable and its English language data. It reads images up to 12 megapixels and processes up to eight image members per upload within the external-tool time budget. Read the extracted text in the report when a character looks ambiguous.

To install Ghidra, download it from the [official Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases), extract it, and set `GHIDRA_HOME` to the extracted directory. The workbench reports it as available only when the matching Linux native decompiler is present. The official Ghidra 12.2 archive tested on ARM64 here included only an x86_64 Linux decompiler, so headless import could start but decompilation could not; use a matching build or a supported host. For the Python companion libraries, ROPgadget, and the official RsaCtfTool source, use a virtual environment (or run the `--all` installer):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install '.[extras,ocr]'
python -m pip install 'git+https://github.com/RsaCtfTool/RsaCtfTool.git@7b0dc136f3c4c5ac6f28bd57a90f6a28b51d89ac'
python -m ctf_workbench doctor
```

The RsaCtfTool adapter uses only the Wiener attack and does not enable its optional `--sendtofdb` network-reporting switch. Other RsaCtfTool attacks are not exposed by this workbench adapter.

The extras contain pwntools, angr, pyelftools, PyCryptodome and ROPgadget. They are optional; dependency compatibility varies by Python version and platform. They do not install Ghidra, radare2, Binwalk, RsaCtfTool, Ruby zsteg, or Wireshark. Use the official project instructions linked above for those tools. Ghidra also needs the Java version required by your release and a native decompiler built for the current operating system and architecture.

```bash
export GHIDRA_HOME=/absolute/path/to/your/ghidra
python3 -m ctf_workbench tool ghidra ./challenge --timeout 180 --out ghidra.json
```

Ghidra creates a temporary project and prints up to 150 decompiled functions; decompilation is limited to 10 seconds per function and the whole subprocess is bounded by `--timeout`. It does not run the challenge program.

Linux is the primary platform for the external-tool workflow. The standard-library core can also run on other platforms; the installer and Ghidra launcher adapter are Linux-oriented.

## CLI examples

```bash
# Layered decoding: the output preserves the path to each flag candidate
python3 -m ctf_workbench crypto --file examples/layered.txt --depth 3 --out layered-report.json

# Hex-encoded single-byte XOR example
python3 -m ctf_workbench crypto --file examples/xor.txt

# File triage, with type-based automatic external checks
python3 -m ctf_workbench analyze examples/sample.bin --auto-tools --out sample-report.json

# Binary triage with specific adapters
python3 -m ctf_workbench analyze ./challenge --tools readelf objdump nm --out reverse-report.json

# Known toy RSA: recovers factors 61 and 53; plaintext is A
python3 -m ctf_workbench rsa --n 3233 --e 17 --c 2790

# Shared-prime check: supply a second modulus
python3 -m ctf_workbench rsa --n 1000000016000000063 --e 65537 --other-n 1000000040000000231

# Public-key-file adapter (requires installed RsaCtfTool executable)
python3 -m ctf_workbench tool rsactftool ./public.pem --timeout 60

# Known repeating-key XOR and Vigenere
python3 -m ctf_workbench xor --hex 242e232539362731363f --key-hex 42
python3 -m ctf_workbench vigenere 'LXFOPV EF RNHR' --key LEMON

# Local hash/wordlist comparison
python3 -m ctf_workbench hash YOUR_HASH --algorithm sha256 --wordlist words.txt
```

CLI RSA integers accept decimal or `0x` hexadecimal. `--p` or `--q` supplies a known nontrivial factor. This is textbook two-prime RSA arithmetic: padded plaintext is not automatically unpadded, noninvertible exponents are reported, and composite factors do not trigger the two-prime totient formula.

## Find flags in a challenge file

Drop one file into the dashboard and click **Analyze file**. **All checks** is the default.
**Try sample ZIP** scans five archive members. It recovers `flag{follow_the_file}` through Base64 and gzip, and `flag{nested_member}` through Base58Check and Base64. With OCR enabled, it also reads a third candidate from the pixels of `nested.zip → poster.dat`. Each section keeps the same file
and flag search, focuses its evidence panel, and chooses relevant installed adapters automatically when **Optional external tools** is checked. Tool output is also searched for layered flags. The built-in workflow runs with Python alone. The report shows how the uploaded file type was detected. ZIP and TAR entries also show their detected formats, including source types where the extension supports the label. When Poppler tools are enabled and installed, up to eight PDF members are sent to the local text extractor and the recovered text is scanned for layered flags.

| Section | Built-in evidence | Optional tools |
| --- | --- | --- |
| Forensics | File signatures, hashes, ZIP/TAR/gzip/XZ/bzip2 layers, PNG text and common pixel bit streams | file, ExifTool, Poppler, Tesseract, Binwalk, zsteg, tshark |
| Reverse engineering | ELF/PE headers and readable strings | file, readelf, objdump, nm, strings, rabin2 |
| Crypto & decoding | Layered encodings and common text transformations | OpenSSL for PEM public-key metadata |

The text-only and manual cryptography commands remain available in the CLI. To run a file workload from the terminal:

```bash
python -m ctf_workbench analyze challenge.zip --workload forensics --flag-prefix picoCTF --out report.json
```

The prefix is optional and matches case exactly. Omit it to find literal `prefix{...}` patterns.
Use `--no-decode` for raw and UTF-16 flag matching and ZIP metadata. The built-in search works
with no external tool selection.

The scanner checks raw bytes and UTF-16LE/BE, looks for encoded tokens within text,
and follows supported transformations across layers, including bounded embedded gzip and zlib streams. For example, a result can trace
`ZIP member notes.txt → token at byte 14 → Base64 → gzip at byte 0`. The candidate's final
offset is measured within the resulting payload. Archive members are read in memory. Common placeholder bodies such as `censored` appear separately as possible placeholders.

The search combines bounded recursive decoding, as illustrated by
[CyberChef Magic](https://github.com/gchq/CyberChef/wiki/Automatic-detection-of-encoded-data-using-CyberChef-Magic),
with signature-led analysis of embedded streams, as used by
[Binwalk](https://github.com/ReFirmLabs/binwalk). The implementation uses Python's standard library.

## Example reverse engineering workflow

```bash
# Recreate the included toy challenges if desired
python3 examples/make_challenges.py

# Compile the harmless demo, then inspect it without running it
cc -O0 -o /tmp/ctf-demo examples/reverse_demo.c
python3 -m ctf_workbench analyze /tmp/ctf-demo --auto-tools --out reverse-demo-report.json
```

Start with flag candidates and string offsets. Inspect `strcmp` and references in the disassembly or decompiler. The bundled example includes a comparison and flag string deliberately; real challenges often compute a flag only at runtime and require manual analysis.

Optional helpers:

```bash
python examples/pwntools_inspect.py /tmp/ctf-demo
python examples/angr_solve.py ./challenge 0xSUCCESS_ADDRESS --avoid 0xFAILURE_ADDRESS
```

The angr example requires real addresses and a suitable input model; it is a starting template, not automatic general binary solving. Symbolic execution can run for a long time; interrupt it as needed.

## Bounds and coverage

- Maximum file size: 16 MiB. Raw flag scanning covers all loaded bytes.
- Text crypto input: 8 KiB of UTF-8; depth 1–5; each layer retains at most 24 structured decodings plus 16 ranked transforms.
- XOR search inspects the first 4096 bytes of selected sources. A flag beyond that prefix may be missed.
- File triage shows at most 2,000 ASCII and 500 UTF-16LE previews, each up to 512 characters. Direct flag matching is independent of those preview limits.
- Embedded signatures are hints, not verified embedded files; up to 30 offsets per signature.
- File search uses up to five layers, 256 states, and 512 distinct text sources. Speculative rotations, reversal of brace patterns, and XOR look for common flag prefixes or the supplied prefix. XOR checks use up to 4 KiB per source.
- TAR scanning reads regular ustar members, skips links, and is capped at 32 member entries. PNG scanning checks up to eight files and reads tEXt, zTXt and iTXt chunks. Pixel analysis covers up to 262,144 pixels per file in supported non-interlaced 8-bit grayscale/RGB layouts, including alpha. It checks byte-aligned least-significant bits in row order.
- ZIP metadata and per-member scan outcomes list up to 200 entries. The scanner attempts up to 128 supported ZIP files, 16 gzip streams, 16 zlib streams, and 16 XZ or bzip2 streams. It reads stored and Deflate ZIP members and standard compressed streams, with up to 2 MiB per member or stream and a shared budget of 8 MiB for derived data. Directories, encrypted ZIP members, and unsupported ZIP compression methods receive explicit status labels. Unknown file extensions still receive raw and layered text checks. The JSON coverage section reports skips and reached limits.
- RSA inputs are capped at 8192 bits; Fermat uses 20000 iterations. Small-factor and low-exponent searches have the limits stated in the report. Probable-prime checks are not formal primality proofs.
- External-tool execution defaults to 25 seconds; CLI maximum is 180 seconds. Returned output is capped at 200000 bytes; a monitored 2 MiB output budget terminates an overly chatty tool. Temporary output can briefly overshoot between polls. On POSIX the process group is killed on timeout.
- Dashboard runs at most two analysis jobs concurrently. The auto-tools option selects checks by magic bytes and overrides individual selections; uncheck it to select tools yourself.
- Reports disclose missing, failed, timed-out, or truncated tools. A check that did not run provides no evidence of absence.

The dashboard binds to loopback and uses a per-session token, Host/Origin checks, fixed subprocess argument lists, and text-only rendering of results. It does not upload challenges to external analysis services, install third-party tools automatically, write archive members to disk, or launch uploaded executables. External parsers still handle untrusted bytes: this application is **not an OS sandbox**. Use your CTF VM for unfamiliar challenge files.

## Verification

```bash
python3 -m unittest discover -s tests -v

# Optional browser workflow checks
python3 -m pip install playwright
python3 -m playwright install chromium
python3 tests/ui_smoke.py
```

The core suite covers known-answer crypto/RSA cases, nested encodings, XOR, file flags, synthetic ELF headers, ZIP metadata, a real file-tool invocation, process timeout, HTTP authorization, malformed uploads and invalid inputs. The browser smoke script checks the sample ZIP, report download, workload file upload, plain-text rendering, and mobile width.

## Project layout

```text
ctf_workbench/
  crypto.py             crypto helpers and weak RSA checks
  analysis.py           file triage and evidence collection
  png.py                bounded PNG text and pixel readers
  tools.py              external-tool adapters and workload routing
  server.py             loopback dashboard API
  __main__.py           CLI
  web/index.html        responsive local dashboard
  ghidra_scripts/       headless decompiler export script
examples/               reproducible sample challenges and optional helpers
tests/                  standard-library tests and optional Playwright smoke test
```

MIT license applies to this workbench's code; see LICENSE.
