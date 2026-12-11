"""Content-first file labels for local analysis and archive reports."""

from pathlib import PurePath

GZIP_MAGIC = b'\x1f\x8b\x08'
XZ_MAGIC = b'\xfd7zXZ\x00'
BZIP2_MAGIC = b'BZh'
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'
SIGNATURES = (
    (b'\x7fELF', 'ELF'),
    (b'MZ', 'PE/DOS'),
    (b'PK\x03\x04', 'ZIP'),
    (b'PK\x05\x06', 'ZIP'),
    (PNG_MAGIC, 'PNG'),
    (b'\xff\xd8\xff', 'JPEG'),
    (b'GIF87a', 'GIF'),
    (b'GIF89a', 'GIF'),
    (b'%PDF-', 'PDF'),
    (GZIP_MAGIC, 'gzip'),
    (XZ_MAGIC, 'XZ'),
    (b'7z\xbc\xaf\x27\x1c', '7zip'),
    (b'Rar!\x1a\x07', 'RAR'),
    (b'SQLite format 3\x00', 'SQLite'),
    (b'\x00asm', 'WebAssembly'),
    (b'\xd4\xc3\xb2\xa1', 'PCAP'),
    (b'\xa1\xb2\xc3\xd4', 'PCAP'),
    (b'\x4d\x3c\xb2\xa1', 'PCAP'),
    (b'\xa1\xb2\x3c\x4d', 'PCAP'),
    (b'\x0a\x0d\x0d\x0a', 'PCAPNG'),
)
SOURCE_SUFFIXES = {
    '.sage': 'SageMath source',
    '.py': 'Python source',
    '.c': 'C source',
    '.cpp': 'C++ source',
    '.js': 'JavaScript source',
    '.sh': 'Shell source',
}


def identify_format(data, filename=''):
    for signature, name in SIGNATURES:
        if data.startswith(signature):
            return {'type': name, 'basis': 'header signature'}
    if data[257:262] == b'ustar':
        return {'type': 'TAR', 'basis': 'ustar header'}
    if data.startswith(BZIP2_MAGIC) and b'1' <= data[3:4] <= b'9':
        return {'type': 'bzip2', 'basis': 'header signature'}
    if b'%PDF-' in data[:1024]:
        return {'type': 'PDF', 'basis': 'PDF header within first 1 KiB'}
    if not data:
        return {'type': 'Empty file', 'basis': 'zero input bytes'}
    sample = data[:8192]
    text = sample.decode('utf-8', errors='surrogateescape')
    if all(char.isprintable() or char in '\t\r\n\ufeff' for char in text):
        expected = SOURCE_SUFFIXES.get(PurePath(filename).suffix.lower())
        if expected:
            return {'type': expected, 'basis': 'text content and filename extension'}
        return {'type': 'Text', 'basis': 'printable UTF-8 sample'}
    return {'type': 'Unknown binary', 'basis': 'unrecognized header'}
