"""Bounded flag search over local file bytes, in-memory containers and text."""

import bz2
from collections import deque
from dataclasses import dataclass
import hashlib
from io import BytesIO
import lzma
import re
import string
import tarfile
import zipfile
import zlib

from .crypto import ATBASH_TABLE, FLAG_BODY, MAX_TEXT, structured_transforms
from .formats import BZIP2_MAGIC, GZIP_MAGIC, PNG_MAGIC, XZ_MAGIC, identify_format
from .png import png_payloads

MAX_DEPTH = 5
MAX_STATES = 256
MAX_SOURCES = 512
MAX_MEMBERS = 32
MAX_ZIP_FILES = 128
MAX_ZIP_REPORT = 200
MAX_MEMBERS_PER_EXTRACTOR = 8
MEMBER_EXTRACTORS = {'PDF': 'pdftotext', 'JPEG': 'tesseract', 'PNG': 'tesseract'}
MAX_MEMBER_BYTES = 2 * 1024 * 1024
MAX_EXPANDED_BYTES = 8 * 1024 * 1024
MAX_CANDIDATES = 100
MAX_GZIP_STREAMS = 16
MAX_ZLIB_STREAMS = 16
MAX_ZLIB_ATTEMPTS = 128
MAX_GUESSES = 128
MAX_PNG_FILES = 8
ZIP_METHODS = {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
WIDE_STRINGS = (
    ('UTF-16LE', re.compile(rb'[\x20-\x7e]\x00(?:[\x20-\x7e]\x00){3,}')),
    ('UTF-16BE', re.compile(rb'\x00[\x20-\x7e](?:\x00[\x20-\x7e]){3,}')),
)
# Check structured tokens separately so an encoding surrounded by prose is still found.
TEXT_SOURCES = re.compile(rb'(?:\\x[0-9A-Fa-f]{2}){4,}|[A-Za-z0-9+/_-]{8,}={0,6}')
ASCII_LINES = re.compile(rb'[ -~\t]{8,}')
BINARY_BYTES = re.compile(rb'[^\t\n\r\x20-\x7e]')
ZLIB_HEADERS = re.compile(rb'[\x08\x18\x28\x38\x48\x58\x68\x78].')
BRACED_BODY = re.compile(FLAG_BODY)
FLAG_LEADER = re.compile(rb'(?:^|[^A-Za-z0-9_])([A-Za-z][A-Za-z0-9_]{1,31})\Z')
COMMON_PREFIXES = rb'flag|ctf|picoctf|htb|thm|inctf|ductf|uiuctf|corctf|buckeyectf|l3m0n'
PREFIX = re.compile(r'[A-Za-z][A-Za-z0-9_]{1,31}')
ALPHABET = (string.ascii_lowercase + string.ascii_uppercase).encode()
ROTATIONS = [
    bytes.maketrans(ALPHABET, ALPHABET[n:26] + ALPHABET[:n] + ALPHABET[26+n:] + ALPHABET[26:26+n])
    for n in range(1, 26)
]
ROT47 = bytes((33 + (n - 33 + 47) % 94) if 33 <= n <= 126 else n for n in range(256))
XOR_TABLES = [bytes(n ^ key for n in range(256)) for key in range(1, 256)]


def evidence_rank(path):
    return sum(step.startswith(('ZIP member ', 'TAR member ', 'gzip at byte ', 'XZ stream', 'bzip2 stream', 'PNG ')) for step in path)


@dataclass
class Payload:
    data: bytes
    path: tuple
    depth: int
    whole: bool = True


class FileFlagSearch:
    def __init__(self, data, prefix=None):
        if prefix not in (None, '') and (not isinstance(prefix, str) or not PREFIX.fullmatch(prefix)):
            raise ValueError('Flag prefix must be 2–32 letters, digits or underscores, starting with a letter')
        leader = re.escape(prefix.encode()) if prefix else COMMON_PREFIXES
        self.expected = re.compile(
            rb'(?<![A-Za-z0-9_])(?:' + leader + rb')' + FLAG_BODY,
            re.I if not prefix else 0,
        )
        self.prefix = prefix
        self.pending = deque([Payload(data, (), 0)])
        self.seen = {(hashlib.sha256(data).digest(), True): (0, 0)}
        self.sources_seen = {}
        self.hits = {}
        self.limits = set()
        self.archive = None
        self.archive_members = 0
        self.members_checked = 0
        self.zip_member_report = []
        self.tar_member_report = []
        self.extractor_members = {'pdftotext': [], 'tesseract': []}
        self.members_skipped = 0
        self.tar_members_checked = 0
        self.tar_members_scanned = 0
        self.tar_members_skipped = 0
        self.png_files = 0
        self.png_coverage = {
            'png_text_chunks_scanned': 0, 'png_pixel_streams_scanned': 0, 'png_skipped': set(),
        }
        self.gzip_streams = 0
        self.gzip_scanned = 0
        self.zlib_streams = 0
        self.zlib_attempts = 0
        self.zlib_scanned = 0
        self.compressed_scanned = 0
        self.expanded_bytes = 0
        self.guesses = 0
        self.states_scanned = 0

    def collect(self, data, path, guessed=False, source='raw file'):
        if path and path[0].startswith('tool '):
            source, path = path[0], path[1:]
        if b'{' not in data or b'}' not in data:
            return
        if guessed or self.prefix:
            matches = ((match.start(), match[0]) for match in self.expected.finditer(data))
        else:
            matches = literal_matches(data)
        for offset, candidate in matches:
            flag = candidate.decode('ascii')
            previous = self.hits.get(flag)
            if previous is not None and evidence_rank(previous['path']) >= evidence_rank(path):
                continue
            if previous is None and len(self.hits) >= MAX_CANDIDATES:
                self.limits.add('flag candidates')
                break
            self.hits[flag] = {
                'flag': flag, 'source': source, 'path': list(path), 'offset': offset,
            }

    def enqueue(self, data, path, depth, whole=True, *, charge=True):
        if not data:
            return
        key = (hashlib.sha256(data).digest(), whole)
        rank = (evidence_rank(path), -depth)
        if key in self.seen and self.seen[key] >= rank:
            return
        if len(self.seen) >= MAX_STATES or self.states_scanned + len(self.pending) >= MAX_STATES:
            self.limits.add('decoded states')
            return
        if charge:
            if self.expanded_bytes + len(data) > MAX_EXPANDED_BYTES:
                self.limits.add('derived bytes')
                return
            self.expanded_bytes += len(data)
        self.seen[key] = rank
        self.pending.append(Payload(data, path, depth, whole))

    def zip_members(self, payload, decode):
        data = payload.data
        if b'PK\x05\x06' not in data[-65557:]:
            return
        try:
            with zipfile.ZipFile(BytesIO(data)) as archive:
                entries = archive.infolist()
                if not payload.path:
                    self.archive = {
                        'entry_count': len(entries),
                        'entries': [
                            {'name': item.filename, 'size': item.file_size,
                             'compressed': item.compress_size, 'encrypted': bool(item.flag_bits & 1)}
                            for item in entries[:200]
                        ],
                        'note': 'See coverage for member scan totals.',
                    }
                if not decode:
                    return True
                for item in entries:
                    path = (*payload.path, f'ZIP member {item.filename}')
                    status, style = self.scan_zip_member(archive, item, path, payload.depth + 1)
                    if len(self.zip_member_report) < MAX_ZIP_REPORT:
                        self.zip_member_report.append({'path': list(path), 'status': status, **style})
                return True
        except (zipfile.BadZipFile, OSError, UnicodeError, ValueError, NotImplementedError) as exc:
            if not payload.path:
                self.archive = {'error': str(exc)}
            return False

    def scan_zip_member(self, archive, item, path, depth):
        if item.is_dir():
            return 'directory', {}
        if item.flag_bits & 1:
            self.members_skipped += 1
            return 'encrypted', {}
        if item.compress_type not in ZIP_METHODS:
            self.members_skipped += 1
            return 'unsupported compression', {}
        if self.members_checked >= MAX_ZIP_FILES:
            self.limits.add('ZIP file count')
            self.members_skipped += 1
            return 'file limit reached', {}
        limit = self.member_limit()
        if item.file_size > limit:
            self.limits.add('ZIP member or derived bytes')
            self.members_skipped += 1
            return 'size limit reached', {}
        self.members_checked += 1
        try:
            with archive.open(item) as member:
                content = member.read(limit + 1)
        except (zipfile.BadZipFile, OSError, EOFError, RuntimeError, ValueError, zlib.error):
            self.members_skipped += 1
            return 'unreadable', {}
        if len(content) > limit:
            self.limits.add('ZIP member or derived bytes')
            self.members_skipped += 1
            return 'size limit reached', {}
        self.archive_members += 1
        return 'scanned', self.scan_member(content, path, depth, item.filename)

    def scan_member(self, data, path, depth, filename):
        style = identify_format(data, filename)
        self.expanded_bytes += len(data)
        self.collect(data, path)
        self.enqueue(data, path, depth, charge=False)
        extractor = MEMBER_EXTRACTORS.get(style['type'])
        if extractor:
            members = self.extractor_members[extractor]
            if len(members) < MAX_MEMBERS_PER_EXTRACTOR:
                members.append((path, data, depth))
            else:
                self.limits.add('nested PDF count' if extractor == 'pdftotext' else 'nested OCR image count')
        return style

    def tar_members(self, payload):
        if payload.data[257:262] != b'ustar':
            return
        try:
            with tarfile.open(fileobj=BytesIO(payload.data), mode='r:') as archive:
                for item in archive:
                    if self.tar_members_checked >= MAX_MEMBERS:
                        self.limits.add('TAR member count')
                        break
                    self.tar_members_checked += 1
                    if item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or item.sparse:
                        self.tar_members_skipped += 1
                        continue
                    limit = self.member_limit()
                    if item.size < 0 or item.size > limit:
                        self.limits.add('TAR member or derived bytes')
                        self.tar_members_skipped += 1
                        continue
                    member = archive.extractfile(item)
                    if member is None:
                        self.tar_members_skipped += 1
                        continue
                    with member:
                        try:
                            data = member.read(limit + 1)
                        except (OSError, tarfile.TarError):
                            self.tar_members_skipped += 1
                            continue
                    if len(data) != item.size:
                        self.tar_members_skipped += 1
                        continue
                    self.tar_members_scanned += 1
                    path = (*payload.path, f'TAR member {item.name}')
                    style = self.scan_member(data, path, payload.depth + 1, item.name)
                    self.tar_member_report.append({'path': list(path), 'status': 'scanned', **style})
        except (OSError, tarfile.TarError, ValueError, OverflowError):
            self.tar_members_skipped += 1

    def member_limit(self):
        return min(MAX_MEMBER_BYTES, MAX_EXPANDED_BYTES - self.expanded_bytes)

    def inspect_png(self, payload):
        if not payload.data.startswith(PNG_MAGIC):
            return
        if self.png_files >= MAX_PNG_FILES:
            self.limits.add('PNG file count')
            return
        self.png_files += 1
        for label, data in png_payloads(payload.data, self.member_limit, self.png_coverage):
            if len(data) > self.member_limit():
                self.limits.add('PNG payload or derived bytes')
                break
            self.expanded_bytes += len(data)
            path = (*payload.path, label)
            self.collect(data, path)
            self.enqueue(data, path, payload.depth + 1, charge=False)

    def gzip_members(self, payload):
        # A memoryview keeps scanning multiple embedded streams from copying file tails.
        view = memoryview(payload.data)
        offset = payload.data.find(GZIP_MAGIC)
        while offset >= 0:
            if self.gzip_streams >= MAX_GZIP_STREAMS:
                self.limits.add('gzip stream count')
                break
            self.gzip_streams += 1
            limit = min(MAX_MEMBER_BYTES, MAX_EXPANDED_BYTES - self.expanded_bytes)
            try:
                decoder = zlib.decompressobj(31)
                content = bytearray()
                for start in range(offset, len(view), 65536):
                    content.extend(decoder.decompress(view[start:start + 65536], limit + 1 - len(content)))
                    if decoder.eof or len(content) > limit:
                        break
                self.expanded_bytes += min(len(content), limit)
                if len(content) > limit:
                    self.limits.add('gzip stream or derived bytes')
                elif decoder.eof:
                    self.gzip_scanned += 1
                    path = (*payload.path, f'gzip at byte {offset}')
                    data = bytes(content)
                    self.collect(data, path)
                    self.enqueue(data, path, payload.depth + 1, charge=False)
            except zlib.error:
                pass
            offset = payload.data.find(GZIP_MAGIC, offset + len(GZIP_MAGIC))

    def compressed_stream(self, payload):
        data = payload.data
        if data.startswith(XZ_MAGIC):
            decoder = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=32 * 1024 * 1024)
            label = 'XZ stream'
        elif data.startswith(BZIP2_MAGIC) and b'1' <= data[3:4] <= b'9':
            decoder = bz2.BZ2Decompressor()
            label = 'bzip2 stream'
        else:
            return
        if self.compressed_scanned >= MAX_GZIP_STREAMS:
            self.limits.add('XZ/bzip2 stream count')
            return
        try:
            limit = self.member_limit()
            decoded = decoder.decompress(data, max_length=limit + 1)
        except (OSError, lzma.LZMAError, EOFError):
            self.limits.add('unreadable XZ/bzip2 stream')
            return
        self.expanded_bytes += min(len(decoded), limit)
        if len(decoded) > limit:
            self.limits.add('XZ/bzip2 stream or derived bytes')
            return
        if not decoder.eof:
            self.limits.add('incomplete XZ/bzip2 stream')
            return
        self.compressed_scanned += 1
        path = (*payload.path, label)
        self.collect(decoded, path)
        self.enqueue(decoded, path, payload.depth + 1, charge=False)

    def zlib_members(self, payload):
        data = payload.data
        # RFC 1950 zlib headers: DEFLATE method, legal window size, and FCHECK.
        for match in ZLIB_HEADERS.finditer(data):
            offset = match.start()
            cmf, flg = match[0]
            if ((cmf << 8) | flg) % 31:
                continue
            if self.zlib_attempts >= MAX_ZLIB_ATTEMPTS:
                self.limits.add('zlib header candidate limit')
                return
            self.zlib_attempts += 1
            limit = self.member_limit()
            try:
                decoder = zlib.decompressobj()
                decoded = decoder.decompress(memoryview(data)[offset:], limit + 1)
            except zlib.error:
                continue
            if len(decoded) > limit:
                self.limits.add('zlib stream or derived bytes')
            elif decoder.eof:
                if self.zlib_streams >= MAX_ZLIB_STREAMS:
                    self.limits.add('zlib stream count')
                    return
                self.zlib_streams += 1
                self.expanded_bytes += len(decoded)
                self.zlib_scanned += 1
                path = (*payload.path, f'zlib at byte {offset}')
                self.collect(decoded, path)
                self.enqueue(decoded, path, payload.depth + 1, charge=False)

    def guess(self, data, path):
        if len(data) < 5:
            return
        if self.guesses >= MAX_GUESSES:
            self.limits.add('rotation/XOR sources')
            return
        self.guesses += 1
        if b'{' in data and b'}' in data:
            self.collect(data.translate(ATBASH_TABLE), (*path, 'Atbash'), guessed=True)
            for shift, table in enumerate(ROTATIONS, 1):
                self.collect(data.translate(table), (*path, f'ROT{shift}'), guessed=True)
        if b'L' in data and b'N' in data:  # ROT47 encodes the closing and opening braces as L and N.
            self.collect(data.translate(ROT47), (*path, 'ROT47'), guessed=True)
        symbols = set(data)
        for char in sorted(symbols):
            key = char ^ ord('{')
            if key and (ord('}') ^ key) in symbols:
                self.collect(data.translate(XOR_TABLES[key - 1]), (*path, f'XOR 0x{key:02x}'), guessed=True)

    def decode_source(self, data, path, depth):
        rank = (evidence_rank(path), -depth)
        if data in self.sources_seen:
            if self.sources_seen[data] >= rank:
                return
        elif len(self.sources_seen) >= MAX_SOURCES:
            self.limits.add('text sources')
            return
        self.sources_seen[data] = rank
        outputs = {data}
        for name, output in structured_transforms(data):
            if output in outputs:
                continue
            outputs.add(output)
            output_path = (*path, name)
            self.collect(output, output_path)
            if (not BINARY_BYTES.search(output) or GZIP_MAGIC in output or b'PK\x05\x06' in output
                    or output.startswith((PNG_MAGIC, XZ_MAGIC, BZIP2_MAGIC)) or output[257:262] == b'ustar'
                    or TEXT_SOURCES.search(output) or any(pattern.search(output) for _, pattern in WIDE_STRINGS)):
                self.enqueue(output, output_path, depth + 1)
            else:
                self.guess(output[:4096], output_path)
        if b'}' in data and b'{' in data and data.find(b'}') < data.rfind(b'{'):
            self.collect(data[::-1], (*path, 'reverse'), guessed=True)
        # Reverse an encoded token once so later layers can still be explored.
        if not path or path[-1] != 'reverse':
            reversed_data = data[::-1]
            if reversed_data != data and TEXT_SOURCES.fullmatch(reversed_data):
                self.enqueue(reversed_data, (*path, 'reverse'), depth + 1, whole=False)

    def scan_text(self, payload):
        data, path, depth = payload.data, payload.path, payload.depth
        if len(data) <= MAX_TEXT and not BINARY_BYTES.search(data):
            self.decode_source(data, path, depth)
        if not payload.whole:
            return
        # Text lines with escapes or separators need their context. Other encodings
        # can be found inside a larger line using the token matcher.
        for line in ASCII_LINES.finditer(data):
            if len(self.sources_seen) >= MAX_SOURCES:
                self.limits.add('text sources')
                break
            length = line.end() - line.start()
            if length <= MAX_TEXT:
                text = line[0]
                if b'&' in text or b'%' in text or b'\\x' in text or text[:1].isdigit():
                    self.decode_source(text, (*path, f'text at byte {line.start()}'), depth)
            for token in TEXT_SOURCES.finditer(data, line.start(), line.end()):
                if len(self.sources_seen) >= MAX_SOURCES:
                    self.limits.add('text sources')
                    break
                if token.end() - token.start() <= MAX_TEXT:
                    self.decode_source(token[0], (*path, f'token at byte {token.start()}'), depth)

    def run(self, decode):
        while self.pending:
            payload = self.pending.popleft()
            data, path, depth = payload.data, payload.path, payload.depth
            self.states_scanned += 1
            if not path or payload.whole:
                self.collect(data, path)
            for encoding, pattern in WIDE_STRINGS if payload.whole and b'\0' in data else ():
                for match in pattern.finditer(data):
                    wide = match[0].decode(encoding).encode('ascii')
                    wide_path = (*path, f'{encoding} at byte {match.start()}')
                    self.collect(wide, wide_path)
                    if decode and depth < MAX_DEPTH and len(wide) <= MAX_TEXT:
                        self.decode_source(wide, wide_path, depth)
            is_zip = False
            if not path or payload.whole and decode and depth < MAX_DEPTH:
                is_zip = self.zip_members(payload, decode)
            if not decode:
                continue
            if depth >= MAX_DEPTH:
                self.limits.add('layer depth')
                continue
            if payload.whole:
                self.gzip_members(payload)
                self.zlib_members(payload)
                self.compressed_stream(payload)
                self.tar_members(payload)
                self.inspect_png(payload)
                self.guess(data[:4096], path)
            if not is_zip:
                self.scan_text(payload)

    def report(self, decode):
        # Put recognized event prefixes first without hiding other literal matches.
        hits = sorted(self.hits.values(), key=lambda hit: not self.expected.fullmatch(hit['flag'].encode()))
        return hits, {
            'flag_prefix': self.prefix,
            'layered_search_enabled': decode,
            'flag_search_states': self.states_scanned,
            'layer_limit': MAX_DEPTH,
            'derived_byte_limit': MAX_EXPANDED_BYTES,
            'zip_member_limit': MAX_ZIP_FILES,
            'zip_members': self.zip_member_report,
            'tar_members': self.tar_member_report,
            'zip_member_report_limit': MAX_ZIP_REPORT,
            'member_byte_limit': MAX_MEMBER_BYTES,
            'decode_source_limit': MAX_SOURCES,
            'decode_sources_checked': len(self.sources_seen),
            'archive_members_scanned': bool(self.archive_members),
            'zip_members_scanned': self.archive_members,
            'zip_members_skipped': self.members_skipped,
            'gzip_streams_scanned': self.gzip_scanned,
            'zlib_streams_scanned': self.zlib_scanned,
            'zlib_header_candidates_checked': self.zlib_attempts,
            'xz_bzip2_streams_scanned': self.compressed_scanned,
            'tar_members_scanned': self.tar_members_scanned,
            'tar_members_skipped': self.tar_members_skipped,
            **self.png_coverage,
            'png_skipped': sorted(self.png_coverage['png_skipped']),
            'derived_bytes': self.expanded_bytes,
            'flag_search_limits_reached': sorted(self.limits),
        }


def literal_matches(data):
    # Anchor on the rare opening brace. Work backwards only for plausible bodies.
    for body in BRACED_BODY.finditer(data):
        start = body.start()
        leader = FLAG_LEADER.search(data, max(0, start - 33), start)
        if leader:
            yield leader.start(1), leader[1] + body[0]
