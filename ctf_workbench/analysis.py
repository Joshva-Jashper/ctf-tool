import collections
import hashlib
from itertools import islice
import math
from pathlib import Path
import re
import struct
from tempfile import TemporaryDirectory
from time import monotonic
from .file_flags import FileFlagSearch, WIDE_STRINGS
from .formats import SIGNATURES, identify_format
from .tools import WORKLOADS, matching_workload_tools, run_tool, tool_available

MAX_FILE=16*1024*1024
STRING_PREVIEW = 512
PLACEHOLDER_BODIES = {'censored', 'redacted', 'placeholder', 'flag_here', 'your_flag_here'}
ASCII_STRING = re.compile(rb'[\x20-\x7e]{4,}')

def entropy(data):
    if not data:return 0
    return round(-sum((v/len(data))*math.log2(v/len(data)) for v in collections.Counter(data).values()),4)

def elf_headers(data):
    if len(data)<52 or not data.startswith(b'\x7fELF'):return None
    cls,endian=data[4],data[5]
    if cls not in (1,2) or endian not in (1,2):return {'error':'Unsupported ELF class/endian'}
    order='<' if endian==1 else '>';fmt=order+('HHIIIIIHHHHHH' if cls==1 else 'HHIQQQIHHHHHH')
    try:
        fields=struct.unpack_from(fmt,data,16)
        kind,machine,version,entry,phoff,shoff,elf_flags,ehsize,phsize,phnum,shsize,shnum,shstr=fields
        result={'bits':32 if cls==1 else 64,'endian':'little' if endian==1 else 'big','machine':machine,'entry':hex(entry),'type':kind,'PIE_hint':'ET_DYN: shared object or PIE' if kind==3 else 'ET_EXEC: usually non-PIE' if kind==2 else 'Other ELF type','NX_stack':'unknown (GNU_STACK not found)','RELRO':'GNU_RELRO not found'}
        expected=32 if cls==1 else 56
        if phsize>=expected:
            for i in range(min(phnum,4096)):
                pos=phoff+i*phsize
                if pos+expected>len(data):break
                vals=struct.unpack_from(order+('IIIIIIII' if cls==1 else 'IIQQQQQQ'),data,pos)
                typ=vals[0];permissions=vals[6] if cls==1 else vals[1]
                if typ==0x6474e551:result['NX_stack']='executable stack requested' if permissions&1 else 'non-executable stack requested'
                if typ==0x6474e552:result['RELRO']='GNU_RELRO present; full/partial requires dynamic binding inspection'
        return result
    except struct.error:return {'error':'Truncated or malformed ELF header'}

def pe_headers(data):
    if len(data) < 64 or not data.startswith(b'MZ'):
        return None
    offset = struct.unpack_from('<I', data, 60)[0]
    if offset + 24 > len(data) or data[offset:offset + 4] != b'PE\0\0':
        return None
    machine, sections, _, _, _, optional_size, characteristics = struct.unpack_from(
        '<HHIIIHH', data, offset + 4,
    )
    optional = offset + 24
    result = {
        'machine': hex(machine), 'sections': sections,
        'kind': 'DLL' if characteristics & 0x2000 else 'executable',
    }
    if optional_size >= 20 and optional + optional_size <= len(data):
        magic = struct.unpack_from('<H', data, optional)[0]
        if magic in (0x10b, 0x20b):
            result['bits'] = 32 if magic == 0x10b else 64
            result['entry_rva'] = hex(struct.unpack_from('<I', data, optional + 16)[0])
    return result


def inspect_file(path, external=(), decode=True, *, flag_prefix=None, workload=None):
    if workload is not None and (not isinstance(workload, str) or workload not in WORKLOADS):
        raise ValueError('Unknown analysis workload')
    path=Path(path).resolve(strict=True)
    if not path.is_file():raise ValueError('Input must be a regular file')
    with path.open('rb') as f:data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE:raise ValueError('Maximum file size is 16 MiB')
    format_info = identify_format(data, path.name)
    pe = pe_headers(data)
    if pe:
        format_info = {'type': 'PE', 'basis': 'validated PE header'}
    kind = format_info['type']
    ascii_strings = string_previews(data, ASCII_STRING, 'ascii', 2000)
    wide = string_previews(data, WIDE_STRINGS[0][1], 'utf-16le', 500)
    search = FileFlagSearch(data, flag_prefix)
    search.run(decode)
    embedded=[]
    for sig,name in SIGNATURES:
        start=0
        for _ in range(30):
            pos=data.find(sig,start)
            if pos<0:break
            embedded.append({'type':name,'offset':pos});start=pos+len(sig)
    findings=[]
    file_entropy = entropy(data)
    if file_entropy > 7.5:findings.append({'kind':'hint','message':'High entropy can indicate encryption, compression, or random data; it does not prove encryption.'})
    symbols=sorted(set(re.findall(rb'\b(?:gets|strcpy|strcat|sprintf|system|execve|mprotect|ptrace|strcmp|memcmp|__stack_chk_fail)\b',data)))
    if symbols:findings.append({'kind':'review','message':'Interesting names found; presence does not prove vulnerability or actual use.','names':[x.decode() for x in symbols]})
    results = []
    missing = []
    if external == 'auto':
        matched = matching_workload_tools(data, workload or 'all')
        missing = [name for name in matched if not tool_available(name)]
        selected = [name for name in matched if name not in missing]
    else:
        selected = external
        if workload is not None and any(name not in WORKLOADS[workload] for name in selected):
            raise ValueError('Tool does not belong to this workload')
    deadline = monotonic() + 45
    def scan_tool(name, target, member_path=(), depth=0):
        try:
            remaining = deadline - monotonic()
            if workload is None and external != 'auto':
                result = run_tool(name, target)
            elif remaining < 1:
                result = {'tool': name, 'status': 'skipped', 'error': 'External tool time budget reached'}
            else:
                result = run_tool(name, target, timeout=min(12, remaining))
        except (OSError, ValueError) as exc:
            result = {'tool': name, 'status': 'error', 'error': str(exc)}
        if member_path:
            result['member_path'] = list(member_path)
        results.append(result)
        output = result.get('output', '').encode()
        source = f'tool {name}'
        search.collect(output, member_path, source=source)
        if decode and output and result.get('status') == 'ok':
            search.enqueue(output, (source, *member_path), depth)

    for name in selected:
        scan_tool(name, path)
    if external == 'auto' and workload in (None, 'all', 'forensics'):
        for name, members in search.extractor_members.items():
            if not members:
                continue
            if not tool_available(name):
                if name not in missing:
                    missing.append(name)
                continue
            with TemporaryDirectory(prefix='ctf-member-') as directory:
                member_file = Path(directory) / 'input'
                for member_path, content, depth in members:
                    member_file.write_bytes(content)
                    scan_tool(name, member_file, member_path, depth)
    if search.pending:
        search.run(decode)
    hits, search_coverage = search.report(decode)
    candidates = []
    placeholders = []
    for hit in hits:
        body = hit['flag'].split('{', 1)[1][:-1].strip().lower()
        if body in PLACEHOLDER_BODIES:
            placeholders.append(hit)
        else:
            candidates.append(hit)
    decoded = [
        {'source': hit['source'], 'flags': [{'flag': hit['flag'], 'path': hit['path']}]}
        for hit in hits if hit['path']
    ]
    elf = elf_headers(data)
    sections = {
        'forensics': {
            'file_type': kind, 'sha256': hashlib.sha256(data).hexdigest(),
            'embedded_signatures': embedded,
            'containers_scanned': sum(search_coverage[key] for key in (
                'zip_members_scanned', 'tar_members_scanned', 'gzip_streams_scanned', 'xz_bzip2_streams_scanned',
                'zlib_streams_scanned',
            )),
            'png_text_chunks': search_coverage['png_text_chunks_scanned'],
            'png_pixel_streams': search_coverage['png_pixel_streams_scanned'],
        },
        'reverse': {
            'file_type': kind, 'elf': elf, 'pe': pe,
            'ascii_strings_listed': len(ascii_strings), 'wide_strings_listed': len(wide),
            'interesting_names': [symbol.decode() for symbol in symbols],
        },
        'crypto': {
            'text_sources_checked': search_coverage['decode_sources_checked'],
            'states_examined': search_coverage['flag_search_states'],
        },
    }
    return {
        'workload': workload or 'all', 'workloads': sections,
        'file': str(path), 'size': len(data), 'type': kind, 'format': format_info,
        'sha256': sections['forensics']['sha256'], 'entropy': file_entropy,
        'flag_candidates': candidates, 'placeholder_candidates': placeholders, 'elf': elf, 'pe': pe, 'findings': findings,
        'embedded_signatures': embedded, 'ascii_strings': ascii_strings,
        'utf16le_strings': wide, 'archive': search.archive, 'decoded_layers': decoded,
        'external_tools': results,
        'coverage': {
            'bytes_scanned': len(data), 'ascii_string_limit': 2000,
            'wide_string_limit': 500, 'string_preview_limit': STRING_PREVIEW,
            **search_coverage,
            'external_checks_requested': list(dict.fromkeys(result['tool'] for result in results)),
            'external_checks_missing': missing,
            'external_checks_ok': [result['tool'] for result in results if result['status'] == 'ok'],
        },
        'limitations': 'Heuristic static triage reports unverified flag candidates. See coverage for search limits.',
    }


def string_previews(data, pattern, encoding, limit):
    preview_bytes = STRING_PREVIEW if encoding == 'ascii' else STRING_PREVIEW * 2
    previews = []
    for match in islice(pattern.finditer(data), limit):
        end = min(match.end(), match.start() + preview_bytes)
        item = {'offset': match.start(), 'text': data[match.start():end].decode(encoding)}
        if end < match.end():
            item['truncated'] = True
        previews.append(item)
    return previews
