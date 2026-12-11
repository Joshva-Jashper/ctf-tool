import collections
import hashlib
from itertools import islice
import math
from pathlib import Path
import re
import struct
from .file_flags import FileFlagSearch, WIDE_STRINGS
from .tools import run_tool, recommended_tools

MAX_FILE=16*1024*1024
STRING_PREVIEW = 512
ASCII_STRING = re.compile(rb'[\x20-\x7e]{4,}')
SIGNATURES=[(b'\x7fELF','ELF'),(b'MZ','PE/DOS'),(b'PK\x03\x04','ZIP'),(b'\x89PNG\r\n\x1a\n','PNG'),(b'\xff\xd8\xff','JPEG'),(b'%PDF-','PDF'),(b'\x1f\x8b','gzip'),(b'7z\xbc\xaf\x27\x1c','7zip'),(b'SQLite format 3','SQLite'),(b'\x00asm','WebAssembly')]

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

def inspect_file(path, external=(), decode=True, *, flag_prefix=None):
    path=Path(path).resolve(strict=True)
    if not path.is_file():raise ValueError('Input must be a regular file')
    with path.open('rb') as f:data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE:raise ValueError('Maximum file size is 16 MiB')
    kind=next((name for sig,name in SIGNATURES if data.startswith(sig)),'unknown / text / raw data')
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
    results=[]
    selected = recommended_tools(data) if external == 'auto' else external
    for name in selected:
        try:result=run_tool(name,path)
        except (OSError,ValueError) as exc:result={'tool':name,'status':'error','error':str(exc)}
        results.append(result)
        search.collect(result.get('output', '').encode(), (), source=f'tool {name}')
    hits, search_coverage = search.report(decode)
    decoded = [
        {'source': hit['source'], 'flags': [{'flag': hit['flag'], 'path': hit['path']}]}
        for hit in hits if hit['path']
    ]
    return {
        'file': str(path), 'size': len(data), 'type': kind,
        'sha256': hashlib.sha256(data).hexdigest(), 'entropy': file_entropy,
        'flag_candidates': hits, 'elf': elf_headers(data), 'findings': findings,
        'embedded_signatures': embedded, 'ascii_strings': ascii_strings,
        'utf16le_strings': wide, 'archive': search.archive, 'decoded_layers': decoded,
        'external_tools': results,
        'coverage': {
            'bytes_scanned': len(data), 'ascii_string_limit': 2000,
            'wide_string_limit': 500, 'string_preview_limit': STRING_PREVIEW,
            **search_coverage,
            'external_checks_requested': list(selected),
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
