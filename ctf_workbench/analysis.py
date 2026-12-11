import collections
import hashlib
import math
from pathlib import Path
import re
import struct
import zipfile
from .crypto import auto_crypto, flags
from .tools import run_tool, recommended_tools

MAX_FILE=16*1024*1024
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

def inspect_file(path,external=(),decode=True):
    path=Path(path).resolve(strict=True)
    if not path.is_file():raise ValueError('Input must be a regular file')
    with path.open('rb') as f:data=f.read(MAX_FILE+1)
    if len(data)>MAX_FILE:raise ValueError('Maximum file size is 16 MiB')
    kind=next((name for sig,name in SIGNATURES if data.startswith(sig)),'unknown / text / raw data')
    ascii_strings=[{'offset':m.start(),'text':m.group().decode('ascii')} for m in re.finditer(rb'[\x20-\x7e]{4,}',data)][:2000]
    wide=[{'offset':m.start(),'text':m.group().decode('utf-16le')} for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}',data)][:500]
    hits=[{'flag':f,'source':'raw file'} for f in flags(data)]
    for item in wide:
        hits.extend({'flag':f,'source':f'UTF-16LE at {item["offset"]}'} for f in flags(item['text'].encode()))
    embedded=[]
    for sig,name in SIGNATURES:
        start=0
        for _ in range(30):
            pos=data.find(sig,start)
            if pos<0:break
            embedded.append({'type':name,'offset':pos});start=pos+len(sig)
    findings=[]
    high=entropy(data)>7.5
    if high:findings.append({'kind':'hint','message':'High entropy can indicate encryption, compression, or random data; it does not prove encryption.'})
    symbols=sorted(set(re.findall(rb'\b(?:gets|strcpy|strcat|sprintf|system|execve|mprotect|ptrace|strcmp|memcmp|__stack_chk_fail)\b',data)))
    if symbols:findings.append({'kind':'review','message':'Interesting names found; presence does not prove vulnerability or actual use.','names':[x.decode() for x in symbols]})
    archive=None
    if zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path) as z:
                entries=z.infolist()
                archive={'entry_count':len(entries),'entries':[{'name':i.filename,'size':i.file_size,'compressed':i.compress_size,'encrypted':bool(i.flag_bits&1)} for i in entries[:200]],'note':'Metadata only; members were not extracted or scanned.'}
        except (zipfile.BadZipFile,OSError) as exc:archive={'error':str(exc)}
    decoded=[]
    if decode:
        # Inspect full text, then selected encoding-like strings. Bounded to keep batch triage fast.
        sources=[]
        if len(data)<=8192:
            try:sources.append(('whole text',data.decode('utf-8')))
            except UnicodeDecodeError:pass
        for s in ascii_strings:
            value=s['text']
            if 12<=len(value)<=4096 and re.fullmatch(r'[A-Za-z0-9+/=_%-]+',value):sources.append((f'string at {s["offset"]}',value))
        for source,text in sources[:16]:
            report=auto_crypto(text,depth=2)
            if report['flag_candidates']:
                decoded.append({'source':source,'flags':report['flag_candidates']})
                hits.extend({'flag':x['flag'],'source':source,'path':x['path']} for x in report['flag_candidates'])
    results=[]
    selected = recommended_tools(data) if external == 'auto' else external
    for name in selected:
        try:result=run_tool(name,path)
        except (OSError,ValueError) as exc:result={'tool':name,'status':'error','error':str(exc)}
        results.append(result)
        hits.extend({'flag':f,'source':f'tool {name}'} for f in flags(result.get('output','').encode()))
    unique={}
    for hit in hits:unique.setdefault(hit['flag'],hit)
    return {'file':str(path),'size':len(data),'type':kind,'sha256':hashlib.sha256(data).hexdigest(),'entropy':entropy(data),'flag_candidates':list(unique.values()),'elf':elf_headers(data),'findings':findings,'embedded_signatures':embedded,'ascii_strings':ascii_strings,'utf16le_strings':wide,'archive':archive,'decoded_layers':decoded,'external_tools':results,'coverage':{'bytes_scanned':len(data),'ascii_string_limit':2000,'wide_string_limit':500,'decode_source_limit':16,'archive_members_scanned':False,'external_checks_requested':list(selected),'external_checks_ok':[x['tool'] for x in results if x['status']=='ok']},'limitations':'Static triage does not prove exploitability or absence of weaknesses. Brace-pattern matches are unverified flag candidates. Samples are never executed by this workbench.'}
