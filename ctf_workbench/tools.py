"""Fixed argument adapters. No shell commands or sample execution."""
import importlib.util
import os
import platform
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time

from .formats import identify_format

# Each adapter accepts only an input file; arguments are maintained here, not in the UI.
TOOLS = {
 'file': ('file',['-b'],'https://www.darwinsys.com/file/','Identify file type'),
 'readelf': ('readelf',['-W','-h','-l','-S','-s','-d'],'https://sourceware.org/binutils/','ELF headers, sections, symbols, imports'),
 'objdump': ('objdump',['-d'],'https://sourceware.org/binutils/','Disassembly'),
 'strings': ('strings', ['-a', '-t', 'd'], 'https://sourceware.org/binutils/', 'Printable strings with byte offsets'),
 'tesseract': ('tesseract', [], 'https://github.com/tesseract-ocr/tesseract', 'Read text in PNG and JPEG pixels (requires Pillow and English OCR data)'),
 'pdfinfo': ('pdfinfo', [], 'https://poppler.freedesktop.org/', 'PDF metadata and page information'),
 'pdftotext': ('pdftotext', ['-enc', 'UTF-8'], 'https://poppler.freedesktop.org/', 'Extract searchable PDF text'),
 'nm': ('nm',['-a'],'https://sourceware.org/binutils/','Symbols'),
 'exiftool': ('exiftool',[],'https://exiftool.org/','Metadata'),
 'binwalk': ('binwalk',[],'https://github.com/ReFirmLabs/binwalk','Embedded file signatures; no extraction'),
 'rabin2': ('rabin2',['-I','-i','-S','-z'],'https://github.com/radareorg/radare2','Binary properties, imports, sections, strings'),
 'radare2': ('r2',['-q','-c','aaa;afl;quit'],'https://github.com/radareorg/radare2','Function analysis'),
 'zsteg': ('zsteg',[],'https://github.com/zed-0xff/zsteg','PNG/BMP steganography checks'),
 'ropgadget': ('ROPgadget',['--binary'],'https://github.com/JonathanSalwan/ROPgadget','ROP gadgets'),
 'rsactftool': ('RsaCtfTool',['--private','--attack','wiener','--publickey'],'https://github.com/RsaCtfTool/RsaCtfTool','Wiener attack on an RSA public-key file'),
 'openssl': ('openssl', ['pkey', '-pubin', '-text_pub', '-noout', '-in'],
             'https://docs.openssl.org/3.0/man1/openssl-pkey/', 'Inspect PEM public key parameters'),
 'tshark': ('tshark',['-n','-r'],'https://www.wireshark.org/','Packet summaries without DNS resolution'),
}
REFERENCES = [
 {'name':'CyberChef','url':'https://gchq.github.io/CyberChef/','mode':'Browser companion; not embedded'},
 {'name':'RsaCtfTool','url':'https://github.com/RsaCtfTool/RsaCtfTool','mode':'Wiener public-key-file adapter; native RSA parameter checks also included'},
 {'name':'pwntools','url':'https://github.com/Gallopsled/pwntools','mode':'Python library detection and starter template'},
 {'name':'angr','url':'https://github.com/angr/angr','mode':'Python library detection and symbolic-execution template'},
 {'name':'pwndbg','url':'https://github.com/pwndbg/pwndbg','mode':'Manual debugger companion'},
 {'name':'Ghidra','url':'https://github.com/NationalSecurityAgency/ghidra','mode':'Headless adapter via GHIDRA_HOME'},
]

def ghidra_executable():
    home=os.environ.get('GHIDRA_HOME','')
    candidate=Path(home)/'support'/'analyzeHeadless'
    machine=platform.machine().lower()
    if machine in ('aarch64','arm64'):machine='arm_64'
    elif machine in ('amd64','x64'):machine='x86_64'
    decompiler=Path(home)/'Ghidra'/'Features'/'Decompiler'/'os'/f'linux_{machine}'/'decompile'
    if sys.platform!='linux' or not home or not candidate.is_file() or not os.access(candidate,os.X_OK):return None
    return str(candidate) if decompiler.is_file() and os.access(decompiler,os.X_OK) else None

def tool_available(name):
    if name == 'ghidra':
        return bool(ghidra_executable())
    return bool(shutil.which(TOOLS[name][0])) and (
        name != 'tesseract' or importlib.util.find_spec('PIL') is not None
    )


def prepare_ocr_image(path, target):
    from PIL import Image, ImageOps

    try:
        with Image.open(path, formats=('PNG', 'JPEG')) as image:
            if image.width * image.height > 12_000_000:
                raise ValueError('OCR image exceeds the 12 megapixel limit')
            oriented = ImageOps.exif_transpose(image)
            gray = oriented.convert('L')
            if 'A' in oriented.getbands() or 'transparency' in oriented.info:
                background = Image.new('L', gray.size, 255)
                background.paste(gray, mask=oriented.convert('RGBA').getchannel('A'))
                gray = background
            gray.save(target, format='PPM')
    except (Image.DecompressionBombError, OSError, SyntaxError) as exc:
        raise ValueError(f'Cannot read image for OCR: {exc}') from exc


def doctor():
    items=[{'name':k,'available':tool_available(k),'executable':shutil.which(v[0]),'url':v[2],'purpose':v[3]} for k,v in TOOLS.items()]
    items.append({'name':'ghidra','available':bool(ghidra_executable()),'executable':ghidra_executable(),'url':REFERENCES[-1]['url'],'purpose':'Headless analysis/decompilation; requires Java, GHIDRA_HOME, and a matching Linux native decompiler'})
    return {'tools':items,'libraries':{k:importlib.util.find_spec(k) is not None for k in ('pwn','angr','elftools','Crypto')},'companions':REFERENCES}

def terminate(proc):
    try:
        if os.name=='posix':os.killpg(proc.pid,signal.SIGKILL)
        else:proc.kill()
    except ProcessLookupError:pass
    proc.wait()

def run_tool(name,path,timeout=25):
    path=Path(path).resolve(strict=True)
    if not path.is_file():raise ValueError('Expected a regular file')
    timeout=max(1,min(float(timeout),180))
    with tempfile.TemporaryDirectory(prefix='ctf-tool-') as temp:
        if name=='ghidra':
            executable=ghidra_executable()
            if not executable:
                home=os.environ.get('GHIDRA_HOME','')
                launcher=Path(home)/'support'/'analyzeHeadless'
                hint=('Set GHIDRA_HOME to your installed Ghidra directory' if not home or not launcher.is_file()
                      else 'This Ghidra build lacks an executable native decompiler for the current Linux architecture')
                return {'tool':name,'status':'missing','hint':hint}
            scripts=Path(__file__).resolve().parent/'ghidra_scripts'
            argv=[executable,temp,'ctfproject','-import',str(path),'-scriptPath',str(scripts),'-postScript','ExportCTF.java','-analysisTimeoutPerFile',str(int(timeout)),'-deleteProject']
        elif name in TOOLS:
            binary,args,url,purpose=TOOLS[name];executable=shutil.which(binary)
            if not executable:return {'tool':name,'status':'missing','url':url}
            argv=[executable,*args,str(path)]
            if name == 'tesseract':
                if importlib.util.find_spec('PIL') is None:
                    return {'tool': name, 'status': 'missing', 'error': 'Install Pillow to enable OCR'}
                raster = Path(temp) / 'image.pgm'
                try:
                    prepare_ocr_image(path, raster)
                except (ValueError, ImportError) as exc:
                    return {'tool': name, 'status': 'skipped', 'error': str(exc)}
                argv = [executable, str(raster), 'stdout', '-l', 'eng', '--psm', '6']
            elif name == 'pdftotext':
                argv.append('-')  # Send extracted text to captured stdout.
        else:raise ValueError('Unknown tool name')
        started=time.monotonic();status='ok';returncode=None
        # A file, not an in-memory PIPE, prevents unbounded output accumulation.
        with tempfile.TemporaryFile() as output:
            proc=subprocess.Popen(argv,stdout=output,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,cwd=temp,start_new_session=os.name=='posix',env={**os.environ,'NO_COLOR':'1','TERM':'dumb'})
            while proc.poll() is None:
                if time.monotonic()-started>timeout:
                    terminate(proc);status='timeout';break
                if os.fstat(output.fileno()).st_size>2*1024*1024:
                    terminate(proc);status='output_limit';break
                time.sleep(.04)
            returncode=proc.wait()
            if status=='ok' and returncode:status='error'
            output.seek(0);raw=output.read(200000)
            truncated=bool(output.read(1)) or status=='output_limit'
        return {'tool':name,'status':status,'exit_code':returncode,'elapsed_seconds':round(time.monotonic()-started,2),'output':raw.decode('utf-8','replace'),'truncated':truncated,'command':argv}


def recommended_tools(data):
    """Choose relevant checks, including missing ones so coverage is visible."""
    selected=['file']
    if data.startswith(b'\x7fELF'):selected+=['readelf','objdump','nm','rabin2','radare2','ropgadget','ghidra']
    elif data.startswith((b'MZ',b'\x00asm')):selected+=['rabin2','radare2']
    elif data.startswith((b'\x89PNG',b'BM')):selected+=['exiftool','binwalk','zsteg']
    elif data.startswith((b'\xff\xd8',b'%PDF',b'GIF8')):selected+=['exiftool','binwalk']
    elif b'-----BEGIN PUBLIC KEY-----' in data[:100] or b'-----BEGIN RSA PUBLIC KEY-----' in data[:100]:selected+=['rsactftool']
    elif data[:4] in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x0a\x0d\x0d\x0a'):selected+=['tshark']
    else:selected+=['binwalk']
    return selected


WORKLOADS = {
    'forensics': ('file', 'exiftool', 'binwalk', 'zsteg', 'tshark', 'pdfinfo', 'pdftotext', 'tesseract'),
    'reverse': ('file', 'readelf', 'objdump', 'nm', 'strings', 'rabin2', 'ghidra'),
    'crypto': ('openssl',),
}
WORKLOADS = {'all': tuple(dict.fromkeys(name for tools in WORKLOADS.values() for name in tools)), **WORKLOADS}


def matching_workload_tools(data, workload):
    matching = recommended_tools(data)
    if data.startswith((b'\x7fELF', b'MZ', b'\x00asm')):
        matching.append('strings')
    if data.startswith(b'MZ'):
        matching.extend(('objdump', 'nm'))
    kind = identify_format(data)['type']
    if kind in ('PNG', 'JPEG'):
        matching.insert(0, 'tesseract')
    if kind == 'PDF':
        matching.extend(('pdfinfo', 'pdftotext'))
    if kind in ('PCAP', 'PCAPNG'):
        matching.append('tshark')
    if data[:100].lstrip().startswith((b'-----BEGIN PUBLIC KEY-----', b'-----BEGIN RSA PUBLIC KEY-----')):
        matching.append('openssl')
    allowed = WORKLOADS[workload]
    return [name for name in dict.fromkeys(matching) if name in allowed]
