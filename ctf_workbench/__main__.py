import argparse
import json
from pathlib import Path
from .analysis import inspect_file
from .crypto import auto_crypto, rsa_triage, xor_bytes, vigenere, hash_lookup
from .tools import WORKLOADS, doctor, run_tool, TOOLS

def main():
    parser=argparse.ArgumentParser(prog='ctf-workbench',description='Local crypto and reverse-engineering CTF workbench')
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('doctor',help='Show installed tools and official source links')
    web=sub.add_parser('serve',help='Launch local dashboard');web.add_argument('--port',type=int,default=8765)
    scan=sub.add_parser('analyze',help='Automatic static file triage');scan.add_argument('file');scan.add_argument('--tools',nargs='*',choices=list(TOOLS)+['ghidra'],default=[]);scan.add_argument('--no-decode',action='store_true',help='Skip decoding and member scans');scan.add_argument('--auto-tools',action='store_true',help='Choose external checks by file type, reporting missing tools')
    scan.add_argument('--workload', choices=WORKLOADS, help='Use a file-analysis workload and its tool allowlist')
    scan.add_argument('--flag-prefix', help='Match this exact prefix before the opening brace')
    crypto=sub.add_parser('crypto',help='Layered automatic decoding');crypto.add_argument('text',nargs='?');crypto.add_argument('--file');crypto.add_argument('--depth',type=int,default=3)
    rsa=sub.add_parser('rsa',help='Weak textbook RSA checks')
    for key in ('n','e','c','p','q','other-n'):rsa.add_argument('--'+key,required=key=='n',default=65537 if key=='e' else None)
    tool=sub.add_parser('tool',help='Run one fixed external-tool adapter');tool.add_argument('name',choices=list(TOOLS)+['ghidra']);tool.add_argument('file');tool.add_argument('--timeout',type=int,default=25)
    xor=sub.add_parser('xor',help='Repeating-key XOR');xor.add_argument('--hex',required=True);xor.add_argument('--key-hex',required=True)
    vig=sub.add_parser('vigenere');vig.add_argument('text');vig.add_argument('--key',required=True);vig.add_argument('--encrypt',action='store_true')
    hashes=sub.add_parser('hash',help='Match a hash against your local wordlist');hashes.add_argument('target');hashes.add_argument('--wordlist',required=True);hashes.add_argument('--algorithm',choices=['md5','sha1','sha256','sha512'],default='sha256')
    # Available on each data-producing subcommand for intuitive command ordering.
    for p in (scan,crypto,rsa,tool,xor,vig,hashes):p.add_argument('--out',help='Write JSON report')
    args=parser.parse_args()
    try:
        if args.command=='serve':
            from .server import serve
            serve(args.port);return
        if args.command=='doctor':result=doctor()
        elif args.command=='analyze':
            selected = 'auto' if args.auto_tools else args.tools
            result = inspect_file(args.file, selected, not args.no_decode, flag_prefix=args.flag_prefix, workload=args.workload)
        elif args.command=='crypto':
            if args.file:
                with open(args.file,encoding='utf-8') as f:text=f.read(32769)
            elif args.text is not None:text=args.text
            else:raise ValueError('Provide text or --file')
            result=auto_crypto(text,args.depth)
        elif args.command=='rsa':result=rsa_triage(vars(args))
        elif args.command=='tool':result=run_tool(args.name,args.file,args.timeout)
        elif args.command=='xor':
            data=xor_bytes(bytes.fromhex(args.hex),bytes.fromhex(args.key_hex));result={'hex':data.hex(),'text':data.decode('utf-8','replace')}
        elif args.command=='vigenere':result={'text':vigenere(args.text,args.key,not args.encrypt)}
        elif args.command=='hash':
            with open(args.wordlist,encoding='utf-8',errors='replace') as f:result=hash_lookup(args.target,f,args.algorithm)
        rendered=json.dumps(result,indent=2,ensure_ascii=False)
        if getattr(args,'out',None):Path(args.out).write_text(rendered+'\n',encoding='utf-8')
        print(rendered)
    except (ValueError,OSError,TypeError) as exc:parser.exit(2,f'Error: {exc}\n')

if __name__=='__main__':main()
