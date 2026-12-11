"""Loopback-only UI with per-session bearer token and no arbitrary path access."""
import base64
import binascii
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import secrets
import tempfile
import threading
from .analysis import inspect_file, MAX_FILE
from .crypto import auto_crypto, hash_lookup, rsa_triage, xor_bytes, vigenere
from .tools import WORKLOADS, doctor

MAX_REQUEST=23*1024*1024
TOKEN_MESSAGE = 'The local session expired. Retry the analysis to reconnect.'

def make_handler(token,port):
    gate=threading.BoundedSemaphore(2)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,status,payload,ctype='application/json'):
            body=json.dumps(payload,ensure_ascii=False).encode() if ctype=='application/json' else payload
            self.send_response(status)
            self.send_header('Content-Type',ctype)
            self.send_header('Content-Length',str(len(body)))
            self.send_header('Cache-Control','no-store')
            self.send_header('X-Content-Type-Options','nosniff')
            self.send_header('Referrer-Policy','no-referrer')
            self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'")
            self.end_headers();self.wfile.write(body)
        def valid_host(self):
            return self.headers.get('Host') in (f'127.0.0.1:{port}',f'localhost:{port}')
        def authorized(self):
            auth=self.headers.get('Authorization','')
            return secrets.compare_digest(auth.encode(), ('Bearer ' + token).encode())
        def do_GET(self):
            if not self.valid_host():return self.respond(403,{'error':'Invalid host'})
            if self.path=='/':return self.respond(200,(Path(__file__).parent/'web'/'index.html').read_bytes(),'text/html; charset=utf-8')
            if self.path == '/api/session':
                origin = self.headers.get('Origin')
                expected = 'http://' + self.headers['Host']
                if (self.headers.get('X-CTF-Workbench') != '1'
                        or self.headers.get('Sec-Fetch-Site') not in (None, 'same-origin')
                        or origin not in (None, expected)):
                    return self.respond(403, {'error': 'Open the workbench in your local browser.'})
                return self.respond(200, {'token': token})
            if self.path=='/api/doctor':
                if not self.authorized():return self.respond(403,{'error': TOKEN_MESSAGE, 'code': 'session_token'})
                inventory = doctor()
                inventory['workloads'] = WORKLOADS
                return self.respond(200,inventory)
            self.respond(404,{'error':'Not found'})
        def do_POST(self):
            if not self.valid_host():
                return self.respond(403, {'error': 'Invalid host'})
            if not self.authorized():
                return self.respond(403, {'error': TOKEN_MESSAGE, 'code': 'session_token'})
            origin=self.headers.get('Origin')
            if origin and origin not in (f'http://127.0.0.1:{port}',f'http://localhost:{port}'):
                return self.respond(403,{'error':'Invalid origin'})
            if not gate.acquire(blocking=False):return self.respond(429,{'error':'Two jobs are already running'})
            try:
                length=int(self.headers.get('Content-Length','0'))
                if not 0<length<=MAX_REQUEST:raise ValueError('Request size exceeds limit or is empty')
                self.connection.settimeout(30)
                request=json.loads(self.rfile.read(length))
                if not isinstance(request,dict):raise ValueError('Expected a JSON object')
                if self.path=='/api/crypto':result=auto_crypto(str(request.get('text','')),int(request.get('depth',3)))
                elif self.path=='/api/rsa':result=rsa_triage(request)
                elif self.path=='/api/xor':
                    if len(str(request.get('hex','')))>65536:raise ValueError('XOR input too long')
                    blob=xor_bytes(bytes.fromhex(request['hex']),bytes.fromhex(request['key']))
                    result={'hex':blob.hex(),'text':blob.decode('utf-8','replace')}
                elif self.path=='/api/vigenere':
                    if len(str(request.get('text','')))>32768:raise ValueError('Input too long')
                    result={'text':vigenere(str(request.get('text','')),str(request.get('key','')))}
                elif self.path=='/api/hash':
                    words=request.get('words','')
                    if not isinstance(words,str) or len(words.encode('utf-8'))>2*1024*1024:
                        raise ValueError('Wordlist must be text up to 2 MiB')
                    result=hash_lookup(str(request.get('target','')),words.splitlines(),str(request.get('algorithm','sha256')))
                elif self.path=='/api/analyze':
                    blob=base64.b64decode(request.get('data',''),validate=True)
                    if len(blob)>MAX_FILE:raise ValueError('Maximum file size is 16 MiB')
                    tools=request.get('tools',[])
                    if not isinstance(tools,list) or len(tools)>6:raise ValueError('Choose up to six external tools per job')
                    from .tools import TOOLS
                    if any(not isinstance(x, str) or (x not in TOOLS and x != 'ghidra') for x in tools):raise ValueError('Unknown tool')
                    # Keep only suffix; user-supplied filenames never become executable paths.
                    suffix=Path(str(request.get('name','sample.bin'))).suffix
                    if len(suffix)>12 or not all(c.isalnum() or c=='.' for c in suffix):suffix='.bin'
                    with tempfile.TemporaryDirectory(prefix='ctf-upload-') as directory:
                        path=Path(directory)/('sample'+suffix);path.write_bytes(blob)
                        result = inspect_file(path, 'auto' if request.get('auto_tools') else tools,
                                              flag_prefix=request.get('flag_prefix'),
                                              workload=request.get('workload'))
                        result['file']=str(request.get('name','sample.bin'))
                else:return self.respond(404,{'error':'Not found'})
                self.respond(200,result)
            except (ValueError,TypeError,KeyError,OSError,binascii.Error) as exc:self.respond(400,{'error':str(exc)})
            finally:gate.release()
    return Handler

def serve(port=8765):
    if not 1<=port<=65535:raise ValueError('Invalid port')
    token=secrets.token_urlsafe(32)
    server=ThreadingHTTPServer(('127.0.0.1',port),make_handler(token,port))
    server.daemon_threads=True
    print(f'CTF Workbench: http://127.0.0.1:{port}/',flush=True)
    print('Local analysis only. Ctrl+C to stop. Reports download from the dashboard.',flush=True)
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
