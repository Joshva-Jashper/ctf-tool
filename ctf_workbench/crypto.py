"""Bounded crypto triage. Candidates are evidence, not proof of a solution."""
import base64
import binascii
import codecs
import collections
import hashlib
import html
import math
import re
import urllib.parse
import zlib

from ._vendor import base58

BASE58_TOKEN = re.compile(rb'[' + base58.BITCOIN_ALPHABET + rb']{8,1024}')
FLAG_BODY = rb'\{[\x20-\x7a\x7c\x7e]{1,200}\}'
FLAG = re.compile(rb'[A-Za-z][A-Za-z0-9_]{1,31}' + FLAG_BODY)
MAX_TEXT = 8192
ATBASH_TABLE = bytes.maketrans(
    b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
    b'ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba',
)

def flags(data):
    return list(dict.fromkeys(m.group().decode('utf-8', 'replace') for m in FLAG.finditer(data)))[:100]

def score(data):
    if not data:
        return -100
    printable = sum(32 <= c < 127 or c in (9, 10, 13) for c in data) / len(data)
    common = sum(c in b' etaoinshrdluETAOINSHRDLU' for c in data) / len(data)
    known = bool(re.search(rb'(?i)(?:flag|ctf|picoctf|htb|thm|inctf|inctf|ductf|uiuctf|corctf)\{[^{}\r\n]+\}', data))
    return round(printable * 3 + common * 2 + bool(flags(data)) * 5 + known * 100, 4)

def rot(text, n):
    out = []
    for c in text:
        start = ord('A') if 'A' <= c <= 'Z' else ord('a') if 'a' <= c <= 'z' else None
        out.append(chr((ord(c)-start+n) % 26+start) if start is not None else c)
    return ''.join(out)

MORSE = dict(zip('.- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --.. ----- .---- ..--- ...-- ....- ..... -.... --... ---.. ----.'.split(), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'))

def structured_transforms(data):
    text = data.decode('utf-8', 'replace').strip()
    compact = re.sub(r'\s+', '', text)
    if len(compact) >= 4:
        for name, decoder in [('base64', lambda s: base64.b64decode(s + '=' * (-len(s)%4), validate=True)),
                              ('base64url', lambda s: base64.b64decode(s + '=' * (-len(s)%4), altchars=b'-_', validate=True)),
                              ('base32', lambda s: base64.b32decode(s.upper() + '=' * (-len(s)%8)))]:
            try:
                decoded = decoder(compact)
                if decoded:
                    yield name, decoded
            except (ValueError, TypeError):
                pass
    token = data.strip()
    if BASE58_TOKEN.fullmatch(token):
        try:
            yield 'base58check', base58.b58decode_check(token)
        except ValueError:
            yield 'base58', base58.b58decode(token)
    if len(compact) >= 2 and len(compact)%2 == 0 and re.fullmatch('[0-9a-fA-F]+', compact):
        yield 'hex', bytes.fromhex(compact)
    if len(compact) >= 8 and len(compact)%8 == 0 and set(compact) <= {'0', '1'}:
        yield 'binary', bytes(int(compact[i:i+8], 2) for i in range(0, len(compact), 8))
    if re.fullmatch(r'\d{1,3}(?:[ ,]+\d{1,3})+', text):
        nums = [int(n) for n in re.split('[ ,]+', text)]
        if max(nums) < 256:
            yield 'decimal bytes', bytes(nums)
    if '%' in text:
        yield 'URL decode', urllib.parse.unquote_to_bytes(text)
    if '&' in text:
        yield 'HTML entities', html.unescape(text).encode()
    if re.search(r'\\x[0-9a-fA-F]{2}', text):
        yield 'hex escapes', re.sub(rb'\\x([0-9a-fA-F]{2})', lambda m: bytes([int(m[1],16)]), data)
    if re.search(r'\\[0-7]{1,3}', text):
        octets = [int(match.group()[1:], 8) for match in re.finditer(r'\\[0-7]{1,3}', text)]
        if all(value < 256 for value in octets):
            yield 'octal escapes', re.sub(rb'\\([0-7]{1,3})', lambda m: bytes([int(m[1], 8)]), data)
    if text.startswith('begin ') and '\nend' in text:
        try:
            encoded = text.splitlines()[1:-1]
            decoded = b''.join(binascii.a2b_uu(line.encode()) for line in encoded if line)
            if decoded:
                yield 'uuencode', decoded
        except (binascii.Error, ValueError):
            pass
    if len(data) >= 2 and data[0] & 15 == 8 and data[0] >> 4 <= 7 and (data[0] << 8 | data[1]) % 31 == 0:
        try:
            decoder = zlib.decompressobj()
            decoded = decoder.decompress(data, MAX_TEXT + 1)
            if decoder.eof and len(decoded) <= MAX_TEXT:
                yield 'zlib', decoded
        except zlib.error:
            pass
    if text and set(text) <= set('.-/ \n\r'):
        try:
            yield 'Morse', ' '.join(''.join(MORSE[x] for x in word.split()) for word in text.split('/')).encode()
        except KeyError:
            pass


def transforms(data):
    yield from structured_transforms(data)
    yield 'reverse', data[::-1]
    yield 'Atbash', data.translate(ATBASH_TABLE)
    text = data.decode('utf-8', 'replace').strip()
    if text.isascii():
        for n in range(1,26):
            yield f'ROT{n}', rot(text,n).encode()
        yield 'ROT47', ''.join(chr(33+(ord(c)-33+47)%94) if 33 <= ord(c) <= 126 else c for c in text).encode()

def auto_crypto(text, depth=3):
    data = text.encode()
    if len(data) > MAX_TEXT:
        raise ValueError(f'Crypto input must be at most {MAX_TEXT} UTF-8 bytes')
    depth = max(1,min(int(depth),5))
    queue = collections.deque([(data,[])])
    seen = {data}
    candidates = []
    # A beam controls state growth; each level still tests every transform of retained nodes.
    for level in range(depth):
        next_level = []
        while queue:
            current,path = queue.popleft()
            for name,decoded in transforms(current):
                if decoded in seen or len(decoded) > MAX_TEXT:
                    continue
                seen.add(decoded)
                item = {'path': path+[name], 'score': score(decoded), 'text': decoded.decode('utf-8','replace'), 'hex': decoded.hex(), 'flags': flags(decoded)}
                candidates.append(item)
                next_level.append((decoded,path+[name]))
        next_level.sort(key=lambda x: score(x[0]), reverse=True)
        structured = [x for x in next_level if x[1][-1] not in ('reverse','ROT47') and not x[1][-1].startswith('ROT')]
        retained = structured[:24] + next_level[:16]
        queued=set()
        for item in retained:
            if item[0] not in queued:
                queue.append(item);queued.add(item[0])
    # Single-byte XOR is attempted once on original bytes and likely decoded layers.
    structured = [x for x in candidates if x['path'][-1] not in ('reverse','ROT47') and not x['path'][-1].startswith('ROT')]
    sources = structured[:16] + sorted(candidates,key=lambda x:x['score'],reverse=True)[:8]
    xor_sources = [(data,[])] + [(bytes.fromhex(x['hex']),x['path']) for x in sources]
    for source,path in xor_sources:
        source=source[:4096]
        for key in range(1,256):
            decoded = bytes(c^key for c in source)
            if decoded in seen:
                continue
            seen.add(decoded)
            if score(decoded) >= 3.6 or flags(decoded):
                candidates.append({'path':path+[f'XOR 0x{key:02x}'],'score':score(decoded),'text':decoded.decode('utf-8','replace'),'hex':decoded.hex(),'flags':flags(decoded)})
    candidates.sort(key=lambda x:x['score'],reverse=True)
    hits = [{'flag':f,'path':['input']} for f in flags(data)]
    for item in candidates:
        hits.extend({'flag':f,'path':item['path']} for f in item['flags'])
    unique = {}
    for hit in hits:
        unique.setdefault(hit['flag'],hit)
    compact = re.sub(r'\s','',text)
    hints = []
    for n,name in [(32,'MD5-sized'),(40,'SHA-1-sized'),(64,'SHA-256-sized'),(128,'SHA-512-sized')]:
        if len(compact) == n and re.fullmatch('[0-9a-fA-F]+',compact):
            hints.append(f'{name} hex value; length alone cannot identify a hash algorithm')
    return {'checks':['base64/base64url/base32','base58/base58check','hex/binary/decimal bytes','URL/HTML/hex/octal escapes','uuencode','zlib','Atbash','Morse','ROT1–25/ROT47/reversal','single-byte XOR'], 'states_checked':len(seen),'depth':depth,'xor_prefix_limit':4096,'flag_candidates':list(unique.values())[:100],'hints':hints,'candidates':candidates[:30], 'limitations':'Bounded heuristic search; does not break secure encryption. Flag patterns can produce false positives.'}

def xor_bytes(data, key):
    if not key:
        raise ValueError('XOR key cannot be empty')
    return bytes(c ^ key[i%len(key)] for i,c in enumerate(data))

def vigenere(text,key,decrypt=True):
    key = key.lower()
    if not key or not re.fullmatch('[a-z]+',key):
        raise ValueError('Vigenere key must contain ASCII letters only')
    out=[]; i=0
    for c in text:
        if c.isascii() and c.isalpha():
            delta = (ord(key[i%len(key)])-97) * (-1 if decrypt else 1)
            out.append(rot(c,delta)); i+=1
        else:
            out.append(c)
    return ''.join(out)

def root(n,k):
    if n < 0 or k < 1 or k > 65537:
        raise ValueError('Invalid root arguments')
    lo,hi=0,1 << ((n.bit_length()+k-1)//k)
    while lo < hi:
        mid=(lo+hi+1)//2
        if pow(mid,k) <= n: lo=mid
        else: hi=mid-1
    return lo

def wiener(n,e):
    a,b=e,n; pm2,pm1=0,1; qm2,qm1=1,0
    for _ in range(10000):
        if not b: break
        q,a,b=a//b,b,a%b
        k=q*pm1+pm2; d=q*qm1+qm2
        pm2,pm1=pm1,k; qm2,qm1=qm1,d
        if k and (e*d-1)%k == 0:
            phi=(e*d-1)//k; s=n-phi+1; disc=s*s-4*n
            if disc >= 0:
                r=math.isqrt(disc)
                if r*r==disc and (s+r)%2==0:
                    p=(s+r)//2; other=(s-r)//2
                    if p>1 and p*other==n: return p,other
    return None

def rsa_triage(params):
    def number(name,default=None):
        value=params.get(name,default)
        if value in (None,''): return None
        s=str(value).strip()
        v=int(s,16) if s.lower().startswith('0x') else int(s)
        if v < 0 or v.bit_length() > 8192: raise ValueError(f'{name}: expected a nonnegative integer up to 8192 bits')
        return v
    n,e,c=number('n'),number('e',65537),number('c')
    if n is None or n < 4 or e is None or e < 2 or e > n:
        raise ValueError('Supply n >= 4 and 2 <= e <= n')
    if c is not None and c >= n: raise ValueError('Ciphertext must be smaller than n')
    findings=[]; checks=[]; recovered=None; plaintext=[]
    p,q=number('p'),number('q')
    if p is not None:
        if p <= 1 or n%p: raise ValueError('p must be a nontrivial factor of n')
        q=n//p
        if q <= 1: raise ValueError('p must be smaller than n')
        recovered=(p,q); findings.append('User-supplied factor divides n')
    elif q is not None:
        if q <= 1 or n%q or q == n: raise ValueError('q must be a nontrivial factor of n')
        recovered=(n//q,q); findings.append('User-supplied factor divides n')
    checks.append('small-prime factors through 9999')
    if not recovered:
        for factor in [2]+list(range(3,10000,2)):
            if n%factor==0 and factor<n:
                recovered=(factor,n//factor); findings.append(f'Small factor: {factor}'); break
    checks.append('perfect-square modulus')
    square=math.isqrt(n)
    if square*square == n:
        recovered=(square,square); findings.append('Modulus is a perfect square')
    other=number('other_n')
    if other:
        checks.append('shared factor with other_n')
        g=math.gcd(n,other)
        if 1<g<n:
            recovered=(g,n//g); findings.append('Shared prime factor with second modulus')
    checks.append('Wiener small-private-exponent attack')
    if not recovered:
        recovered=wiener(n,e)
        if recovered: findings.append('Wiener attack recovered factors')
    checks.append('Fermat close-factor search (20000 iterations)')
    if not recovered and n%2:
        a=math.isqrt(n)
        if a*a<n:a+=1
        for _ in range(20000):
            b2=a*a-n; b=math.isqrt(b2)
            if b*b==b2 and a-b>1:
                recovered=(a-b,a+b); findings.append('Close factors recovered by Fermat'); break
            a+=1
    if c is not None:
        checks.append('ciphertext GCD with modulus')
        g=math.gcd(c,n)
        if 1<g<n:
            recovered=(g,n//g); findings.append('Ciphertext shares a factor with n')
        if e<=17:
            checks.append('exact low-exponent integer root (no modular wrap)')
            m=root(c,e)
            if pow(m,e)==c:
                plaintext.append({'method':'exact integer root','integer':str(m),'hex':m.to_bytes(max(1,(m.bit_length()+7)//8),'big').hex()})
                findings.append('Ciphertext has an exact e-th root; possible unpadded message')
    result={'checks':checks,'findings':findings,'factors':None,'plaintext_candidates':plaintext}
    if recovered:
        p,q=recovered; result['factors']={'p':str(p),'q':str(q)}
        # Validate probable primality before applying the two-prime RSA totient formula.
        if probable_prime(p) and probable_prime(q):
            phi=(p-1)*(q-1) if p!=q else p*(p-1)
            if math.gcd(e,phi)==1:
                d=pow(e,-1,phi); result['d']=str(d)
                if c is not None:
                    m=pow(c,d,n); blob=m.to_bytes(max(1,(m.bit_length()+7)//8),'big')
                    plaintext.append({'method':'RSA modular exponentiation','integer':str(m),'hex':blob.hex()})
            else: findings.append('e is not invertible modulo phi(n)')
        else: findings.append('Recovered factor is composite; two-prime decryption skipped')
    for item in plaintext:
        blob=bytes.fromhex(item['hex']); item['text']=blob.decode('utf-8','replace'); item['flags']=flags(blob)
    result['limitations']='Bounded checks for textbook RSA; no general factoring or OAEP decryption. Primality checks are probabilistic.'
    return result

def probable_prime(n):
    if n<2:return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n%p==0:return n==p
    d=n-1;s=0
    while d%2==0: s+=1;d//=2
    for a in (2,3,5,7,11,13,17,19,23,29,31,37):
        if a>=n:continue
        x=pow(a,d,n)
        if x in (1,n-1):continue
        for _ in range(s-1):
            x=x*x%n
            if x==n-1:break
        else:return False
    return True

def hash_lookup(target, words, algorithm='sha256'):
    if algorithm not in ('md5','sha1','sha256','sha512'): raise ValueError('Unsupported hash algorithm')
    target=target.strip().lower(); count=0
    for word in words:
        count+=1
        if count>1000000:break
        if hashlib.new(algorithm,word.rstrip('\r\n').encode()).hexdigest()==target:
            return {'found':word.rstrip('\r\n'),'checked':count,'algorithm':algorithm}
    return {'found':None,'checked':min(count,1000000),'algorithm':algorithm}
