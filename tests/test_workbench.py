import base64
import binascii
import bz2
import gzip
from io import BytesIO
import hashlib
import http.client
import json
import os
import lzma
import re
from pathlib import Path
import struct
import tarfile
import tempfile
import threading
import unittest
import zipfile
import zlib
from unittest.mock import patch
from http.server import ThreadingHTTPServer
from ctf_workbench.crypto import structured_transforms, auto_crypto, rsa_triage, vigenere, xor_bytes, hash_lookup, root, wiener, probable_prime
from ctf_workbench.analysis import inspect_file, elf_headers
from ctf_workbench.tools import ghidra_executable, matching_workload_tools, run_tool, tool_available
from ctf_workbench.server import make_handler

class CryptoTests(unittest.TestCase):
    def assertFlag(self,text,expected,depth=3):
        r=auto_crypto(text,depth);self.assertIn(expected,[x['flag'] for x in r['flag_candidates']]);return r
    def test_raw(self):self.assertFlag('flag{plain}','flag{plain}')
    def test_nested_base64(self):
        r=self.assertFlag(base64.b64encode(base64.b64encode(b'flag{layered}')).decode(),'flag{layered}')
        self.assertEqual(next(x for x in r['flag_candidates'] if x['flag']=='flag{layered}')['path'],['base64','base64'])
    def test_hex(self):self.assertFlag(b'CTF{hex_test}'.hex(),'CTF{hex_test}')
    def test_base32(self):self.assertFlag(base64.b32encode(b'flag{base32}').decode(),'flag{base32}')
    def test_base58_known_vectors_and_checksum(self):
        plain = '5FPzvDxd8k4wqTrLJjzJTye9z'
        checked = 'vwm8z6qLvjhZPLpB2wm7GFMGAgeqpjRRV5EidQ'
        for value, flag, path in (
            (plain, 'flag{base58_input}', ['base58']),
            (checked, 'flag{checked_zip}', ['base58check', 'base64']),
        ):
            with self.subTest(value=value):
                self.assertIn({'flag': flag, 'path': path}, auto_crypto(value)['flag_candidates'])
        invalid = (checked[:-1] + 'R').encode()
        self.assertNotIn('base58check', dict(structured_transforms(invalid)))
        for token in (b'I0OInvalid', b'2' * 1025):
            self.assertFalse({'base58', 'base58check'} & dict(structured_transforms(token)).keys())

    def test_binary(self):self.assertFlag(''.join(f'{x:08b}' for x in b'flag{binary}'),'flag{binary}')
    def test_url(self):self.assertFlag('flag%7Burl%7D','flag{url}')
    def test_caesar(self):self.assertFlag('synt{ebg13}','flag{rot13}')
    def test_xor_search(self):self.assertFlag(bytes(c^42 for c in b'flag{xor_found}').hex(),'flag{xor_found}')
    def test_morse(self):self.assertIn('HELLO WORLD',[x['text'] for x in auto_crypto('.... . .-.. .-.. --- / .-- --- .-. .-.. -..')['candidates']])
    def test_atbash(self):self.assertFlag('uozt{zgyzhs}', 'flag{atbash}')
    def test_octal_escape(self):self.assertFlag(r'\146\154\141\147\173octal\175', 'flag{octal}')
    def test_uuencode(self):
        encoded = binascii.b2a_uu(b'flag{uuencode}').decode().rstrip('\n')
        self.assertFlag(f'begin 644 clue.txt\n{encoded}\n`\nend\n', 'flag{uuencode}')
    def test_zlib_crypto_decode(self):
        encoded = zlib.compress(b'flag{zlib_text}')
        self.assertFlag(encoded.hex(), 'flag{zlib_text}')
    def test_vigenere(self):self.assertEqual(vigenere('LXFOPV EF RNHR','LEMON'),'ATTACK AT DAWN')
    def test_xor_reversible(self):
        d=b'hello\x00\xff';key=b'abc';self.assertEqual(xor_bytes(xor_bytes(d,key),key),d)
    def test_empty_xor(self):
        with self.assertRaises(ValueError):xor_bytes(b'a',b'')
    def test_size_limit(self):
        with self.assertRaises(ValueError):auto_crypto('x'*32769)
    def test_hash_wordlist(self):self.assertEqual(hash_lookup(hashlib.sha256(b'ctf-password').hexdigest(),['wrong','ctf-password\n'])['found'],'ctf-password')
    def test_hash_miss(self):self.assertIsNone(hash_lookup('0'*64,['a'])['found'])
    def test_hash_ambiguity(self):self.assertTrue(auto_crypto('a'*64)['hints'])
    def test_root(self):
        for k in (2,3,5):
            self.assertEqual(root(12345**k,k),12345);self.assertEqual(root(12345**k-1,k),12344)
    def test_rsa_known(self):
        r=rsa_triage({'n':3233,'e':17,'c':2790});self.assertEqual(r['plaintext_candidates'][-1]['text'],'A');self.assertEqual(int(r['d']),2753)
    def test_rsa_low_exponent(self):self.assertEqual(rsa_triage({'n':1000000007*1000000009,'e':3,'c':65**3})['plaintext_candidates'][0]['text'],'A')
    def test_rsa_shared_prime(self):
        p,q=1000000007,1000000009;r=rsa_triage({'n':p*q,'other_n':p*1000000033,'e':65537});self.assertIn('Shared prime factor with second modulus',r['findings'])
    def test_rsa_fermat(self):self.assertIn('Close factors recovered by Fermat',rsa_triage({'n':10007*10009,'e':65537})['findings'])
    def test_wiener(self):
        p,q=1009,1013;n=p*q;d=5;e=pow(d,-1,(p-1)*(q-1));self.assertEqual(set(wiener(n,e)),{p,q})
    def test_square_modulus(self):
        p=101;n=p*p;e=3;r=rsa_triage({'n':n,'e':e,'c':pow(65,e,n)});self.assertEqual(r['plaintext_candidates'][-1]['text'],'A')
    def test_invalid_factor(self):
        with self.assertRaises(ValueError):rsa_triage({'n':3233,'e':17,'p':7})
    def test_composite_factor(self):self.assertNotIn('d',rsa_triage({'n':105,'e':11,'p':15,'c':2}))
    def test_probable_prime(self):self.assertTrue(probable_prime(1000000007));self.assertFalse(probable_prime(561))

class FileTests(unittest.TestCase):
    def test_file_flags(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'sample';p.write_bytes(b'flag{raw}\n'+base64.b64encode(b'flag{encoded}')+b'\x00'+'flag{wide}'.encode('utf-16le'))
            found=[x['flag'] for x in inspect_file(p)['flag_candidates']]
            for flag in ('flag{raw}','flag{encoded}','flag{wide}'):self.assertIn(flag,found)

    def test_l3m0n_flag_prefix(self):
        report = self.analyze_bytes(b'Here is the answer: L3m0n{green_tea}')
        self.assertIn('L3m0n{green_tea}', [hit['flag'] for hit in report['flag_candidates']])

    def test_atbash_file_probe_uses_known_flag_prefixes(self):
        report = self.analyze_bytes(b'uozt{zgyzhs}')
        hit = next(hit for hit in report['flag_candidates'] if hit['flag'] == 'flag{atbash}')
        self.assertEqual(hit['path'], ['Atbash'])
        placeholder = self.analyze_bytes(b'CTF{CENSORED}')
        self.assertEqual([hit['flag'] for hit in placeholder['placeholder_candidates']], ['CTF{CENSORED}'])
        self.assertNotIn('XGU{CENSORED}', [hit['flag'] for hit in placeholder['flag_candidates']])
    def analyze_bytes(self, content, **kwargs):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'challenge'
            path.write_bytes(content)
            return inspect_file(path, **kwargs)

    def test_nested_zip_base64_and_gzip_evidence(self):
        stream = BytesIO()
        clue = base64.b64encode(gzip.compress(b'flag{nested_archive}'))
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('../../clue.txt', b'encoded hint: ' + clue)
        report = self.analyze_bytes(stream.getvalue())
        hit = next(item for item in report['flag_candidates'] if item['flag'] == 'flag{nested_archive}')
        self.assertEqual(hit['path'], [
            'ZIP member ../../clue.txt', 'token at byte 14', 'base64', 'gzip at byte 0',
        ])
        self.assertEqual(hit['offset'], 0)
        self.assertEqual(report['coverage']['zip_members_scanned'], 1)
        self.assertEqual(report['coverage']['gzip_streams_scanned'], 1)

    def test_embedded_zlib_and_base64_flag_evidence(self):
        clue = zlib.compress(base64.b64encode(b'flag{embedded_zlib}'))
        report = self.analyze_bytes(b'prefix:' + clue + b':suffix')
        hit = next(item for item in report['flag_candidates'] if item['flag'] == 'flag{embedded_zlib}')
        self.assertEqual(hit['path'], [f'zlib at byte 7', 'base64'])
        self.assertEqual(report['coverage']['zlib_streams_scanned'], 1)

    def test_exact_prefix_and_offset_after_decoy_strings(self):
        clue = base64.b64encode(b'CampusCTF{late_hit}'.hex().encode())
        content = b'\xff'.join(b'diagnostic%03d' % n for n in range(40))
        report = self.analyze_bytes(content + b'\xff clue=' + clue, flag_prefix='CampusCTF')
        self.assertEqual([hit['flag'] for hit in report['flag_candidates']], ['CampusCTF{late_hit}'])
        self.assertEqual(report['flag_candidates'][0]['path'][-2:], ['base64', 'hex'])
        self.assertEqual(self.analyze_bytes(b'campusctf{case}', flag_prefix='CampusCTF')['flag_candidates'], [])

    def test_utf16be_and_embedded_gzip(self):
        wide = 'CTF{wide_be}'.encode('utf-16be')
        blob = b'\xff' + wide + b'\xff' + gzip.compress(b'flag{embedded}')
        report = self.analyze_bytes(blob)
        hits = {hit['flag']: hit for hit in report['flag_candidates']}
        self.assertEqual(hits['CTF{wide_be}']['path'], ['UTF-16BE at byte 1'])
        self.assertEqual(hits['flag{embedded}']['path'], [f'gzip at byte {len(wide) + 2}'])

    def test_targeted_xor_after_hex(self):
        clue = bytes(value ^ 42 for value in b'flag{xor_layer}').hex().encode()
        report = self.analyze_bytes(clue)
        hit = next(item for item in report['flag_candidates'] if item['flag'] == 'flag{xor_layer}')
        self.assertEqual(hit['path'][-2:], ['hex', 'XOR 0x2a'])

    def test_skip_oversized_and_unsupported_members(self):
        stream = BytesIO()
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('oversized.txt', b'A' * (2 * 1024 * 1024) + b'flag{too_large}')
            archive.writestr('lzma.txt', b'text', compress_type=zipfile.ZIP_LZMA)
            archive.writestr('small.txt', b'flag{small}')
        report = self.analyze_bytes(stream.getvalue())
        self.assertEqual([hit['flag'] for hit in report['flag_candidates']], ['flag{small}'])
        self.assertEqual(report['coverage']['zip_members_skipped'], 2)
        self.assertIn('ZIP member or derived bytes', report['coverage']['flag_search_limits_reached'])

    def test_no_decode_keeps_raw_and_metadata(self):
        stream = BytesIO()
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('clue.txt', b'flag{hidden}')
            archive.comment = b'flag{visible}'
        report = self.analyze_bytes(stream.getvalue(), decode=False)
        self.assertEqual([hit['flag'] for hit in report['flag_candidates']], ['flag{visible}'])
        self.assertFalse(report['coverage']['archive_members_scanned'])
        self.assertEqual(report['archive']['entry_count'], 1)

    def test_png_text_and_filtered_red_channel(self):
        def chunk(kind, value):
            return struct.pack('>I', len(value)) + kind + value + struct.pack('>I', zlib.crc32(kind + value))

        message = b'flag{red_channel}'
        pixels = bytearray()
        for byte in message:
            for index in range(7, -1, -1):
                pixels.extend((80 | ((byte >> index) & 1), 120, 180))
        # Store the row using PNG Sub filtering.
        filtered = bytes((value - (pixels[i - 3] if i >= 3 else 0)) & 255 for i, value in enumerate(pixels))
        header = struct.pack('>IIBBBBB', len(message) * 8, 1, 8, 2, 0, 0, 0)
        text = b'clue\0\0' + zlib.compress(base64.b64encode(b'flag{metadata_layer}'))
        png = (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', header) + chunk(b'zTXt', text)
               + chunk(b'IDAT', zlib.compress(b'\1' + filtered)) + chunk(b'IEND', b''))
        report = self.analyze_bytes(png, workload='forensics')
        hits = {item['flag']: item['path'] for item in report['flag_candidates']}
        self.assertEqual(hits['flag{red_channel}'], ['PNG R LSB'])
        self.assertEqual(hits['flag{metadata_layer}'], ['PNG zTXt at byte 33', 'base64'])
        self.assertEqual(report['coverage']['png_text_chunks_scanned'], 1)
        self.assertEqual(report['coverage']['png_pixel_streams_scanned'], 4)
        self.assertEqual(report['external_tools'], [])

    def test_nested_tar_gzip_base64(self):
        buffer = BytesIO()
        with tarfile.open(fileobj=buffer, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            clue = base64.b64encode(b'flag{tar_payload}')
            entry = tarfile.TarInfo('../../notes.txt')
            entry.size = len(clue)
            archive.addfile(entry, BytesIO(clue))
            link = tarfile.TarInfo('ignored')
            link.type = tarfile.SYMTYPE
            link.linkname = '../../notes.txt'
            archive.addfile(link)
        report = self.analyze_bytes(gzip.compress(buffer.getvalue()))
        hit = next(item for item in report['flag_candidates'] if item['flag'] == 'flag{tar_payload}')
        self.assertEqual(hit['path'], ['gzip at byte 0', 'TAR member ../../notes.txt', 'base64'])
        self.assertEqual(report['coverage']['tar_members_scanned'], 1)
        self.assertEqual(report['coverage']['tar_members_skipped'], 1)

    def test_decodes_flags_from_file_tool_output(self):
        clue = base64.b64encode(b'flag{from_pdf_text}').decode()
        result = {'tool': 'pdftotext', 'status': 'ok', 'output': 'Clue: ' + clue}
        with patch('ctf_workbench.analysis.run_tool', return_value=result):
            report = self.analyze_bytes(b'%PDF-1.4', external=('pdftotext',), workload='forensics')
        hit = next(item for item in report['flag_candidates'] if item['flag'] == 'flag{from_pdf_text}')
        self.assertEqual(hit['source'], 'tool pdftotext')
        self.assertEqual(hit['path'][-1], 'base64')

    def test_zip_scans_more_than_32_files_and_reports_nested_members(self):
        nested = BytesIO()
        with zipfile.ZipFile(nested, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('clue.dat', base64.b64encode(b'flag{inner_file}'))
        outer = BytesIO()
        with zipfile.ZipFile(outer, 'w', zipfile.ZIP_DEFLATED) as archive:
            for number in range(40):
                archive.writestr(f'folder-{number}/', b'')
                archive.writestr(f'folder-{number}/notes.txt', f'Ordinary note number {number}')
            archive.writestr('nested.zip', nested.getvalue())
            archive.writestr('last.weird', base64.b64encode(b'flag{last_file}'))
        report = self.analyze_bytes(outer.getvalue())
        hits = {hit['flag']: hit['path'] for hit in report['flag_candidates']}
        self.assertEqual(hits['flag{inner_file}'][:2], ['ZIP member nested.zip', 'ZIP member clue.dat'])
        self.assertEqual(hits['flag{last_file}'][0], 'ZIP member last.weird')
        members = report['coverage']['zip_members']
        self.assertEqual(report['coverage']['zip_members_scanned'], 43)
        self.assertEqual(sum(entry['status'] == 'directory' for entry in members), 40)
        self.assertIn({
            'path': ['ZIP member nested.zip', 'ZIP member clue.dat'], 'status': 'scanned',
            'type': 'Text', 'basis': 'printable UTF-8 sample',
        }, members)

    def test_zip_format_routing_runs_pdf_text_extraction(self):
        stream = BytesIO()
        with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
            archive.writestr('source.sage', 'x = 42')
            archive.writestr('document.unknown', b'%PDF-1.5 fake document')
        clue = base64.b64encode(b'flag{inside_nested_pdf}').decode()
        def test_adapter(name, path, **kwargs):
            if name == 'pdftotext':
                self.assertEqual(path.read_bytes(), b'%PDF-1.5 fake document')
                return {'tool': name, 'status': 'ok', 'output': clue}
            return {'tool': name, 'status': 'ok', 'output': ''}
        with patch('ctf_workbench.analysis.tool_available', return_value=True), patch(
            'ctf_workbench.analysis.run_tool', side_effect=test_adapter,
        ):
            report = self.analyze_bytes(stream.getvalue(), external='auto', workload='forensics')
        members = report['coverage']['zip_members']
        self.assertEqual([member['type'] for member in members], ['SageMath source', 'PDF'])
        flag = next(hit for hit in report['flag_candidates'] if hit['flag'] == 'flag{inside_nested_pdf}')
        self.assertEqual(flag['source'], 'tool pdftotext')
        self.assertEqual(flag['path'], ['ZIP member document.unknown', 'base64'])

    def test_report_distinguishes_placeholder_flags(self):
        report = self.analyze_bytes(b'CTF{CENSORED}\nflag{a_real_candidate}')
        self.assertEqual([hit['flag'] for hit in report['placeholder_candidates']], ['CTF{CENSORED}'])
        self.assertEqual([hit['flag'] for hit in report['flag_candidates']], ['flag{a_real_candidate}'])

    def test_xz_and_bzip2_streams(self):
        clue = base64.b64encode(b'flag{compressed_text}')
        for compress, label in ((lzma.compress, 'XZ stream'), (bz2.compress, 'bzip2 stream')):
            with self.subTest(label=label):
                report = self.analyze_bytes(compress(clue))
                hit = next(hit for hit in report['flag_candidates'] if hit['flag'] == 'flag{compressed_text}')
                self.assertEqual(hit['path'], [label, 'base64'])

    def test_reverse_workload_reads_pe_header(self):
        dos = bytearray(64)
        dos[:2] = b'MZ'
        struct.pack_into('<I', dos, 60, 64)
        header = b'PE\0\0' + struct.pack('<HHIIIHH', 0x8664, 3, 0, 0, 0, 20, 0x2000)
        optional = struct.pack('<H14xI', 0x20b, 0x1000)
        report = self.analyze_bytes(bytes(dos) + header + optional, workload='reverse')
        self.assertEqual(report['type'], 'PE')
        self.assertEqual(report['workloads']['reverse']['pe'], {
            'machine': '0x8664', 'sections': 3, 'kind': 'DLL', 'bits': 64, 'entry_rva': '0x1000',
        })

    def test_public_key_adapter_only_on_matching_workload(self):
        key = b'-----BEGIN PUBLIC KEY-----\n'
        with patch('ctf_workbench.tools.shutil.which', return_value='/installed'), patch(
            'ctf_workbench.analysis.run_tool', return_value={'tool': 'openssl', 'status': 'ok'},
        ) as run:
            report = self.analyze_bytes(key, external='auto', workload='crypto')
            self.assertEqual(report['coverage']['external_checks_ok'], ['openssl'])
            self.assertEqual(run.call_args.args[0], 'openssl')
            run.reset_mock()
            self.analyze_bytes(key, external='auto', workload='reverse')
            self.assertEqual(run.call_args.args[0], 'file')

    def test_ghidra_is_selected_for_elf_when_installed(self):
        with patch('ctf_workbench.tools.ghidra_executable', return_value='/opt/ghidra/support/analyzeHeadless'):
            self.assertTrue(tool_available('ghidra'))
            self.assertIn('ghidra', matching_workload_tools(b'\x7fELF' + b'\0' * 64, 'reverse'))

    def test_ghidra_requires_native_decompiler_for_host_architecture(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            launcher = home / 'support' / 'analyzeHeadless'
            launcher.parent.mkdir()
            launcher.write_text('#!/bin/sh\n')
            launcher.chmod(0o755)
            with patch.dict(os.environ, {'GHIDRA_HOME': str(home)}), patch('ctf_workbench.tools.platform.machine', return_value='aarch64'):
                self.assertIsNone(ghidra_executable())
            decompiler = home / 'Ghidra' / 'Features' / 'Decompiler' / 'os' / 'linux_x86_64' / 'decompile'
            decompiler.parent.mkdir(parents=True)
            decompiler.write_text('not for this architecture')
            decompiler.chmod(0o755)
            with patch.dict(os.environ, {'GHIDRA_HOME': str(home)}), patch('ctf_workbench.tools.platform.machine', return_value='aarch64'):
                self.assertIsNone(ghidra_executable())
            with patch.dict(os.environ, {'GHIDRA_HOME': str(home)}), patch('ctf_workbench.tools.platform.machine', return_value='x86_64'):
                self.assertEqual(ghidra_executable(), str(launcher))

    def test_elf_hardening(self):
        ident=b'\x7fELF'+bytes([2,1,1])+b'\0'*9
        header=struct.pack('<HHIQQQIHHHHHH',3,62,1,0x1000,64,0,0,64,56,2,64,0,0)
        ph=struct.pack('<IIQQQQQQ',0x6474e551,6,0,0,0,0,0,16)+struct.pack('<IIQQQQQQ',0x6474e552,4,0,0,0,0,0,16)
        r=elf_headers(ident+header+ph);self.assertEqual(r['bits'],64);self.assertIn('non-executable',r['NX_stack']);self.assertIn('present',r['RELRO'])
    def test_zip_list(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.zip'
            with zipfile.ZipFile(p,'w') as z:z.writestr('note.txt','hello')
            self.assertEqual(inspect_file(p)['archive']['entry_count'],1)
    @unittest.skipUnless(tool_available('tesseract'), 'Tesseract and Pillow required')
    def test_ocr_skips_nonimages(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'looks-like-an-image.png'
            path.write_bytes(b'clue.txt')
            with patch('ctf_workbench.tools.subprocess.Popen') as start:
                result = run_tool('tesseract', path)
            self.assertEqual(result['status'], 'skipped')
            start.assert_not_called()

    def test_missing_tool(self):
        with tempfile.NamedTemporaryFile() as f,patch('ctf_workbench.tools.shutil.which',return_value=None):self.assertEqual(run_tool('file',f.name)['status'],'missing')
    def test_tool_allowlist(self):
        with tempfile.NamedTemporaryFile() as f:
            with self.assertRaises(ValueError):run_tool('sh',f.name)
    def test_real_tool(self):
        import shutil
        if not shutil.which('file'):self.skipTest('file not installed')
        with tempfile.NamedTemporaryFile() as f:
            f.write(b'CTF sample\n');f.flush();r=run_tool('file',f.name);self.assertEqual(r['status'],'ok');self.assertIn('text',r['output'])
    def test_tool_timeout(self):
        import os
        if os.name!='posix':self.skipTest('POSIX helper')
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'fake';p.write_text('#!/usr/bin/env python3\nimport time\ntime.sleep(5)\n');p.chmod(0o700)
            with patch('ctf_workbench.tools.shutil.which',return_value=str(p)):self.assertEqual(run_tool('file',p,timeout=1)['status'],'timeout')

class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http=ThreadingHTTPServer(('127.0.0.1',0),make_handler('test-token',0));cls.port=cls.http.server_port;cls.http.RequestHandlerClass=make_handler('test-token',cls.port)
        cls.thread=threading.Thread(target=cls.http.serve_forever,daemon=True);cls.thread.start()
    @classmethod
    def tearDownClass(cls):cls.http.shutdown();cls.http.server_close();cls.thread.join()
    def request(self,path,data=None,auth=True):
        conn=http.client.HTTPConnection('127.0.0.1',self.port);headers={'Content-Type':'application/json'}
        if auth:headers['Authorization']='Bearer test-token'
        conn.request('GET' if data is None else 'POST',path,None if data is None else json.dumps(data),headers)
        r=conn.getresponse();status=r.status;body=r.read();conn.close();return status,body
    def test_page(self):
        status,body=self.request('/');self.assertEqual(status,200);self.assertIn(b'CTF Workbench',body)
    def test_unauthorized(self):self.assertEqual(self.request('/api/doctor',auth=False)[0],403)
    def test_plain_local_url_bootstraps_an_authenticated_upload(self):
        connection = http.client.HTTPConnection('127.0.0.1', self.port)
        try:
            connection.request('GET', '/api/session', headers={'X-CTF-Workbench': '1'})
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            token = json.loads(response.read())['token']
            blob = base64.b64encode(b'flag{plain_url}').decode()
            connection.request('POST', '/api/analyze', json.dumps({'data': blob}), {
                'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json',
            })
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertIn(b'flag{plain_url}', response.read())
        finally:
            connection.close()

    def analyze_dashboard_sample(self, use_ocr):
        status, page = self.request('/')
        self.assertEqual(status, 200)
        blob = re.search(rb"const demo = '([^']+)'", page)[1].decode()
        with patch('ctf_workbench.analysis.tool_available', side_effect=lambda name: use_ocr and name == 'tesseract'):
            status, body = self.request('/api/analyze', {
                'name': 'sample.zip', 'data': blob, 'workload': 'all', 'auto_tools': use_ocr,
            })
        self.assertEqual(status, 200)
        return json.loads(body)

    def test_sample_upload_follows_checked_encoding_in_nested_zip(self):
        report = self.analyze_dashboard_sample(use_ocr=False)
        hits = {entry['flag']: entry for entry in report['flag_candidates']}
        self.assertEqual(hits['flag{nested_member}']['path'], [
            'ZIP member nested.zip', 'ZIP member bonus.txt', 'base58check', 'base64',
        ])
        self.assertIn('flag{follow_the_file}', hits)
        self.assertNotIn('CTF{PIXELS}', hits)
        self.assertEqual(report['coverage']['zip_members_scanned'], 5)

    @unittest.skipUnless(tool_available('tesseract'), 'Tesseract and Pillow required')
    def test_sample_upload_reads_pixels_in_extensionless_image(self):
        report = self.analyze_dashboard_sample(use_ocr=True)
        hit = next(entry for entry in report['flag_candidates'] if entry['flag'] == 'CTF{PIXELS}')
        self.assertEqual(hit['source'], 'tool tesseract')
        self.assertEqual(hit['path'], ['ZIP member nested.zip', 'ZIP member poster.dat'])

    def test_session_bootstrap_rejects_cross_origin_requests(self):
        for headers in ({}, {'X-CTF-Workbench': '1', 'Origin': 'https://example.org'},
                        {'X-CTF-Workbench': '1', 'Sec-Fetch-Site': 'same-site'},
                        {'X-CTF-Workbench': '1', 'Host': 'example.org'}):
            with self.subTest(headers=headers):
                connection = http.client.HTTPConnection('127.0.0.1', self.port)
                try:
                    connection.request('GET', '/api/session', headers=headers)
                    response = connection.getresponse()
                    self.assertEqual(response.status, 403)
                    self.assertNotIn(b'test-token', response.read())
                finally:
                    connection.close()

    def test_stale_token_has_recovery_message(self):
        status, body = self.request('/api/analyze', {'data': 'YQ=='}, auth=False)
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(body)['code'], 'session_token')
        self.assertIn(b'Retry the analysis', body)

    def test_crypto_api(self):
        status,body=self.request('/api/crypto',{'text':base64.b64encode(b'flag{api}').decode()});self.assertEqual(status,200);self.assertIn(b'flag{api}',body)
    def test_hash_api(self):
        status,body=self.request('/api/hash',{
            'target': hashlib.sha256(b'local-secret').hexdigest(), 'algorithm': 'sha256',
            'words': 'wrong\nlocal-secret\n',
        })
        self.assertEqual(status,200);self.assertEqual(json.loads(body)['found'],'local-secret')
    def test_hash_api_size_limit(self):
        self.assertEqual(self.request('/api/hash',{'target':'0'*64,'words':'x'*(2*1024*1024+1)})[0],400)
    def test_file_api(self):
        status,body=self.request('/api/analyze',{'data':base64.b64encode(b'flag{upload}').decode(),'name':'../../sample.txt'});self.assertEqual(status,200);self.assertIn(b'flag{upload}',body)
    def test_file_api_flag_prefix(self):
        blob = b'flag{unrelated} ' + base64.b64encode(b'MyCTF{expected}')
        status, body = self.request('/api/analyze', {
            'data': base64.b64encode(blob).decode(), 'flag_prefix': 'MyCTF',
        })
        self.assertEqual(status, 200)
        hits = json.loads(body)['flag_candidates']
        self.assertEqual([hit['flag'] for hit in hits], ['MyCTF{expected}'])
        self.assertEqual(hits[0]['path'][-1], 'base64')
        status, _ = self.request('/api/analyze', {'data': 'YQ==', 'flag_prefix': '.*'})
        self.assertEqual(status, 400)

    def test_file_upload_uses_workload_and_installed_tools_only(self):
        blob = base64.b64encode(base64.b64encode(b'flag{workload}')).decode()
        with patch('ctf_workbench.tools.shutil.which', return_value=None):
            status, body = self.request('/api/analyze', {
                'data': blob, 'name': 'clue.txt', 'workload': 'forensics', 'auto_tools': True,
            })
        self.assertEqual(status, 200)
        report = json.loads(body)
        self.assertEqual(report['workload'], 'forensics')
        self.assertEqual(report['flag_candidates'][0]['flag'], 'flag{workload}')
        self.assertEqual(report['external_tools'], [])
        self.assertIn('file', report['coverage']['external_checks_missing'])
        status, _ = self.request('/api/analyze', {'data': blob, 'workload': 'crypto', 'tools': ['nm']})
        self.assertEqual(status, 400)

    def test_invalid_base64(self):self.assertEqual(self.request('/api/analyze',{'data':'%%%','name':'x'})[0],400)
    def test_reject_unknown_tool(self):self.assertEqual(self.request('/api/analyze',{'data':'YQ==','tools':['sh']})[0],400)
    def test_rsa_bad_input(self):self.assertEqual(self.request('/api/rsa',{'n':'bad'})[0],400)
    def test_doctor(self):
        status,body=self.request('/api/doctor');self.assertEqual(status,200);self.assertIn('tools',json.loads(body))

if __name__=='__main__':unittest.main()
