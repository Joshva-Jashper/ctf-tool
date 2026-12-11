"""Optional dashboard smoke test: python tests/ui_smoke.py (requires Playwright)."""
import base64
import json
from pathlib import Path
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from ctf_workbench.server import make_handler
from playwright.sync_api import sync_playwright

def main():
    server=ThreadingHTTPServer(('127.0.0.1',0),make_handler('smoke-token',0));port=server.server_port
    server.RequestHandlerClass=make_handler('smoke-token',port)
    worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start()
    try:
        with sync_playwright() as p:
            import os
            kwargs={'headless':True}
            if os.environ.get('CTF_BROWSER_EXECUTABLE'):kwargs['executable_path']=os.environ['CTF_BROWSER_EXECUTABLE']
            browser=p.chromium.launch(**kwargs)
            page=browser.new_page(viewport={'width':1440,'height':1000});errors=[];page.on('pageerror',lambda e:errors.append(str(e)))
            page.goto(f'http://127.0.0.1:{port}/#token=smoke-token')
            page.locator('#example').click();page.locator('#decode').click();page.wait_for_function("document.querySelector('#status').textContent.startsWith('Analysis complete')")
            result=json.loads(page.locator('#result').inner_text());assert any(x['flag']=='flag{follow_the_layers}' for x in result['flag_candidates'])
            with page.expect_download() as pending:page.locator('#download').click()
            download=pending.value
            assert 'flag{follow_the_layers}' in Path(download.path()).read_text()
            page.get_by_role('button',name='RSA weakness checks',exact=True).click();page.locator('#rsaExample').click();page.locator('#rsaRun').click()
            page.wait_for_function("document.querySelector('#result').textContent.includes('RSA modular exponentiation')")
            result=json.loads(page.locator('#result').inner_text());assert result['plaintext_candidates'][-1]['text']=='A'
            page.get_by_role('button',name='File & binary triage',exact=True).click()
            page.locator('#sample').set_input_files({'name':'sample.bin','mimeType':'application/octet-stream','buffer':b'\x00'+base64.b64encode(b'flag{upload_smoke}')+b'\x00'})
            page.locator('#inspect').click();page.wait_for_function("document.querySelector('#result').textContent.includes('flag{upload_smoke}')")
            result=json.loads(page.locator('#result').inner_text());assert any(x['flag']=='flag{upload_smoke}' for x in result['flag_candidates'])
            assert result['external_tools']
            # Input containing HTML is rendered as text; it must not create an element.
            page.get_by_role('button',name='Crypto lab',exact=True).click();page.locator('#cipher').fill('flag{<img src=x onerror=alert(1)>}')
            page.locator('#decode').click();page.wait_for_function("document.querySelector('#status').textContent.startsWith('Analysis complete')")
            assert page.locator('#flags img').count()==0
            page.set_viewport_size({'width':390,'height':844})
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            assert not errors,errors
            browser.close()
            print('PASS: layered decoding, JSON download, RSA, file upload + auto tools, text rendering, mobile width, no JavaScript errors')
    finally:server.shutdown();server.server_close();worker.join()

if __name__=='__main__':main()
