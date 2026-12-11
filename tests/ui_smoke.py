"""Optional dashboard smoke test: python tests/ui_smoke.py (requires Playwright)."""
import base64
import json
from pathlib import Path
import sys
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
            page.goto(f'http://127.0.0.1:{port}/')
            page.locator('#autotools').evaluate('(checkbox) => { checkbox.checked = false; }')
            page.locator('#example').click()
            page.locator('#flags').get_by_text('flag{follow_the_file}', exact=True).wait_for()
            assert 'ZIP member clue.txt' in page.locator('#flags').inner_text()
            assert 'flag{nested_member}' in page.locator('#flags').inner_text()
            assert 'base58check' in page.locator('#flags').inner_text()
            assert 'ZIP members · 5 scanned' in page.locator('#coverage').inner_text()
            with page.expect_download() as pending:
                page.locator('#download').click()
            assert 'flag{follow_the_file}' in Path(pending.value.path()).read_text()
            page.get_by_role('button', name='Crypto & decoding', exact=True).click()
            page.locator('#sample').set_input_files({
                'name': 'encoded.txt', 'mimeType': 'text/plain',
                'buffer': base64.b64encode(b'flag{upload_smoke}'),
            })
            page.locator('#inspect').click()
            page.locator('#flags').get_by_text('flag{upload_smoke}', exact=True).wait_for()
            result = json.loads(page.locator('#result').text_content())
            assert result['workload'] == 'crypto'
            assert result['external_tools'] == []
            # A flag containing HTML stays a text node.
            page.locator('#sample').set_input_files({
                'name': 'markup.txt', 'mimeType': 'text/plain', 'buffer': b'flag{<img src=x>}',
            })
            page.locator('#inspect').click()
            page.locator('#flags').get_by_text('flag{<img src=x>}', exact=True).wait_for()
            assert page.locator('#flags img').count() == 0
            page.locator('#crypto-mode-button').click()
            page.locator('#decode-text').fill(base64.b64encode(b'flag{crypto_lab}').decode())
            page.locator('#decoded-filename').fill('crypto-output.bin')
            page.locator('#decode-form button[type="submit"]').click()
            page.locator('#decode-form .crypto-flags').get_by_text('flag{crypto_lab}', exact=True).first.wait_for()
            cards = page.locator('#decode-form .crypto-flags .hit')
            downloadable = None
            for index in range(cards.count()):
                card = cards.nth(index)
                if 'flag{crypto_lab}' in card.inner_text() and card.get_by_role('button', name='Download decoded bytes').count():
                    downloadable = card.get_by_role('button', name='Download decoded bytes')
                    break
            assert downloadable is not None
            with page.expect_download() as pending:
                downloadable.click()
            download = pending.value
            assert download.suggested_filename == 'crypto-output.bin'
            assert Path(download.path()).read_bytes() == b'flag{crypto_lab}'
            page.set_viewport_size({'width':390,'height':844})
            assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
            assert not errors,errors
            browser.close()
            print('PASS: sample ZIP, JSON download, workload upload, text rendering, Crypto Lab decode/file export, mobile width, no JavaScript errors')
    finally:server.shutdown();server.server_close();worker.join()

if __name__=='__main__':main()
