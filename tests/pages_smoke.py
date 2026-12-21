"""Exercise the actual GitHub Pages-compatible static workbench."""
import pathlib, threading, http.server, hashlib, json, os
from playwright.sync_api import sync_playwright,expect
class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self,*args,**kwargs):super().__init__(*args,directory=str(pathlib.Path(__file__).resolve().parents[1]/"pages"),**kwargs)
    def log_message(self,*args):pass
def main():
    server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        with sync_playwright() as p:
            browser=p.chromium.launch(**({"executable_path":os.environ["CHROMIUM_PATH"]} if os.getenv("CHROMIUM_PATH") else {}),headless=True,args=["--no-sandbox"])
            page=browser.new_page(viewport={"width":1280,"height":900});errors=[];page.on("pageerror",lambda e:errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{server.server_port}/")
            page.locator('#hash-form input[name=file]').set_input_files({"name":"actual.txt","mimeType":"text/plain","buffer":b"Actual file bytes"})
            page.locator('#hash-form input[name=expected]').fill(hashlib.sha256(b"Actual file bytes").hexdigest())
            page.locator('#hash-form button').click();expect(page.locator('#hash-output')).to_contain_text("MATCH")
            page.locator('#crypto-form input[name=pass]').fill("long-test-passphrase")
            page.locator('#crypto-form textarea').fill("Private text")
            page.locator('#crypto-form button').click();expect(page.locator('#crypto-output')).to_contain_text("gitdrive-encrypted-text/v1")
            envelope=page.locator('#crypto-output').text_content()
            page.locator('#crypto-form select').select_option('decrypt')
            page.locator('#crypto-form input[name=pass]').fill("long-test-passphrase")
            page.locator('#crypto-form textarea').fill(envelope)
            page.locator('#crypto-form button').click();expect(page.locator('#crypto-output')).to_have_text("Private text")
            page.locator('#wasm-form input[name=file]').set_input_files({"name":"add.wasm","mimeType":"application/wasm","buffer":bytes([0,97,115,109,1,0,0,0,1,7,1,96,2,127,127,1,127,3,2,1,0,7,7,1,3,97,100,100,0,0,10,9,1,7,0,32,0,32,1,106,11])})
            page.locator('#wasm-form input[name=name]').fill("add");page.locator('#wasm-form textarea').fill("[19,23]")
            page.locator('#wasm-form button').click();expect(page.locator('#wasm-output')).to_contain_text('"result": "42"')
            page.set_viewport_size({"width":390,"height":844});assert page.evaluate("document.documentElement.scrollWidth <= innerWidth");assert not errors
            browser.close();print("PASS: Pages workbench actual SHA-256, encryption/decryption, WASM and mobile layout.")
    finally:server.shutdown();server.server_close()
if __name__=="__main__":main()
