import _base
import subprocess,sys,shutil,os
from playwright.sync_api import sync_playwright
shutil.rmtree(_base.TMP+"/sc",1);os.makedirs(_base.TMP+"/sc");O=_base.RADICE+"/immagini/"
srv=subprocess.Popen([sys.executable,_base.RETE_DEMO,"--no-browser","--dati",_base.TMP+"/sc/d.json","--port","8096"],stdout=subprocess.PIPE,text=True);U=srv.stdout.readline().split("su ")[1].split()[0]
try:
 with sync_playwright() as p:
  b=p.chromium.launch(**_base.CHROME);pg=b.new_page(viewport=dict(width=1360,height=800),device_scale_factor=1.5,color_scheme="light");pg.on("pageerror",lambda e:print("PAGEERR",e))
  pg.goto(U);pg.add_style_tag(content="#bCli{font-size:0!important}#bCli::after{content:'Azienda Esempio';font-size:14px}");pg.wait_for_function("S.found&&S.found.length&&!S.scan.running",timeout=30000);pg.wait_for_timeout(500);pg.is_visible("#dPick") or pg.click("#bPick");pg.wait_for_timeout(500);pg.screenshot(path=O+"scelta-switch.png")
  pg.click("#pAll") if False else None
  pg.click("#pGo");pg.wait_for_function("S.nodes.length>0&&!S.scan.running",timeout=30000);pg.wait_for_timeout(12000);pg.click("#tHost");pg.evaluate("fit()");pg.wait_for_timeout(400)
  pg.locator("#view [data-id]",has_text="sw-uffici-p2").first.click(position=dict(x=40,y=12));pg.locator("#view [data-id]",has_text="sw-uffici-p2").first.click(position=dict(x=40,y=12));pg.wait_for_timeout(600);pg.screenshot(path=O+"switch-grande.png");pg.evaluate("(()=>{const i=big.id;hideBig();pick(i)})()");pg.wait_for_timeout(300);pg.screenshot(path=O+"mappa.png")
  if pg.get_attribute("#tHost","aria-pressed")=="true":pg.click("#tHost")
  pg.evaluate("sel=null;layout();draw();fit()");pg.wait_for_timeout(400);pg.screenshot(path=O+"solo-switch.png");pg.click("#tTraf");pg.wait_for_timeout(6500);pg.screenshot(path=O+"traffico.png");pg.click("#tTraf")
  pg.wait_for_timeout(400);pg.evaluate("fit()");pg.wait_for_timeout(400);pg.locator("#view text[data-port]",has_text="A1").first.click();pg.wait_for_timeout(300);pg.screenshot(path=O+"vlan-porta.png")
  pg.keyboard.press("Escape");pg.click("#bTab");pg.wait_for_timeout(600);pg.screenshot(path=O+"tabella-mac.png");pg.click("#tNo")
  pg.click("#tHost");pg.click("#theme");pg.evaluate("sel=null;fit()");pg.wait_for_timeout(3500);pg.screenshot(path=O+"mappa-scura.png");b.close()
finally:srv.kill()
