import _base
import subprocess,sys,shutil,os
from playwright.sync_api import sync_playwright
shutil.rmtree(_base.TMP+"/sh",1);os.makedirs(_base.TMP+"/sh")
srv=subprocess.Popen([sys.executable,_base.RETE_DEMO,"--no-browser","--dati",_base.TMP+"/sh/d.json","--port","8095"],stdout=subprocess.PIPE,text=True);U=srv.stdout.readline().split("su ")[1].split()[0]
try:
 with sync_playwright() as p:
  b=p.chromium.launch(**_base.CHROME);pg=b.new_page(viewport=dict(width=1360,height=800),device_scale_factor=1.5,color_scheme="light");pg.on("pageerror",lambda e:print("PAGEERR",e))
  pg.goto(U);pg.wait_for_function("S.found&&S.found.length&&!S.scan.running");pg.wait_for_timeout(500);pg.is_visible("#dPick") or pg.click("#bPick");pg.click("#pGo");pg.wait_for_function("S.nodes.length>0&&!S.scan.running");pg.wait_for_timeout(6000)
  q=lambda:pg.evaluate("""()=>({host:[...pos.keys()].filter(i=>N.get(i).type==='host').length,aperti:S.nodes.filter(n=>isBox(n)&&layout.open(n.id)).map(n=>n.name),premuto:document.querySelector('#tHost').getAttribute('aria-pressed')})""")
  idd=lambda n:pg.evaluate("n=>S.nodes.find(x=>x.name===n).id",n)
  f=lambda n:pg.locator('[data-fold="%s"]'%idd(n)).click()
  xy=lambda n:pg.evaluate("i=>{const p=pos.get(i);return [Math.round(p.x*view.k+view.x),Math.round(p.cy*view.k+view.y)]}",idd(n))
  # al primo avvio solo gli switch; se si accende Host, la scelta resta
  assert pg.evaluate("localStorage.getItem('hosts')") is None and q()["host"]==0 and q()["aperti"]==[] and q()["premuto"]=="false",q()
  assert pg.evaluate("S.nodes.filter(isBox).every(n=>pos.has(n.id))");pg.screenshot(path=_base.TMP+"/e0.png");print("primo avvio ",q())
  pg.click("#tHost");pg.reload();pg.wait_for_function("S.nodes.length>0&&pos.size>0");pg.wait_for_timeout(500);assert q()["host"]>0 and q()["premuto"]=="true",q()
  print("inizio      ",q());pg.click("#tHost");pg.wait_for_timeout(300);print("Host        ",q());pg.screenshot(path=_base.TMP+"/e1.png")
  a=xy("sw-uffici-p1");f("sw-uffici-p1");pg.wait_for_timeout(300);print("+ uffici-p1 ",q(),"fermo:",a==xy("sw-uffici-p1"));pg.evaluate("fit()");pg.wait_for_timeout(300);pg.screenshot(path=_base.TMP+"/e2.png")
  f("sw-produzione");print("+ produzione",q());f("sw-uffici-p1");print("- uffici-p1 ",q());pg.wait_for_timeout(3500);print("dopo aggiorn.",q())
  pg.click("#tHost");pg.wait_for_timeout(300);print("Host        ",q());pg.screenshot(path=_base.TMP+"/e3.png")
  f("sw-magazzino");print("- magazzino ",q());pg.click("#tHost");print("Host        ",q());pg.click("#tHost");print("Host        ",q())
  pg.evaluate("i=>pick(i,true)",pg.evaluate("S.nodes.find(n=>n.name==='voip-reception').id"));print("ricerca voip-reception:",q())
  pg.click("#tHost");pg.wait_for_timeout(300);hub=pg.evaluate("parent.get(sel).id");pg.locator('[data-fold="%s"]'%hub).click();print("- non gestito",q()["host"]);b.close()
finally:srv.kill()
