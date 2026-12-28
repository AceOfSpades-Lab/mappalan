import _base
import subprocess,sys,time,os,shutil,json,re,http.client
from playwright.sync_api import sync_playwright
D=_base.TMP+"/clitest";shutil.rmtree(D,1);os.makedirs(D);import mappalan as m
a=m.App(D+"/mappalan_dati.json");d=m.DemoNet();a.demo=d;a.settings.update(ranges="192.168.10.0/24",communities="segretaA,public",selected=[v[0] for v in d.sw.values()]);a.start_scan()
while a.scan["running"]:time.sleep(.05)
a.demo=None;a.client="";a.save();t=open(a.path).read();j=json.loads(t);j={k:v for k,v in j.items() if k not in("client","last_scan")}|{"last_scan":j["last_scan"]};json.dump(j,open(a.path,"w"))   # come lo salvava la 3.6
def start(*x):
    p=subprocess.Popen([sys.argv[1] if len(sys.argv)>1 else sys.executable,_base.PROGRAMMA,"--no-browser","--dati",D+"/mappalan_dati.json","--port","8097",*x],stdout=subprocess.PIPE,text=True);return p,re.search(r"http\S+",p.stdout.readline()).group(0)
srv,url=start()
def raw(p,h={}):
    c=http.client.HTTPConnection("127.0.0.1",8097);c.request("GET",p,None,h);return c.getresponse().status
print("senza chiave: pagina",raw("/"),"stato",raw("/api/state"),"csv",raw("/api/tabella.csv"),"chiave sbagliata",raw("/?k=x"),"cookie sbagliato",raw("/api/state",{"Cookie":"mappalan_8097=\u00e8".encode("latin-1").decode("latin-1")}))
try:
 with sync_playwright() as p:
  b=p.chromium.launch(**_base.CHROME);pg=b.new_page(viewport=dict(width=1280,height=800));pg.on("pageerror",lambda e:print("PAGEERR",e));pg.on("dialog",lambda x:print("DIALOG"))
  pg.goto(url);pg.wait_for_timeout(1200);print("indirizzo pulito:",pg.url)
  print("scelta aperta:",pg.is_visible("#dCli"),pg.locator(".cli .go").all_inner_texts(),"nodi",pg.evaluate("S.nodes.length"),"Chiudi visibile",pg.is_visible("#cNo"))
  pg.keyboard.press("Escape");pg.wait_for_timeout(300);print("Esc non la chiude:",pg.is_visible("#dCli"))
  print("comando senza cliente:",pg.evaluate("api('scan').catch(e=>e.message)"))
  pg.locator(".cli").get_by_text("Rinomina").click();pg.fill(".cli input","Rossi SPA");pg.locator(".cli").get_by_text("Salva").click();pg.wait_for_timeout(500);print("rinominato:",pg.locator(".cli .go").all_inner_texts())
  pg.fill("#cName","rossi spa");pg.click("#cNew button");pg.wait_for_timeout(400);print("doppione:",pg.inner_text("#cErr"))
  pg.fill("#cName","Bianchi <b>&");pg.click("#cNew button");pg.wait_for_timeout(700)
  print("nuovo:",pg.inner_text("#bCli"),"| nodi",pg.evaluate("S.nodes.length"),"community",pg.evaluate("S.settings.communities"),"finestra chiusa",not pg.is_visible("#dCli"))
  pg.evaluate("api('settings',{communities:'segretaB',ranges:'10.9.9.0/30'})");pg.wait_for_timeout(300)
  pg.click("#bCli");pg.wait_for_timeout(400);pg.screenshot(path=_base.TMP+"/c1.png");pg.locator(".cli .go",has_text="Rossi").click();pg.wait_for_timeout(1500)
  print("aperto:",pg.inner_text("#bCli"),"| nodi",pg.evaluate("S.nodes.length"),"community",pg.evaluate("S.settings.communities"),"elenco switch aperto da solo:",pg.is_visible("#dPick"));pg.screenshot(path=_base.TMP+"/c2.png")
  pg.click("#bCli");pg.wait_for_timeout(300);pg.click("#cTemp");pg.wait_for_timeout(600);print("temporaneo:",pg.inner_text("#bCli"),pg.evaluate("S.nodes.length"))
  pg.click("#bCli");pg.wait_for_timeout(300);pg.click("#cDemo");pg.wait_for_timeout(5000);print("demo: elenco",pg.is_visible("#dPick"));pg.click("#pNo");pg.click("#noDemo");pg.wait_for_timeout(800);print("uscita demo:",pg.inner_text("#bCli"))
  pg.click("#bCli");pg.wait_for_timeout(300);r=pg.locator(".cli",has_text="Bianchi");r.get_by_text("Elimina").click();r.get_by_text("Elimino tutto?").click();pg.wait_for_timeout(500);print("dopo Elimina:",pg.locator(".cli .go").all_inner_texts(),os.listdir(D+"/clienti"))
  srv.terminate();srv.wait();srv,u2=start("--cliente","Verdi");pg.keyboard.press("Escape");pg.wait_for_timeout(4000);print("dopo riavvio:",pg.inner_text("#bar"))
  pg.goto(u2);pg.wait_for_timeout(900);print("--cliente:",pg.inner_text("#bCli"));b.close()
 if os.name!="nt":                                 # su Windows Ctrl+C non si puo' simulare cosi'
  import signal;t=time.time();srv.send_signal(signal.SIGINT);srv.wait(5);print("Ctrl+C s",round(time.time()-t,1))
finally:srv.kill()
