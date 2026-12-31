import _base
import subprocess,sys,time,os,shutil,json,re,http.client
from playwright.sync_api import sync_playwright
D=_base.TMP+"/clitest";shutil.rmtree(D,1);os.makedirs(D);import mappalan as m,rete_demo;rete_demo.prepara(m)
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
  def ok(che,vero,altro=""):
   print(che,"->","ok" if vero else "ERRATO",altro)
   if not vero:raise SystemExit("clienti: "+che)
  riga=lambda:pg.locator(".cli .go").all_inner_texts()
  ok("profilo della 3.6 proposto",pg.is_visible("#dCli") and len(riga())==1 and "Mappa precedente" in riga()[0],riga())
  ok("niente secondo profilo ne' uso senza salvare",not pg.is_visible("#cNew") and not pg.get_by_text("Usa senza salvare").count() and not pg.is_visible("#cNo"))
  pg.keyboard.press("Escape");pg.wait_for_timeout(300);ok("Esc non la chiude",pg.is_visible("#dCli"))
  ok("comando senza profilo rifiutato","Scegli" in pg.evaluate("api('scan').catch(e=>e.message)"))
  pg.click(".cli >> text=Rinomina");pg.fill(".cli input","Rossi <b>&");pg.click(".cli >> text=Salva");pg.wait_for_timeout(500);ok("rinominato","Rossi <b>&" in riga()[0],riga())
  pg.click(".cli .open");pg.wait_for_timeout(1500);n=pg.evaluate("S.nodes.length");ok("aperto",pg.inner_text("#bCli")=="Rossi <b>&" and n>5 and pg.evaluate("S.settings.communities")=="segretaA,public" and not pg.is_visible("#dCli"),n)
  k=pg.evaluate("S.nodes.find(n=>n.type==='switch').id")
  pg.evaluate("k=>api('node',{id:k,note:'nota di prova'})",k);pg.evaluate("k=>api('offsets',{id:k,dx:40,dy:80})",k);pg.evaluate("api('settings',{communities:'segretaB'})");pg.wait_for_timeout(400)
  srv.kill();srv.wait();srv,url=start();pg.goto(url);pg.wait_for_timeout(1200)      # come chiudere la finestra con la X
  ok("al riavvio il profilo e' proposto",pg.is_visible("#dCli") and "Rossi" in riga()[0] and pg.evaluate("S.nodes.length")==0,riga())
  pg.keyboard.press("Enter");pg.wait_for_timeout(1200)
  ok("Invio lo apre con le modifiche salvate",pg.evaluate("k=>[S.nodes.length,S.nodes.find(n=>n.id===k).note,S.settings.communities,S.offsets[k].slice(0,2).join()].join('|')",k)=="%d|nota di prova|segretaB|40,80"%n)
  pg.click("#bCli");pg.wait_for_timeout(400);ok("dal pulsante in alto: aperto, si puo' chiudere","aperto" in riga()[0] and pg.is_visible("#cNo") and not pg.locator(".cli .open").count())
  pg.click('.cli >> text="Elimina"');pg.click('.cli >> text="Annulla"');pg.wait_for_timeout(200);ok("Annulla non elimina",pg.locator('.cli >> text="Elimina"').count()==1 and len(riga())==1 and os.path.exists(D+"/mappalan_dati.json"))
  pg.click('.cli >> text="Elimina"');pg.click('.cli >> text="Elimina tutto"');pg.wait_for_timeout(700)
  ok("eliminato",not riga() and not os.path.exists(D+"/mappalan_dati.json") and pg.is_visible("#cNew") and not pg.is_visible("#cNo") and pg.evaluate("S.nodes.length")==0)
  pg.click("#cNew button");pg.wait_for_timeout(300);ok("nome vuoto rifiutato","Scrivi" in pg.inner_text("#cErr"))
  pg.fill("#cName","Bianchi");pg.keyboard.press("Enter");pg.wait_for_timeout(900);ok("nuovo profilo, vuoto",pg.inner_text("#bCli")=="Bianchi" and pg.evaluate("S.nodes.length")==0 and "segreta" not in pg.evaluate("S.settings.communities") and not pg.is_visible("#dCli"))
  pg.evaluate("api('new',{name:'Verdi'})");pg.wait_for_timeout(500);srv.kill();srv.wait();srv,url=start();pg.goto(url);pg.wait_for_timeout(1200)
  ok("profili di versioni vecchie: tutti in elenco",len(riga())==2 and not pg.is_visible("#cNew"),riga())
  pg.locator(".cli",has_text="Bianchi").locator(".open").click();pg.wait_for_timeout(800);ok("si apre quello scelto",pg.inner_text("#bCli")=="Bianchi")
  srv.kill();srv.wait();srv,u2=start("--cliente","Verdi");pg.goto(u2);pg.wait_for_timeout(1000);ok("--cliente",pg.inner_text("#bCli")=="Verdi");b.close();print("tutto giusto")
 if os.name!="nt":                                 # su Windows Ctrl+C non si puo' simulare cosi'
  import signal;t=time.time();srv.send_signal(signal.SIGINT);srv.wait(5);print("Ctrl+C s",round(time.time()-t,1))
finally:srv.kill()
