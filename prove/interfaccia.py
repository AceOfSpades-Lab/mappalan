import _base
import subprocess,sys,time,json,os,urllib.request
from playwright.sync_api import sync_playwright
import shutil;shutil.rmtree(_base.TMP+"/flowd",1);os.makedirs(_base.TMP+"/flowd");f=_base.TMP+"/flowd/flow.json"
if os.path.exists(f):os.remove(f)
ag=subprocess.Popen([sys.executable,"-c","""
import sys;sys.argv=['x'];import _base
import mappalan as c,rete_demo,re,time
rete_demo.prepara(c)
src=open(_base.QUI+'/agenti_snmp.py',encoding='utf-8').read();i=src.index('def agent(');j=src.index('for ip, mib in demo.mibs')
import socket,threading,bisect
exec(src[i:j]);d=c.DemoNet()
for ip,mib in d.mibs.items():agent('127.0.10.'+ip.rsplit('.')[-1],mib,1161)
time.sleep(300)"""],env=dict(os.environ,PYTHONPATH=_base.QUI))
srv=subprocess.Popen([sys.executable,_base.PROGRAMMA,"--no-browser","--dati",f,"--port","8099","--snmp-port","1161","--cliente","Prova"],stdout=subprocess.PIPE,text=True);U=srv.stdout.readline().split("su ")[1].split()[0]
inv=subprocess.Popen([sys.executable,_base.RETE_DEMO,"--no-browser","--dati",_base.TMP+"/flowd/demo.json","--port","8094"],stdout=subprocess.PIPE,text=True);U2=inv.stdout.readline().split("su ")[1].split()[0];time.sleep(2)
def go(pg,ms=20000):
    t=time.time()
    while time.time()-t<ms/1000+60:
        pg.wait_for_timeout(300)
        if pg.inner_text("#scan")!="Interrompi":return round(time.time()-t,1)
try:
 with sync_playwright() as p:
  b=p.chromium.launch(**_base.CHROME);pg=b.new_page(viewport=dict(width=1440,height=900));pg.on("pageerror",lambda e:print("PAGEERR",e))
  pg.goto(U);pg.wait_for_timeout(800);print("pulsante:",pg.inner_text("#scan"))
  # rete vera (UDP)
  pg.click("#eSet");pg.fill("[name=ranges]","127.0.10.1-30");pg.click("#sGo");pg.wait_for_timeout(500);print("ricerca UDP s",go(pg));pg.wait_for_timeout(600)
  print("elenco aperto:",pg.is_visible("#dPick"),"righe",pg.locator("#pList .pickrow").count(),"|",pg.inner_text("#pGo"))
  pg.click("#pNo")
  # demo
  pg.goto(U2);pg.wait_for_function("S.found&&S.found.length&&!S.scan.running");pg.wait_for_timeout(500);pg.is_visible("#dPick") or pg.click("#bPick");pg.wait_for_selector("#dPick[open]");pg.wait_for_timeout(300);pg.screenshot(path=_base.TMP+"/k1.png")
  print("demo:",pg.inner_text("#pSub"),"|",pg.inner_text("#pGo"))
  pg.click("#pNone");print("nessuno -> disabilitato:",pg.is_disabled("#pGo"));pg.click("#pAll");pg.click("#pGo");pg.wait_for_timeout(800);go(pg);pg.wait_for_timeout(4000);pg.screenshot(path=_base.TMP+"/k2.png")
  pg.click("#bTab");pg.wait_for_timeout(500);print("tabella:",pg.inner_text("#tSub"));pg.fill("#tQ","A1");pg.wait_for_timeout(200);pg.fill("#tQ","");pg.select_option("#tSw","192.168.10.2");pg.wait_for_timeout(200);print("solo core:",pg.inner_text("#tSub"));pg.screenshot(path=_base.TMP+"/k3.png");pg.click("#tNo")
  # deseleziono magazzino
  pg.click("#bPick");pg.locator("#pList .pickrow",has_text="sw-magazzino").click();print(pg.inner_text("#pGo"));pg.click("#pGo");pg.wait_for_timeout(800);go(pg);pg.wait_for_timeout(1000)
  print("switch sulla mappa:",pg.evaluate("S.nodes.filter(isBox).map(n=>n.name)"),"| magazzino:",pg.evaluate("S.nodes.filter(n=>n.name==='sw-magazzino').map(n=>[n.type,n.snmp])"));pg.screenshot(path=_base.TMP+"/k4.png")
  print("avvisi:",pg.inner_text("#bar"));b.close()
finally:srv.terminate();inv.terminate();ag.kill()
