import _base
import sys,tempfile,threading;import mappalan as m
from playwright.sync_api import sync_playwright
a=m.App(tempfile.mktemp());nodes={};links=[]
def box(k):return dict(id="s%d"%k,type="switch",name="sw%d"%k,ip="10.0.0.%d"%(k+1),ips=["10.0.0.%d"%(k+1)],macs=[],descr="",location="",snmp=True,ports=[dict(i=i,name="p%d"%i,descr="",alias="",type=6,speed=10**9,oper=1,admin=1) for i in range(1,41)])
for k in range(10):
    nodes["s%d"%k]=box(k)
    if k:links.append(dict(a="s0",ap=k,b="s%d"%k,bp=40,via="mac",approx=False))
    for h in range(28):
        i="h%d-%d"%(k,h);nodes[i]=dict(id=i,type="host",name=i,ip="",ips=[],macs=[],descr="",location="",snmp=False,ports=[]);links.append(dict(a="s%d"%k,ap=10+h,b=i,bp=None,via="mac",approx=False))
a.nodes,a.links=nodes,links;H=type("H",(m.Handler,),dict(app=a));srv=m.Server(("127.0.0.1",0),H);threading.Thread(target=srv.serve_forever,daemon=True).start()
with sync_playwright() as p:
    b=p.chromium.launch(**_base.CHROME);pg=b.new_page();pg.on("pageerror",lambda e:print("PAGEERR",e));pg.goto("http://127.0.0.1:%d"%srv.server_port);pg.wait_for_timeout(1500);n=lambda:pg.evaluate("[...pos.keys()].filter(i=>N.get(i).type==='host').length")
    print("rete da 290 apparati, aperti all'avvio:",n());pg.click("#tHost");print("Host:",n());b.close()
