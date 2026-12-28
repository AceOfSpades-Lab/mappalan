import _base
import sys,time,tempfile,threading;import mappalan as m,rete_demo;rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
assert m.port_list(bytes([0x80,0x01]))==[1,16] and m.ranges([1,2,3,7,9,10])=="1-3, 7, 9, 10",m.ranges([1,2,3,7,9,10])
d=m.DemoNet();x=d.mibs["192.168.10.5"]
for o in [o for o in x if o[:len(m.QBRIDGE)+1]==m.QBRIDGE+(4,) and o[len(m.QBRIDGE)+1]==3]:del x[o]       # uno switch che non pubblica le VLAN
y=d.mibs["192.168.10.4"]                                    # HP: nella tabella MAC c'e' il FID 16, che e' la VLAN 10
for o in [o for o in y if o[:len(m.QBRIDGE)+4]==m.QBRIDGE+(2,2,1,2) or o[:len(m.QBRIDGE)+4]==m.QBRIDGE+(2,2,1,3)]:
    k=list(o);k[len(m.QBRIDGE)+4]=16;y[tuple(k)]=y.pop(o)
y[m.QBRIDGE+(4,2,1,3,0,10)]=16
# Cisco
c=m.DemoNet();z=c.mibs["192.168.10.4"]
for o in [o for o in z if o[:len(m.QBRIDGE)]==m.QBRIDGE and o[len(m.QBRIDGE)]==4]:del z[o]
z[m.SYS+(2,0)]=m.O("1.3.6.1.4.1.9.1.1");T=m.VTP[:-4]+(6,1,1)
for v in(1,10,20,1100):z[m.VTP+(1,v)]=1;z[m.VTP[:-1]+(4,1,v)]=b"V%d"%v
z[m.O("1.3.6.1.4.1.9.9.68.1.2.2.1.2")+(105,)]=10;z[T+(14,148)]=1;z[T+(14,105)]=2;z[T+(5,148)]=1
b=bytearray(128);b[1]|=0x20;b[2]|=0x08;b[0]|=0x40;b[5]|=1;z[T+(4,148)]=bytes(b);b=bytearray(128);b[(1100-1024)//8]|=0x80>>((1100-1024)%8);z[T+(17,148)]=bytes(b)
class C(m.DemoNet):
    def walk(s,ip,cm,base,limit=60000):return m.DemoNet.walk(s,ip,"public" if "@" not in cm else "no",base,limit)
c.__class__=C;r=m.collect(c,"192.168.10.4","public");print("Cisco accesso",r["untag"].get(105),r["tag"].get(105),"| trunk untag",r["untag"].get(148),"tag",r["tag"].get(148),r["vnames"])
f=tempfile.mktemp();a=m.App(f);a.demo=d;a.settings["ranges"]="192.168.10.0/24";a.settings["selected"]=[v[0] for v in d.sw.values()];a.start_scan()
while a.scan["running"]:time.sleep(.05)
print(a.scan["error"] or "ok","| VLAN nella tabella MAC di p2:",{q["vlan"] for q in a.mac_table() if q["swip"]=="192.168.10.4"})
a.poll();a.demo=None;a.save();q=m.App(f);print("dopo riavvio, VLAN salvate:",sum(bool(p.get("tag")) for n in q.nodes.values() for p in n["ports"])>0,m.revive(list(q.cache.values())[0]["dev"])["untag"].__class__);a.demo=d
H=type("H",(m.Handler,),dict(app=a));srv=m.Server(("127.0.0.1",0),H);threading.Thread(target=srv.serve_forever,daemon=True).start()
with sync_playwright() as p:
    b=p.chromium.launch(**_base.CHROME);pg=b.new_page(viewport=dict(width=1440,height=900));pg.on("pageerror",lambda e:print("PAGEERR",e))
    pg.goto("http://127.0.0.1:%d"%srv.server_port);pg.evaluate("localStorage.setItem('hosts','0')");pg.reload();pg.wait_for_timeout(1500)
    n=pg.locator("#view text[data-port]").count();print("etichette cliccabili",n)
    for i in range(n):
        t=pg.locator("#view text[data-port]").nth(i);lab=t.text_content();pg.keyboard.press("Escape");t.click(timeout=4000);pg.wait_for_timeout(120)
        if pg.is_visible("#pop"):print(" ",lab,"=>",pg.inner_text("#pop").replace("\n"," ")[:190])
        else:print("  ",lab,"NIENTE")
        if i==0:pg.screenshot(path=_base.TMP+"/v1.png")
    pg.keyboard.press("Escape");print("chiuso con Esc:",not pg.is_visible("#pop"));sel=pg.evaluate("sel");print("selezione invariata:",sel is None)
    pg.locator("#view rect[data-port]").nth(5).click();pg.wait_for_timeout(100);print("quadratino:",pg.inner_text("#pop").replace("\n"," ")[:120]);pg.mouse.click(30,800);pg.wait_for_timeout(100);print("chiuso cliccando fuori:",not pg.is_visible("#pop"));b.close()
