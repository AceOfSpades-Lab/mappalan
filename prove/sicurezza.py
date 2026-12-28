import _base
import sys,time,json,threading,socket,tempfile,random,collections,http.client,copy,re
import mappalan as m,rete_demo;rete_demo.prepara(m)
def T(name):print("\n##",name,flush=True)
def timed(f,lim):
    box=[];t=time.time();th=threading.Thread(target=lambda:box.append(f()),daemon=True);th.start();th.join(lim)
    return ("finito" if box else "ANCORA BLOCCATO"),round(time.time()-t,1)

T("A dati di un cliente usati da un altro")
f=tempfile.mktemp();a=m.App(f);d=m.DemoNet();a.demo=d
a.settings.update(ranges="192.168.10.0/24",communities="segreta-cliente-A,public",selected=[v[0] for v in d.sw.values()]);a.start_scan()
while a.scan["running"]:time.sleep(.05)
print("scan A:",a.scan["error"] or "ok",len(a.nodes));
for n in a.nodes.values():
    if n.get("community"):n["community"]="segreta-cliente-A"
a.demo=None;a.save()
b=m.App(f);sent=[]
class Spy:
    def ping(s,ip):return None
    def get(s,ip,c,o):sent.append((ip,c));return None
    def walk(s,ip,c,base,limit=0):sent.append((ip,c));return []
b.demo=Spy();b.poll()
print("avvio in un'altra rete: richieste SNMP con la community di A:",sum(c=="segreta-cliente-A" for _,c in sent),"verso",sorted({i for i,_ in sent})[:3])
b.scan["running"]=False;x=b._remember([],["192.168.10.4"]);print("switch 192.168.10.4 muto dal cliente B -> uso:",x[0]["name"],len(x[0]["fdb"]),"MAC del cliente A")

T("B community leggibili da GET /api/state senza password")
H=type("H",(m.Handler,),dict(app=b));srv=m.Server(("127.0.0.1",0),H);threading.Thread(target=srv.serve_forever,daemon=True).start();P=srv.server_port
def req(meth,path,body=None,h={}):
    c=http.client.HTTPConnection("127.0.0.1",P,timeout=4)
    try:
        c.request(meth,path,body,h);r=c.getresponse();return r.status,r.read()
    except Exception as e:return repr(e),b""
s,bd=req("GET","/api/state");print(s,"contiene community:",b"segreta-cliente-A" in bd)
print("Host estraneo:",req("GET","/api/state",h={"Host":"evil.com"})[0],"| POST senza intestazione:",req("POST","/api/scan","{}")[0])
print("JSON lista:",req("POST","/api/scan","[]",{"X-MappaLAN":"1"})[0])
print("Content-Length -1:",req("POST","/api/scan",None,{"X-MappaLAN":"1","Content-Length":"-1"})[0])

T("C pagina web lenta blocca la scansione")
ls=socket.socket();ls.bind(("127.0.0.77",80));ls.listen(8)
def drip():
    while True:
        c,_=ls.accept()
        def go(c):
            try:
                c.recv(999);c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 40000\r\n\r\n")
                while True:c.sendall(b"a");time.sleep(1)
            except OSError:pass
        threading.Thread(target=go,args=(c,),daemon=True).start()
threading.Thread(target=drip,daemon=True).start()
print(timed(lambda:m.web_page("127.0.0.77",False),25))
T("E uno switch che risponde valori anomali")
def run(mut):
    a=m.App(tempfile.mktemp());d=m.DemoNet();mut(d);a.demo=d;a.settings.update(ranges="192.168.10.0/24",selected=[v[0] for v in d.sw.values()]);a.start_scan()
    while a.scan["running"]:time.sleep(.02)
    out=[a.scan["error"][:110] or "ok",len(a.nodes)]
    for nm,f in(("stato",lambda:a.state(None)),("tabella",lambda:json.dumps(a.mac_table())),("salva",lambda:(setattr(a,"demo",None),a.save()))):
        try:f()
        except Exception as e:out.append("%s: %r"%(nm,e))
    return out
IP="192.168.10.4"
def setv(o,v):return lambda d:d.mibs[IP].__setitem__(o,v)
i=next(o[-1] for o in m.DemoNet().mibs[IP] if o[:len(m.IFT)+1]==m.IFT+(8,))
print("ARP con IP 300.1.1.1 :",run(setv(m.ARPT+(1,300,1,1,1),bytes([0,1,2,3,4,5]))))
hostmac=next(k for k in m.DemoNet().mibs[IP] if k[:len(m.QBRIDGE)+4]==m.QBRIDGE+(2,2,1,2))[-6:]
print("ARP 300.x di un MAC noto:",run(setv(m.ARPT+(1,300,1,1,1),bytes(hostmac))))
for nm,c in(("type",3),("speed",5),("admin",7),("oper",8)):print(nm,"come testo:",run(setv(m.IFT+(c,i),b"abc")))
print("pvid come testo:",run(setv(m.QBRIDGE+(4,5,1,1,1),b"\x01")))
print("porta MAC come testo:",run(setv(m.QBRIDGE+(2,2,1,2,1)+tuple(hostmac),b"x")))
