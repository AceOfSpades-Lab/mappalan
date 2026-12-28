import _base
import sys,socket,threading,time,random;import mappalan as m,rete_demo;rete_demo.prepara(m)
def agent(ip,comm,vers,loss=0,delay=0,err=False):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((ip,1171))
    def go():
        while True:
            d,a=s.recvfrom(9999);_,b,_=m.dec_tlv(d,0);_,v,i=m.dec_tlv(b,0);_,c,i=m.dec_tlv(b,i);t,p,_=m.dec_tlv(b,i);_,r,_=m.dec_tlv(p,0)
            if c.decode()!=comm or v[-1] not in vers or random.random()<loss:continue
            time.sleep(delay)
            if err and t==0xA0:body=m.tlv(2,r)+m.enc_int(2)+m.enc_int(1)+m.tlv(0x30,b"")
            else:body=m.tlv(2,r)+m.enc_int(0)*2+m.tlv(0x30,m.tlv(0x30,m.enc_oid(m.SYS+(1,0))+m.tlv(4,b"x")))
            s.sendto(m.tlv(0x30,m.tlv(2,v)+m.tlv(4,c)+m.tlv(0xA2,body)),a)
    threading.Thread(target=go,daemon=True).start()
agent("127.0.30.1","terza",(0,1));agent("127.0.30.2","terza",(0,));agent("127.0.30.3","public",(0,1),err=True);agent("127.0.30.4","public",(1,),delay=1.2)
for k in range(10,50):agent("127.0.30.%d"%k,"terza",(0,1),loss=.3)
C=["public","seconda","terza"];n=m.RealNet(port=1171)
for ip,what in(("1","terza community"),("2","solo v1"),("3","risponde con errore al get"),("4","lento 1,2 s"),("9","nessun SNMP")):
    t=time.time();print(what,"->",n.find("127.0.30."+ip,C),n.vers.get("127.0.30."+ip),round(time.time()-t,1),"s")
from concurrent.futures import ThreadPoolExecutor
r=list(ThreadPoolExecutor(40).map(lambda k:n.find("127.0.30.%d"%k,C),range(10,50)));print("30% pacchetti persi: trovati",sum(x=="terza" for x in r),"su 40, con v2c",sum(n.vers.get("127.0.30.%d"%k)==1 for k in range(10,50)))
# Interrompi durante un'operazione lunga
import tempfile;a=m.App(tempfile.mktemp());a.settings.update(ranges="127.0.0.1");
class Slow(m.DemoNet):
    def ping(s,ip):time.sleep(20)
a.demo=Slow();a.start_scan("discover");time.sleep(1);t=time.time();a.command("cancel",{})
while a.scan["running"]:time.sleep(.05)
print("Interrompi: s",round(time.time()-t,1))
# cambio cliente a scansione in corso
import os;D=tempfile.mkdtemp();a=m.App(D+"/d.json");d=m.DemoNet();a.settings.update(ranges="192.168.10.0/24",selected=[v[0] for v in d.sw.values()])
cl=type("N",(m.App,),dict(net=property(lambda s:d)));a.__class__=cl;bad=0
for k in range(25):
    a.command("new",dict(name="A%d"%k));a.settings.update(ranges="192.168.10.0/24",selected=[v[0] for v in d.sw.values()]);a.start_scan();time.sleep(random.random()*.5);a.command("new",dict(name="B%d"%k));time.sleep(.15);bad+=bool(a.cache or a.nodes or a.found)
print("cambi cliente durante la scansione con dati mescolati:",bad,"su 25");os._exit(0)
