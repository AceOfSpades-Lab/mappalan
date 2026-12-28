"""Switch difficili su UDP reale: pacchetti persi, silenzio sulle tabelle non gestite, risposte grandi scartate."""
import _base
import sys,importlib.util,random,threading,socket,bisect,time,tempfile
sp=importlib.util.spec_from_file_location("c",sys.argv[1]);c=importlib.util.module_from_spec(sp);sp.loader.exec_module(c);import rete_demo;rete_demo.prepara(c)
demo=c.DemoNet();LOSS=float(sys.argv[2]);off=set()
def val(v): return c.tlv(4,v) if isinstance(v,bytes) else c.enc_oid(v) if isinstance(v,tuple) else c.enc_int(v,0x46 if v>2**31 else 2)
def agent(ip,mib):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((ip,1171));keys=sorted(mib);R=random.Random(ip)
    def loop():
        while True:
            data,addr=s.recvfrom(65535)
            if R.random()<LOSS or ip in off:continue
            _,m,_=c.dec_tlv(data,0);_,ver,i=c.dec_tlv(m,0);_,com,i=c.dec_tlv(m,i);tag,p,_=c.dec_tlv(m,i)
            if com!=b"public":continue
            _,rid,i=c.dec_tlv(p,0);_,_,i=c.dec_tlv(p,i);_,mr,i=c.dec_tlv(p,i);_,vb,_=c.dec_tlv(p,i);_,one,_=c.dec_tlv(vb,0);_,o,_=c.dec_tlv(one,0);o=c.dec_oid(o);out=b""
            if tag==0xA5 and int.from_bytes(mr,"big")>10 and ip.endswith(".5"):continue
            if tag==0xA0:out=c.tlv(0x30,c.enc_oid(o)+(val(mib[o]) if o in mib else b"\x80\x00"))
            else:
                k=bisect.bisect_right(keys,o)
                if len(o)<14 and not any(q[:len(o)]==o for q in keys):continue      # silenzio su tabella assente
                for q in range(int.from_bytes(mr,"big") if tag==0xA5 else 1):
                    if k+q<len(keys):out+=c.tlv(0x30,c.enc_oid(keys[k+q])+val(mib[keys[k+q]]))
                    else:out+=c.tlv(0x30,c.enc_oid(o)+b"\x82\x00");break
            s.sendto(c.tlv(0x30,c.tlv(2,ver)+c.tlv(4,com)+c.tlv(0xA2,c.tlv(2,rid)+c.enc_int(0)*2+c.tlv(0x30,out))),addr)
    threading.Thread(target=loop,daemon=True).start()
for ip,mib in demo.mibs.items():agent("127.0.20."+ip.split(".")[-1],mib)
f=tempfile.mktemp();a=c.App(f,1171);a.settings["ranges"]="127.0.20.1-8";a.settings["selected"]=["127.0.20.%d"%i for i in range(1,7)]
c.RealNet.ping=lambda self,ip:None if ip.endswith((".5",".6")) else 1.0      # due switch ignorano il ping
def scan(a):
    t=time.time();a.start_scan()
    while a.scan["running"]:time.sleep(.1)
    if a.scan["error"]:print(a.scan["error"])
    good=[n["name"] for n in a.nodes.values() if n["type"]=="switch" and n["snmp"]]
    print("switch:",len(good),"con tabella MAC:",sum(bool(x["dev"]["fdb"]) for x in getattr(a,"cache",{}).values()) if hasattr(a,"cache") else "-","collegamenti con porta:",sum(l["ap"] is not None or l["bp"] is not None for l in a.links),"nodi",len(a.nodes),"s",round(time.time()-t))
scan(a)
if hasattr(a,"cache"):
    off|={"127.0.20.3","127.0.20.5"};a.save();b=c.App(f,1171);b.settings["ranges"]="127.0.20.1-8";b.settings["selected"]=a.settings["selected"];scan(b);print([e["msg"] for e in list(b.events)[-3:]])
    assert "public" not in b.support()
