import _base
# la seconda lettura nel programma completo: un caso confermato e uno smentito
import sys,time,tempfile;import mappalan as c,rete_demo;rete_demo.prepara(c)
for smentisce in(False,True):
    d=c.DemoNet();U=d.sw['sw-uffici-p1'][0];Q=c.QBRIDGE+(2,2,1,2,10)
    for j in range(3):
        k=(0xb8,0xca,0x3a,0,0,j)
        for n in d.sw:d.mibs[d.sw[n][0]][Q+k]={'sw-core':1,'sw-uffici-p1':24}.get(n) or d.next_port(n,'sw-core')
    real=c.collect;cnt={}
    def col(net,ip,comm):
        r=real(net,ip,comm);cnt[ip]=cnt.get(ip,0)+1
        if smentisce and cnt[ip]>1:
            for m in list(r['fdb']):
                if m.startswith('b8:ca'):r['fdb'][m]=(103,10)
        return r
    c.collect=col;a=c.App(tempfile.mktemp());a.demo=d;a.settings["ranges"]="192.168.10.0/24";a.settings["selected"]=[v[0] for v in d.sw.values()];a.start_scan()
    while a.scan["running"]:time.sleep(.03)
    c.collect=real;S={i for i,n in a.nodes.items() if n["snmp"] and n["type"]=="switch"}
    h=[i for i,n in a.nodes.items() if n["type"]=="hub" and sum((l["b"] if l["a"]==i else l["a"]) in S for l in a.links if i in(l["a"],l["b"]))>1]
    print("smentito" if smentisce else "confermato","| errore:",a.scan["error"] or "no","| switch riletti:",sum(v>1 for v in cnt.values()),"| non gestiti fra switch:",len(h))
