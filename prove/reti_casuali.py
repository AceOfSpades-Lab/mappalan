"""Reti casuali con switch che inoltrano LLDP/CDP, telefoni con PC dietro, portatili, AP, doppioni CDP."""
import _base
import sys,random,time,importlib.util,collections
sp=importlib.util.spec_from_file_location("c",sys.argv[1]);c=importlib.util.module_from_spec(sp);sp.loader.exec_module(c);import rete_demo;rete_demo.prepara(c)
c.LLDP=c.O('1.0.8802.1.1.2.1');c.CDP=c.O('1.3.6.1.4.1.9.9.23.1.2.1.1');SW=0;R=int(sys.argv[2]);bad=0;ghost=0;shown=0
for seed in range(R):
    r=random.Random(seed);d=c.DemoNet.__new__(c.DemoNet);d.t0=d.flap=time.time();d.edges=[];d.sw={};d.h={};d.dumb=set();cap={};free={}
    m=lambda:"02:"+":".join("%02x"%r.randrange(256) for _ in range(4))+":00"
    n=r.randint(2,9)
    for k in range(n):
        s="s%d"%k;d.sw[s]=("10.0.0.%d"%(k+1),m(),24,"p",r.random()<.5,"Switch","");free[s]=list(range(1,25));r.shuffle(free[s])
        if k:o="s%d"%r.randrange(k);d.edges.append((o,free[o].pop(),s,free[s].pop()))
    def add(h,cp,at,port):
        d.h[h]=("10.0.1.%d"%(len(d.h)+1),m());cap[h]=cp;d.edges.append((at,port,h,0))
    add("fw-gateway",0,"s%d"%r.randrange(n),0);d.edges[-1]=(d.edges[-1][0],free[d.edges[-1][0]].pop(),"fw-gateway",0)
    for k in range(r.randint(4,25)):
        o="s%d"%r.randrange(n)
        if not free[o]:continue
        t=r.choice(["pc","pc","tel","telpc","lap","ap"]);P=free[o].pop()
        if t=="pc":add("pc%d"%k,0,o,P)
        elif t=="lap":add("lap%d"%k,0x01,o,P)
        elif t=="ap":
            add("ap%d"%k,0x30,o,P)
            for j in range(r.randint(0,3)):add("wifi%d-%d"%(k,j),0,"ap%d"%k,j+1)
        else:
            add("tel%d"%k,0x24,o,P)
            if t=="telpc":add("dietro%d"%k,0,"tel%d"%k,1)
    d.scanner=r.choice([h for h in d.h if h!="fw-gateway" and not cap[h]] or ["fw-gateway"])
    d.adj=collections.defaultdict(list)
    for a,ap,b,bp in d.edges:d.adj[a].append((ap,b));d.adj[b].append((bp,a))
    d.byip={v[0]:k for k,v in list(d.h.items())+list(d.sw.items())};d.backup=[]
    for z in range(r.randint(0,2) if 'stp' in sys.argv else 0):
        x,y=r.sample(sorted(d.sw),2)
        if free[x] and free[y]:d.backup.append((x,free[x].pop(),y,free[y].pop()))
    if 'bcast' in sys.argv:d.path=lambda a,b:list(d.sw)
    d.mibs={v[0]:d._switch_mib(k) for k,v in d.sw.items()};d.mibs["10.0.1.1"]=d._plain_mib("fw-gateway","router",4)
    for s,v in d.sw.items():
        x=d.mibs[v[0]]
        for o in [o for o in x if o[:len(c.LLDP)+1]==c.LLDP+(4,)]:del x[o]
        if not v[4]:continue
        for p,b in d.adj[s]:
            st=[(b,s)];k=0
            while st:
                y,frm=st.pop()
                emit=(y in d.sw and d.sw[y][4]) or cap.get(y)
                if emit:
                    k+=1;q=next(z for z,w in d.adj[y] if w==frm);mac=bytes.fromhex(d.mac(y).replace(":",""));L=c.LLDP+(4,1,1);i=(0,p,k)
                    mode=r.choice("lcb")      # LLDP, CDP o entrambi
                    if mode in "lb":x.update({L+(4,)+i:4,L+(5,)+i:mac,L+(6,)+i:7,L+(7,)+i:str(q+100).encode(),L+(9,)+i:y.encode(),L+(12,)+i:bytes([cap.get(y,0x20),0])})
                    if mode in "cb":
                        x.update({c.CDP+(6,p+100,k):r.choice([mac,y.encode()]),c.CDP+(7,p+100,k):str(q+100).encode(),c.CDP+(8,p+100,k):b"x",c.CDP+(4,p+100,k):bytes(map(int,(d.h.get(y) or d.sw.get(y))[0].split(".")))})
                        if r.random()<.5:x[c.CDP+(9,p+100,k)]=bytes([0,0,0,{0x24:0x90,0x20:0x28,0x30:0x0a,1:0x10}[cap.get(y,0x20)]])
                if not emit and y in d.sw:st+=[(w,y) for z,w in d.adj[y] if w!=frm]      # inoltra gli annunci
    if 'mt' in sys.argv:      # MikroTik: VLAN e bridge come interfacce, annunci diffusi in tutta la rete
        mt=[q for q in d.sw if r.random()<.5];MODE={}
        for q in mt:
            x=d.mibs[d.sw[q][0]];x[c.SYS+(1,0)]=b"RouterOS CRS326";stack=r.random()<.5;MODE[q]=stack
            upl=r.choice([z for z,_ in d.adj[q]])
            base=x[c.IFT+(6,upl+100)]
            for z in range(1,25):x[c.IFT+(2,z+100)]=b"ether%d"%z;x[c.IFX+(1,z+100)]=b"ether%d"%z
            for idx,nam,ty in((900,b"VLAN102",r.choice([135,6])),(901,b"bridge",209),(902,b"Uffici",135)):
                x.update({c.IFT+(2,idx):nam,c.IFX+(1,idx):nam,c.IFT+(3,idx):ty,c.IFT+(8,idx):1,c.IFT+(7,idx):1,c.IFT+(6,idx):base})
            if stack:
                K=c.O("1.3.6.1.2.1.31.1.2.1.3");x.update({K+(900,upl+100):1,K+(902,upl+100):1})
                x[c.BRIDGE+(1,4,1,2,60)]=900       # VLAN come porta del bridge: parte dei MAC compare li'
                for o in [o for o in x if o[:len(c.QBRIDGE)+5]==c.QBRIDGE+(2,2,1,2,10) and x[o]==upl]:
                    if r.random()<.5:x[o]=60
        for q in mt:
            x=d.mibs[d.sw[q][0]];k=50
            for w in mt:
                if w==q:continue
                pp=d.next_port(q,w)+100
                par=next((v for v in [x.get(c.IFT+(2,0))]),None);on={z[-1] for z in x if z[:-2]==c.O('1.3.6.1.2.1.31.1.2.1.3') and z[-2]==900};ok=[pp,901]+([900] if not on or pp in on else [])
                for loc in r.sample(ok,r.randint(1,len(ok))):
                    k+=1;L=c.LLDP+(4,1,1);i=(0,loc,k)
                    x.update({L+(4,)+i:4,L+(5,)+i:bytes.fromhex(d.mac(w).replace(":","")),L+(6,)+i:5,L+(7,)+i:r.choice([b"VLAN102",b"bridge/VLAN102",b"bridge",b"Uffici",b"bridge/ether%d"%d.next_port(w,q)]),L+(9,)+i:w.encode(),L+(12,)+i:bytes([0x28,0])})
        for q in d.sw:      # anche gli altri switch sentono i MikroTik, con la VLAN come porta remota
            if q in mt or not d.sw[q][4]:continue
            x=d.mibs[d.sw[q][0]]
            for n_,w in enumerate(mt):x.update({c.CDP+(6,d.next_port(q,w)+100,80+n_):w.encode(),c.CDP+(7,d.next_port(q,w)+100,80+n_):b"VLAN102",c.CDP+(8,d.next_port(q,w)+100,80+n_):b"MikroTik",c.CDP+(9,d.next_port(q,w)+100,80+n_):bytes([0,0,0,1])})
    ips=list(d.byip);devs=[c.collect(d,i,"public") for i in ips if i in d.mibs];arp={}
    for x in devs:arp.update(x["arp"])
    drop=next((float(z[4:]) for z in sys.argv if z.startswith('drop')),0)
    hm={v[1] for v in d.h.values()}
    for x in devs:
        for q_ in list(x['fdb']):
            if q_ in hm and d.h[d.scanner][1]!=q_ and r.random()<drop:del x['fdb'][q_]
    nodes,links=c.build_topology(devs,arp,set(ips),{i:d.byip[i] for i in ips if not d.byip[i].startswith("tel")},d.local_ip(),d.local_mac())
    nm=lambda i:nodes[i]["name"] or d.byip.get(nodes[i]["ip"],i)
    got=set()
    for l in links:
        for x,y,p in((l["a"],l["b"],l["ap"]),(l["b"],l["a"],l["bp"])):
            if nm(x) in d.sw:got.add((nm(x),None if p is None else p-100,nm(y) if not y.startswith("hub") else "HUB"))
    exp=set()
    for a,ap,b,bp in d.edges:
        for x,xp,y in((a,ap,b),(b,bp,a)):
            if x in d.sw:exp.add((x,xp,y))
    # AP o telefono non annunciati ad alcuno switch SNMP con dispositivi dietro: "switch non gestito" e' la risposta corretta
    def norm(e):
        x,p,y=e
        return (x,p,"GRUPPO") if y=="HUB" or (y[:2] in("ap","te") and sum(1 for _,w in d.adj[y])>1) else e
    G={norm(e) for e in got};E={norm(e) for e in exp}
    names=[n["name"] for n in nodes.values() if n["name"]];dup=[k for k,v in collections.Counter(names).items() if v>1 and k!="Switch non gestito"]
    g2=[n["name"] for n in nodes.values() if n["type"]=="switch" and not n["snmp"] and not n["name"].startswith("ap")]
    ghost+=len(g2)
    pairs=collections.Counter(frozenset((l['a'],l['b'])) for l in links);multi=[z for z,v in pairs.items() if v>1 and not d.backup]
    sk=lambda Z:{e for e in Z if e[2] in d.sw}
    SW+=sk(got)!=sk(exp)
    if drop:continue
    if G!=E or dup or g2 or multi:
        bad+=1
        if shown<4:shown+=1;print("seme",seed,"mancano",sorted(E-G,key=str)[:4],"in piu'",sorted(G-E,key=str)[:4],"doppi",dup,"fantasmi",g2)
print(sys.argv[1].split("/")[-1],"reti errate:",bad,"su",R,"| switch fantasma:",ghost,"| ossatura switch errata:",SW)
