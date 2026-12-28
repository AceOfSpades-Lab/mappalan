"""Si seleziona solo una parte degli switch: i legami fra quelli scelti devono restare giusti (diretti o tramite uno non gestito)."""
import _base
import sys,random,time,collections,importlib.util
sp=importlib.util.spec_from_file_location("c",sys.argv[1]);c=importlib.util.module_from_spec(sp);sp.loader.exec_module(c);import rete_demo;rete_demo.prepara(c)
R=int(sys.argv[2]);blind="nomac" in sys.argv;bad=wrong=0
for seed in range(R):
    r=random.Random(seed);d=c.DemoNet.__new__(c.DemoNet);d.t0=d.flap=time.time();d.edges=[];d.sw={};d.h={};d.backup=[];free={}
    m=lambda:"02:"+":".join("%02x"%r.randrange(256) for _ in range(4))+":00"
    n=r.randint(3,10)
    for k in range(n):
        s="s%d"%k;d.sw[s]=("10.0.0.%d"%(k+1),m(),24,"p",False,"Switch","");free[s]=list(range(1,25));r.shuffle(free[s])
        if k:o="s%d"%r.randrange(k);d.edges.append((o,free[o].pop(),s,free[s].pop()))
    for k in range(r.randint(n,4*n)):
        o="s%d"%r.randrange(n);h="fw-gateway" if k==0 else "h%d"%k
        if free[o]:d.h[h]=("10.0.1.%d"%(k+1),m());d.edges.append((o,free[o].pop(),h,0))
    d.scanner=r.choice([h for h in d.h if h!="fw-gateway"]);d.adj=collections.defaultdict(list)
    for a,ap,b,bp in d.edges:d.adj[a].append((ap,b));d.adj[b].append((bp,a))
    d.byip={v[0]:k for k,v in list(d.h.items())+list(d.sw.items())}
    if 'bcast' in sys.argv:d.path=lambda a,b:list(d.sw)
    keep=r.sample(sorted(d.sw),r.randint(2,n));d.mibs={d.sw[k][0]:d._switch_mib(k) for k in keep}
    devs=[c.collect(d,i,"public") for i in d.mibs];arp={v[0]:v[1] for v in list(d.h.values())+list(d.sw.values())}
    if blind:
        for k in keep:
            if r.random()<.3:
                for x in devs:x["fdb"].pop(d.sw[k][1],None)
                arp.pop(d.sw[k][0],None)
    ns,ls=c.build_topology(devs,arp,set(),{},d.local_ip(),d.local_mac());nm={i:v["name"] for i,v in ns.items() if v["type"]=="switch"}
    adj=collections.defaultdict(set)
    for l in ls:adj[l["a"]].add((l["b"],l["ap"],l["bp"]));adj[l["b"]].add((l["a"],l["bp"],l["ap"]))
    got=set()
    for x in nm:
        for y,xp,yp in adj[x]:
            if y in nm:got.add((nm[x],xp,nm[y],yp))
            elif y.startswith("hub"):got|={(nm[x],xp,nm[z],zp) for z,_,zp in adj[y] if z in nm and z!=x}
    exp=set()
    for a in keep:
        for p,q in d.adj[a]:
            st=[(q,a)]
            while st:
                y,f=st.pop()
                if y in keep:exp.add((a,p+100,y,next(z for z,w in d.adj[y] if w==f)+100))
                elif y in d.sw:st+=[(w,y) for _,w in d.adj[y] if w!=f]
    if got!=exp:
        bad+=1;wrong+=bool(got-exp)
        if bad<3 and "v" in sys.argv:print(seed,"mancano",sorted(exp-got,key=str)[:3],"in piu'",sorted(got-exp,key=str)[:3])
print("sottoinsieme",sys.argv[3:],"| incomplete o errate:",bad,"su",R,"| con legami sbagliati:",wrong)
