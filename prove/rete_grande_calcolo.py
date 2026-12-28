import _base
import sys,time,random,json;import mappalan as m
def net(S,H):
    random.seed(1);par={i:(i-1)//4 for i in range(1,S)};mac=lambda k:"00:1b:%02x:%02x:%02x:%02x"%(k>>24&255,k>>16&255,k>>8&255,k&255)
    kids={i:[] for i in range(S)}
    for c,p in par.items():kids[p].append(c)
    att=[random.randrange(S) for _ in range(H)]
    def chain(x):
        r=[x]
        while x:x=par[x];r.append(x)
        return r
    ch=[chain(i) for i in range(S)];devs=[]
    for s in range(S):
        fdb={}
        def port(t):
            c=ch[t]
            if t==s:return None
            return 40+kids[s].index(c[c.index(s)-1]) if s in c else 48
        for t in range(S):
            if t!=s:fdb[mac(10**6+t)]=(port(t),1)
        for h,t in enumerate(att):fdb[mac(h)]=(port(t) or 1+h%39,1)
        devs.append(dict(ip="10.0.%d.%d"%(s//250,s%250+1),community="x",descr="switch",oid=(),name="s%d"%s,location="",services=2,arp={},ips=["10.0.%d.%d"%(s//250,s%250+1)],pvid={},bridge=mac(10**6+s),macs=[mac(10**6+s)],switch=True,lag={},hw=None,fdb=fdb,
          ifs={p:dict(descr="p%d"%p,name="p%d"%p,alias="",type=6,speed=10**9,oper=1,admin=1,mac=None) for p in range(1,49)}))
    return devs,mac(0)
for S,H in((30,1000),(60,3000),(120,4000)):
    d,r=net(S,H);t=time.time();n,l=m.build_topology(d,{},set(),{},"1.1.1.1",r);t1=time.time()-t
    sw=sum(1 for x in l if n[x["a"]]["type"]==n[x["b"]]["type"]=="switch")
    t=time.time();a=m.App.__new__(m.App);print(S,"switch",H,"host: calcolo %.1f s"%t1,"| legami fra switch",sw,"attesi",S-1,"| JSON %.1f MB"%(len(json.dumps([list(n.values()),l]))/1e6),flush=True)
