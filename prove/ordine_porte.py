import _base
import subprocess,sys,time
from playwright.sync_api import sync_playwright
srv=subprocess.Popen([sys.executable,_base.PROGRAMMA,"--no-browser","--demo","--dati",_base.TMP+"/m8.json","--port","8098"],stdout=subprocess.PIPE,text=True);U=srv.stdout.readline().split("su ")[1].split()[0]
try:
 with sync_playwright() as p:
  b=p.chromium.launch(**_base.CHROME);pg=b.new_page();pg.on("pageerror",lambda e:print("PAGEERR",e));pg.goto(U);pg.wait_for_timeout(800)
  out=pg.evaluate("""()=>{const R=(a,b,f)=>Array.from({length:b-a+1},(_,i)=>f(a+i)),sh=l=>l.map((x,i)=>[Math.sin(i*99),x]).sort((a,b)=>a[0]-b[0]).map(x=>x[1]);
  const show=names=>{const n={id:'z',name:'z',label:'',ip:'1',macs:[],type:'switch',snmp:true,hw:null,ports:sh(names).map((x,i)=>({i,name:x,type:6,admin:1,oper:1,alias:''}))};return plate(n).panels.map(q=>{const rows={};q.leds.forEach(l=>(rows[l.y]??=[]).push(l));return (q.g?'['+q.g+'] ':'')+Object.keys(rows).sort((a,b)=>a-b).map(y=>rows[y].sort((a,b)=>a.x-b.x).map((l,i,A)=>(i&&l.x-A[i-1].x>9?' | ':i?' ':'')+l.p.name.replace(/ether|GigabitEthernet|Gi|sfp-sfpplus/g,m=>m[0]==='s'?'S':'')).join('')).join('  //  ')}).join('\\n   ')};
  return{'CRS354':show([...R(1,49,i=>'ether'+i),...R(1,4,i=>'sfp-sfpplus'+i),...R(1,2,i=>'qsfpplus'+i+'-1')]),'CRS328':show([...R(1,24,i=>'ether'+i),...R(1,4,i=>'sfp-sfpplus'+i)]),'CRS312':show([...R(1,9,i=>'ether'+i),...R(1,4,i=>'combo'+i)]),'HP 2626':show(R(1,26,String)),'HP 2610-48':show(R(1,52,String)),'2810-24G':show(R(1,24,String)),'2930F':show(R(1,28,i=>'1/'+i)),'Comware':show(R(1,28,i=>'GigabitEthernet1/0/'+i)),'Cisco 2960':show([...R(1,24,i=>'Fa0/'+i),'Gi0/1','Gi0/2']),'Juniper':show(R(0,23,i=>'ge-0/0/'+i)),'4204vl':show([...'AB'].flatMap(l=>R(1,24,i=>l+i))),'8 porte':show(R(1,8,String))}}""")
  for k,v in out.items():print(k,'\n  ',v)
  b.close()
finally:srv.kill()
