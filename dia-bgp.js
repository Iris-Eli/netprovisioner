/* DIA / BGP: customers (with or without BGP), peers, caches and transit on the -R- routers. A separate program from the rest of
   Net Provisioner: it only uses the page's sign-in, SharePoint helpers and deploy queue (the `host` object below), and an
   error in here can't stop another tab. Data: "DIA BGP Customers" and "DIA BGP Sessions". The server side is
   CVaaS-VPWS-Studio-codes pipeline/dia_bgp_request.py -> Core Config dia_bgp/ -> a CloudVision change control. */
"use strict";
const DiaBgp=(()=>{
  let ROUTERS=[];   // the DIA routers in Core Devices: this file is public, so no device names here
  const TYPES=["Customer","Peering","Cache","Transit"];
  const TABS={sessions:"Customer",peers:"Peering",caches:"Cache",transit:"Transit"};      // the tabs that list connections
  const NOUN={Customer:"customer connection",Peering:"peer",Cache:"cache",Transit:"transit connection"};
  const SENDS=["Full","Full and default","Large partial","Large partial and default","Small partial","Small partial and default","Default"];
  const SEND_HELP={"Full":"Every internet route, transit included. No default","Full and default":"Every internet route, transit included, plus a default",
    "Large partial":"Our routes, every customer's, our caches and our peers. No transit, no default","Large partial and default":"Our routes, every customer's, our caches and our peers, plus a default for the rest",
    "Small partial":"Our routes and every customer's. No default","Small partial and default":"Our routes and every customer's, plus a default for the rest. This is our normal partial","Default":"A default route only"};
  const ACTIONS=["Prepend 1","Prepend 2","Prepend 3","Deny"];
  const PRESET={Transit:"Preference 10 · tagged transit · we announce our space and customers",Peering:"Preference 20 · tagged peering · never accepts a customer: not their ranges, and not a route with a customer's AS in it",Cache:"Preference 30 · tagged cache · accepts only the prefixes listed",Customer:"Preference 100 · tagged customer + this customer's own community · accepts only its prefixes"};
  const LISTS={customers:"DIA BGP Customers",sessions:"DIA BGP Sessions",runs:"Provisioning Runs",devices:"Core Devices"};
  const yes=v=>v===true||/^yes$/i.test(String(v||""));
  const num=v=>v===""||v==null||isNaN(+v)?null:+v;
  const lines=t=>String(t||"").replace(/<[^>]+>/g,"\n").split(/[\n,;]+/).map(x=>x.trim()).filter(Boolean);
  const parse=t=>{ try{ const v=JSON.parse(String(t||"[]")); return Array.isArray(v)?v:[]; }catch(e){ return []; } };

  /* ---- addresses ---- */
  function ipNum(s){
    s=String(s||"").trim();
    if(/^\d+(\.\d+){3}$/.test(s)){ const p=s.split(".").map(Number); return p.every(x=>x<256)?{v:4,n:p.reduce((a,b)=>a*256n+BigInt(b),0n)}:null; }
    if(!/^[0-9a-f:]+$/i.test(s)||!s.includes(":")) return null;
    const h=s.split("::"); if(h.length>2) return null;
    const a=h[0]?h[0].split(":"):[], b=h.length>1&&h[1]?h[1].split(":"):[], gap=8-a.length-b.length;
    if(h.length===1?gap!==0:gap<1) return null;
    const all=a.concat(Array(h.length===1?0:gap).fill("0"),b); if(all.some(x=>!/^[0-9a-f]{1,4}$/i.test(x))) return null;
    return {v:6,n:all.reduce((t,x)=>t*65536n+BigInt("0x"+x),0n)};
  }
  function net(s){ const m=/^(\S+)\/(\d+)$/.exec(String(s||"").trim()), i=m&&ipNum(m[1]); if(!i) return null;
    const bits=i.v===4?32:128, len=+m[2]; if(len>bits) return null; const size=1n<<BigInt(bits-len); return {v:i.v,len,bits,ip:i.n,lo:i.n-i.n%size,hi:i.n-i.n%size+size-1n}; }
  const RESERVED=["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.0.2.0/24","192.168.0.0/16","198.18.0.0/15","198.51.100.0/24","203.0.113.0/24","224.0.0.0/3","::/3","4000::/2","8000::/1","2001:db8::/32"].map(net);
  const isPublic=n=>!RESERVED.some(r=>r.v===n.v&&n.lo<=r.hi&&r.lo<=n.hi);
  function prefixProblem(t,v){
    const m=/^(\S+?)(?: le (\d+))?$/.exec(t), n=m&&net(m[1]); if(!n) return `"${t}" is not a prefix`;
    if(n.v!==v) return `"${t}" is not IPv${v}`; if(n.ip!==n.lo) return `"${t}" has host bits set`;
    if(n.len<(v===4?8:20)) return `"${t}" is too large to be one customer's`; if(!isPublic(n)) return `"${t}" is private or reserved space`;
    if(m[2]&&(+m[2]<n.len||+m[2]>n.bits)) return `"${t}": le must be between ${n.len} and ${n.bits}`; return "";
  }
  const suggestTag=asn=>{ const s=String(asn||""); return !s?"":+s<=65535?+s:+s.slice(0,5)<=65535?+s.slice(0,5):+s.slice(0,4); };

  /* ---- the same rules the server enforces, so mistakes show while typing. The server decides. ---- */
  const TAKEN=new Set([5,12,50,150,666,270,280,290,911,51001,51002,51003,51004]);
  function customerProblems(c,all){
    const bad=[], others=all.filter(x=>x!==c&&x.id!==c.id);
    if(!/^[A-Z][A-Z0-9_]{1,30}$/.test(c.name)) bad.push("Name: capitals, digits and _ only");
    if(others.some(x=>x.name===c.name)) bad.push(`${c.name} already exists`);
    if(c.active&&!(c.asn>0)) bad.push("An active customer needs an AS number");
    if(!(c.community>=256&&c.community<=65535)||TAKEN.has(c.community)) bad.push("Community must be 256 to 65535 and not one of our own");
    const o=others.find(x=>x.community===c.community); if(o) bad.push(`11758:${c.community} already belongs to ${o.name}`);
    if(!(c.pref>=21&&c.pref<=200)) bad.push("Preference must be 21 to 200");
    [[4,c.v4],[6,c.v6]].forEach(([v,l])=>l.forEach(p=>{ const e=prefixProblem(p,v); if(e) bad.push(e); }));
    return bad;
  }
  const portOf=s=>s.iface+(s.vlan?"."+s.vlan:"");
  const wide=t=>{ const n=net(t); return n&&n.ip===n.lo?n:null; };
  /* the port, VLAN and address part, the same with or without BGP */
  function portProblems(s,others){
    const bad=[], n=net(s.ourIp), a=s.neighbor?ipNum(s.neighbor):null, near=others.filter(x=>x.router===s.router&&x.iface===s.iface&&x.ourIp);
    if(!n) bad.push("Our address needs a length, like /30");
    else{ if(a&&(a.v!==n.v||a.n<n.lo||a.n>n.hi||a.n===n.ip)) bad.push("Their address is not in our address's subnet"); if(!isPublic(n)) bad.push("Our address is private or reserved: not allowed in the INTERNET VRF");
      const hit=others.find(x=>{ if(!x.router) return false; const same=x.router===s.router&&portOf(x)===portOf(s)&&x.ourIp===s.ourIp, m=net(x.ourIp); if(!same&&m&&m.v===n.v&&m.lo<=n.hi&&n.lo<=m.hi) return true; return x.routed.some(t=>{ const w=wide(t); return w&&w.v===n.v&&w.lo<=n.hi&&n.lo<=w.hi; }); });
      if(hit) bad.push(`Our address overlaps ${hit.name} on ${hit.router} ${portOf(hit)}`); }
    if(!/^Ethernet\d+(\/\d+)?$/.test(s.iface)) bad.push("Needs a port, like Ethernet7/1");
    if(s.vlan!==null&&!(s.vlan>=1&&s.vlan<=4094)) bad.push("VLAN must be 1 to 4094");
    const o=near.find(x=>x.vlan===s.vlan&&x.name!==s.name); if(o) bad.push(`${portOf(s)} already belongs to ${o.name}`);
    if(near.some(x=>!x.vlan!==!s.vlan)) bad.push("This port has VLANs on it and a connection without one. Use one or the other");
    const t=portTaken(s); if(t) bad.push(t);
    s.routed.forEach(x=>{ const w=wide(x); if(!w) bad.push(`"${x}" is not a range`); else if(a&&w.v!==a.v) bad.push(`"${x}" and their address are not the same IP version`); else if(notOurs(w,s.router)) bad.push(`"${x}" is not our space`); });
    if(s.routed.length&&!a) bad.push("Routed ranges need their address to send them to");
    return bad;
  }
  function sessionProblems(s,sessions,customers){
    if(!s.router&&s.from) return s.on?["Choose a router before turning it on"]:[];      // still on a Juniper: nothing to check yet
    const bad=[], a=ipNum(s.neighbor), others=sessions.filter(x=>x!==s&&x.id!==s.id);
    if(s.circuit&&!/^[\w .:#\/&()-]{1,80}$/.test(s.circuit)) bad.push("Circuit: letters, digits and . : # / & ( ) - only");
    if(!s.bgp){
      if(!ROUTERS.includes(s.router)) bad.push("Choose a router"); if(!/^[A-Z][A-Z0-9_]{1,30}$/.test(s.name)) bad.push("Name: capitals, digits and _ only");
      if(s.neighbor&&!a) bad.push("Their address is not an IP address"); const n=net(s.ourIp); if(n&&n.lo===n.hi) bad.push("Our address needs a length that leaves room for them");
      if(n&&notOurs(n,s.router)) bad.push("Without BGP the address must be our own space, or nobody has a route to it");
      return bad.concat(portProblems(s,others));
    }
    if(!a) bad.push("Neighbor is not an IP address");
    if(!ROUTERS.includes(s.router)) bad.push("Choose a router");
    if(!/^[A-Z][A-Z0-9_]{1,30}$/.test(s.name)) bad.push("Name: capitals, digits and _ only");
    if(others.some(x=>x.bgp&&x.router===s.router&&x.neighbor===s.neighbor)) bad.push("This neighbor already exists on that router");
    if(!(s.asn>0)) bad.push("Needs an AS number"); if(s.asn===11758||s.asn===65000) bad.push(`AS ${s.asn} is ours`);
    if(s.type==="Peering"){ const c=customers.find(x=>x.asn&&x.asn===s.asn); if(c) bad.push(`AS ${s.asn} is our customer ${c.name}: customers are never accepted over peering`); }
    if(s.hops!==null&&!(s.hops>=2&&s.hops<=10)) bad.push("Multihop must be 2 to 10");
    if(!(s.max>0)&&!(s.group&&s.max===null)) bad.push("Needs a route limit");
    if(s.type==="Customer"){ const c=customers.find(x=>x.name===s.name);
      if(!c) bad.push("Choose a customer from the Customers tab"); else{ if(!c.active) bad.push(`${c.name} is "Community only": make it active first`);
        if(c.asn!==s.asn) bad.push(`${c.name} is AS ${c.asn}`); if(a&&s.on&&!(a.v===4?c.v4:c.v6).length) bad.push(`${c.name} has no IPv${a.v} prefixes, so nothing would be accepted`); }
      if(!SENDS.includes(s.send)) bad.push("Choose what we send"); }
    if(s.type==="Cache"&&a) s.accept.forEach(p=>{ const e=prefixProblem(p,a.v); if(e) bad.push(e); });
    if(s.key&&s.on) bad.push("Needs a BGP password: keep it off until the key is in Core Config");
    if(s.ourIp) bad.push(...portProblems(s,others));
    else if(s.vlan||s.routed.length) bad.push("A VLAN or routed ranges need our address and port too");
    else if(a&&!isPublic({v:a.v,lo:a.n,hi:a.n})) bad.push("The neighbor's address is private or reserved");
    return bad;
  }

  /* ---- data ---- */
  let host=null, root=null, view="sessions", where="arista", loaded=false, C=[], S=[], R=[], missing="", edit=null;
  const fromC=f=>({id:String(f.id),mod:f.Modified,by:f.LastEditor||"",name:f.Title||"",asn:num(f.ASN),community:num(f.Community),active:String(f.Status||"Active")==="Active",pref:num(f.LocalPref)||100,
    v4:lines(f.PrefixesV4),v6:lines(f.PrefixesV6),policies:parse(f.Policies),notes:f.Notes||""});
  const toC=c=>({Title:c.name,ASN:c.asn?String(c.asn):"",Community:c.community,Status:c.active?"Active":"Community only",LocalPref:c.pref,PrefixesV4:c.v4.join("\n"),PrefixesV6:c.v6.join("\n"),Policies:JSON.stringify(c.policies),Notes:c.notes,LastEditor:host.who()});
  const fromS=f=>({id:String(f.id),mod:f.Modified,by:f.LastEditor||"",neighbor:/^no$/i.test(f.UseBGP||"")&&f.Title===f.OurIP?"":f.Title||"",bgp:!/^no$/i.test(f.UseBGP||""),vlan:num(f.Vlan),routed:lines(f.Routed),circuit:f.Circuit||"",hops:num(f.Multihop),from:f.MovingFrom||"",router:f.Router||"",type:f.PeerType||"",name:f.PeerName||"",asn:num(f.ASN),ourIp:f.OurIP||"",iface:f.Interface||"",send:/^partial and default$/i.test(f.Send||"")?"Small partial and default":f.Send||"",
    max:num(f.MaxRoutes),dflt:yes(f.AcceptDefault),accept:lines(f.AcceptPrefixes),bfd:yes(f.BFD),key:yes(f.NeedsKey),on:yes(f.Enabled),group:f.PeerGroup||"",pre:yes(f.Prepend),ann:yes(f.Announce)});
  const yn=b=>b?"Yes":"No";
  // a list row needs a title: without BGP and without their address, it is our address
  const toS=s=>({Title:s.neighbor||s.ourIp,UseBGP:yn(s.bgp),Vlan:s.vlan?String(s.vlan):"",Routed:s.routed.join("\n"),Circuit:s.circuit,Multihop:s.hops?String(s.hops):"",MovingFrom:s.from,Router:s.router,PeerType:s.type,PeerName:s.name,ASN:String(s.asn||""),OurIP:s.ourIp,Interface:s.iface,Send:s.type==="Customer"&&s.bgp?s.send:"",MaxRoutes:s.max,AcceptDefault:yn(s.dflt),AcceptPrefixes:s.accept.join("\n"),
    BFD:yn(s.bfd),NeedsKey:yn(s.key),Enabled:yn(s.on),PeerGroup:s.group,Prepend:yn(s.pre),Announce:yn(s.ann),LastEditor:host.who()});
  async function load(){
    loaded=true; root.querySelector("#dbBody").innerHTML=`<div class="muted" style="padding:24px;text-align:center">Loading…</div>`; missing="";
    try{ const [c,s,d]=await Promise.all([host.items(LISTS.customers),host.items(LISTS.sessions),host.items(LISTS.devices)]);
      ROUTERS=d.filter(x=>x.Core==="DIA"&&/-R-/.test(x.Title||"")&&x.Status!=="Retired").map(x=>x.Title).sort();
      C=c.map(fromC).sort((a,b)=>a.name.localeCompare(b.name)); S=s.map(fromS).sort((a,b)=>(TYPES.indexOf(a.type)-TYPES.indexOf(b.type))||a.name.localeCompare(b.name)||a.neighbor.localeCompare(b.neighbor)); }
    catch(e){ missing=/List not found/.test(e.message)?"The DIA BGP lists aren't in SharePoint yet. An admin runs scripts/create_dia_bgp_lists.ps1 once.":"Couldn't load: "+e.message; C=[]; S=[]; }
    if(!missing) try{ await loadLive(); }catch(e){ liveNote="Couldn't read the saved router configs"; }
    try{ R=(await host.items(LISTS.runs)).filter(r=>/^DIA BGP/.test(r.Mode||"")).sort((a,b)=>String(b.Title).localeCompare(String(a.Title))); }catch(e){ R=[]; }
    draw();
  }
  const lastSubmit=()=>{ const r=R.find(x=>x.Mode==="DIA BGP submit"&&/^(Submitted|No change)/.test(x.Result||"")); return r?Date.parse(r.Title):0; };
  const placed=()=>S.filter(s=>s.router||!s.from), waiting=()=>S.filter(s=>!s.router&&s.from);       // on Arista, still on a Juniper
  const pending=()=>{ const t=lastSubmit(); return t?C.concat(placed()).filter(x=>Date.parse(x.mod)>t):[]; };

  /* ---- what the routers have now, read from the latest saved configs ---- */
  let LIVE={}, liveNote="";
  const short=i=>i.replace("Port-Channel","Po").replace("Ethernet","Et");
  function readConfig(text){
    const ports=[], members={}, nbr={}, used={}, t="\n"+String(text||"").replace(/\r/g,"");
    for(const m of t.matchAll(/\ninterface (\S+)((?:\n   .*)*)/g)){
      const g=/\n   channel-group (\d+) /.exec(m[2]); if(g) (members["Port-Channel"+g[1]]=members["Port-Channel"+g[1]]||[]).push(m[1]);
      used[m[1]]={desc:(/\n   description (.*)/.exec(m[2])||[])[1]||"",lag:!!g};
      if(!/\n   vrf INTERNET(?=\n|$)/.test(m[2])) continue;
      for(const a of m[2].matchAll(/\n   ip(?:v6)? address (\S+\/\d+)/g)){ const n=net(a[1]); if(n) ports.push({name:m[1],n,on:!/\n   shutdown(?=\n|$)/.test(m[2])}); } }
    const bgp=(/\nrouter bgp [^\n]*((?:\n   .*|\n *!)*)/.exec(t)||[])[1]||"", vrf=(/\n   vrf INTERNET((?:\n      .*|\n *!(?!\n   vrf))*)/.exec(bgp)||[])[1]||"";
    for(const m of vrf.matchAll(/\n      neighbor (\S+) (.+)/g)){ const x=nbr[m[1]]=nbr[m[1]]||{on:true,rin:"",rout:"",port:"",members:[]}, r=/^route-map (\S+) (in|out)$/.exec(m[2]);
      if(m[2]==="shutdown") x.on=false; if(r) x["r"+r[2]]=r[1]; }
    Object.keys(nbr).forEach(k=>{ const a=ipNum(k); if(!a){ delete nbr[k]; return; } const p=ports.find(p=>p.n.v===a.v&&a.n>=p.n.lo&&a.n<=p.n.hi); if(p){ nbr[k].port=p.name; nbr[k].members=members[p.name.replace(/\..*/,"")]||[]; } });
    const own=[...t.matchAll(/\nip(?:v6)? prefix-list PROVIDER_SPACE_V[46]((?:\n   .*)*)/g)].flatMap(m=>[...m[1].matchAll(/permit (\S+)/g)].map(x=>net(x[1]))).filter(Boolean);
    return {nbr,ports,used,own,text:t.slice(1)};
  }
  // our own space and the ports in use, both read from the router's saved config; with none saved, the server decides
  function notOurs(n,r){ const own=(LIVE[r]||{}).own||[]; return own.length>0&&!own.some(o=>o.v===n.v&&o.lo<=n.lo&&n.hi<=o.hi); }
  function portTaken(s){ const u=((LIVE[s.router]||{}).used||{})[s.iface]; if(!u||/^"?(CUSTOMER|TRANSIT|PEERING|CACHE): /.test(u.desc)||(!u.desc&&!u.lag)) return ""; return `${s.iface} is already in use on that router${u.desc?": "+u.desc.replace(/"/g,""):" in a port channel"}`; }
  const place=(r,x)=>`${r} ${x.port?short(x.port)+(x.members.length?` (${x.members.map(short).join(", ")})`:""):"no matching port"}`;
  const customerLive=name=>Object.entries(LIVE).flatMap(([r,l])=>Object.entries(l.nbr).filter(([ip,x])=>x.rin.replace(/_IN_V[46]$/,"")==="CUST_"+name||S.some(s=>s.type==="Customer"&&s.name===name&&s.router===r&&s.neighbor===ip)).map(([ip,x])=>({r,ip,...x})));
  async function loadLive(){
    LIVE={}; liveNote=""; if(!host.config) return;
    const got=await Promise.all(ROUTERS.map(r=>host.config(r).then(c=>c&&[r,c],()=>null))), ok=got.filter(Boolean); ok.forEach(([r,c])=>LIVE[r]=readConfig(c.text));
    const when=ok.map(([r,c])=>c.pulled).filter(Boolean).sort()[0]; liveNote=ok.length?`Router columns are from the saved configs${when?" of "+when:""}`+(ok.length<ROUTERS.length?` (${ROUTERS.length-ok.length} router${ROUTERS.length-ok.length>1?"s":""} not saved yet)`:""):"No saved router configs yet";
  }
  /* one route map from a config, followed by every list it uses */
  function policyFrom(text,map){
    const pick=re=>[...("\n"+text).matchAll(re)].map(m=>m[0].slice(1)), maps=pick(new RegExp("\\nroute-map "+map+" (?:permit|deny) \\d+(?:\\n   .*)*","g")), body=maps.join("\n"), out=[...maps];
    [...new Set([...body.matchAll(/match (ip|ipv6) address prefix-list (\S+)/g)].map(m=>m[1]+" "+m[2]))].forEach(x=>{ const [k,n]=x.split(" "); out.push(...pick(new RegExp("\\n"+k+" prefix-list "+n+"(?:\\n   .*)*","g"))); });
    [...new Set([...body.matchAll(/match community (\S+)/g)].map(m=>m[1]))].forEach(n=>out.push(...pick(new RegExp("\\nip community-list (?:regexp )?"+n+" .*","g"))));
    return out.join("\n!\n");
  }
  const rangesOn=(text,name,v)=>{ const m=new RegExp("\\n"+(v===4?"ip":"ipv6")+" prefix-list CUST_"+name+"_V"+v+"((?:\\n   .*)*)").exec("\n"+text); return m?[...m[1].matchAll(/permit (\S+(?: le \d+)?)/g)].map(x=>x[1]):null; };
  /* the config a customer's settings become: the same lines dia_bgp/render.py writes */
  function customerPolicy(c){
    const tag=`11758:${c.community||"?"}`, out=[`ip community-list CUST_${c.name} permit ${tag}`];
    [[4,c.v4],[6,c.v6]].forEach(([v,list])=>{ if(!list.length||!c.active) return; const ip=v===4?"ip":"ipv6", n=`CUST_${c.name}`, max=v===4?32:128;
      const rows=list.map(p=>{ const m=/^(\S+?)\/(\d+)(?: le (\d+))?$/.exec(p)||[p,p,"",""]; return {n:`${m[1]}/${m[2]}`,len:+m[2],le:+(m[3]||m[2])}; });
      const pl=(name,f)=>out.push(`${ip} prefix-list ${name}\n`+rows.map((r,i)=>`   seq ${10*(i+1)} permit ${r.n}${f(r)>r.len?" le "+f(r):""}`).join("\n"));
      pl(`${n}_V${v}`,r=>r.le); pl(`${n}_BH_V${v}`,()=>max);
      const rm=(act,q2,match,set)=>out.push([`route-map ${n}_IN_V${v} ${act} ${q2}`].concat(match.map(x=>"   match "+x),(set||[]).map(x=>"   set "+x)).join("\n")), here=`${ip} address prefix-list ${n}_V${v}`, both=`community 65000:4000 ${tag} additive`;
      rm("deny",10,["community INTERNAL_TAGS"]);
      rm("permit",20,["community BLACKHOLE_REQUEST",`${ip} address prefix-list ${n}_BH_V${v}`],["local-preference 500",v===4?"ip next-hop 192.0.2.1":"ipv6 next-hop 100::1",`community 65000:666 ${tag} no-export additive`]);
      rm("deny",30,[`${ip} address prefix-list TOO_SPECIFIC_V${v}`]);
      [[40,"PREF_LOWEST",5],[50,"PREF_LOWER",12],[60,"PREF_LOW",50],[70,"PREF_RAISE",150]].forEach(([k,l,p])=>rm("permit",k,["community "+l,here],["local-preference "+p,both]));
      rm("permit",100,[here],["local-preference "+c.pref,both]); });
    return out.join("\n!\n");
  }

  /* the port part of a connection: the same lines dia_bgp/render.py makes */
  function portConfig(s){
    if(!s.ourIp) return ""; const n=net(s.ourIp), v6=n&&n.v===6, up=s.bgp||s.on, ip=v6?"ipv6":"ip";
    const out=[`interface ${portOf(s)||"?"}\n   description ${s.type.toUpperCase()}: ${s.name}${s.circuit?" - "+s.circuit:""}\n   ${up?"no shutdown":"shutdown"}${s.vlan?`\n   encapsulation dot1q vlan ${s.vlan}`:"\n   no switchport"}\n   vrf INTERNET${v6?"\n   ipv6 enable":""}\n   ${ip} address ${s.ourIp}`];
    if(up) s.routed.forEach(r=>out.push(`${ip} route vrf INTERNET ${r} ${s.neighbor} name ${s.name}`));
    return out.join("\n!\n");
  }

  /* ---- drawing ---- */
  const E=s=>host.esc(s), q=s=>root.querySelector(s);
  const empty=(n,t)=>`<tr><td colspan="${n}" class="muted" style="padding:24px;text-align:center">${E(t)}</td></tr>`;
  const chip=(l,n,c)=>`<span class="chip ${c||""}"><span>${E(l)}</span><span class="n">${n}</span></span>`;
  const providers=()=>[...new Set(S.filter(s=>["Transit","Peering"].includes(s.type)&&s.router).map(s=>s.name))];
  function draw(){
    root.querySelectorAll("#dbSeg button").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
    const type=TABS[view], n=waiting().length; if(!n) where="arista";
    q("#dbNew").style.display=type||view==="customers"?"":"none"; q("#dbNew").textContent=view==="customers"?"+ New BGP customer":"+ New "+(NOUN[type]||"");
    const here=S.filter(s=>s.type===type), left=here.filter(s=>!s.router&&s.from).length; q("#dbWhere").style.display=type&&left?"":"none";
    q("#dbWhere").innerHTML=[["arista",`On Arista (${here.length-left})`],["juniper",`Still on a Juniper (${left})`]].map(([k,t])=>`<button data-where="${k}" class="${where===k?"active":""}">${t}</button>`).join("");
    const bad=C.reduce((n,c)=>n+(customerProblems(c,C).length?1:0),0)+S.reduce((n,s)=>n+(sessionProblems(s,S,C).length?1:0),0), p=pending();
    q("#dbHealth").innerHTML=missing?`<span class="chip warn"><span>${E(missing)}</span></span>`:chip("BGP customers",C.length)+chip("Connections on Arista",placed().length)+chip("Turned on",S.filter(s=>s.on).length,"ok")+(n?chip("Still on the Junipers",n):"")+(bad?chip("Need fixing",bad,"warn"):"")+(p.length?chip("Changed since the last change control",p.length,"pend"):"")+(liveNote?`<span class="muted" style="font-size:12px;align-self:center">${E(liveNote)}</span>`:"");
    q("#dbCheck").disabled=q("#dbSubmit").disabled=!!missing||bad>0;
    const t=(q("#dbSearch").value||"").trim().toLowerCase(), hit=(...x)=>!t||x.join(" ").toLowerCase().includes(t);
    (TABS[view]?drawSessions:{customers:drawCustomers,policy:drawPolicy,runs:drawRuns}[view])(hit);
  }
  const issue=l=>l.length?`<span class="pill Failed" title="${E(l.join("\n"))}">Fix: ${E(l[0])}</span>`:"";
  function onRouter(s){ const l=LIVE[s.router]; if(!l) return "—"; const state=on=>`<span class="pill ${on?"Deployed":"Pending"}">${on?"On":"Off"}</span>`;
    if(!s.bgp){ const n=net(s.ourIp), p=n&&l.ports.find(p=>p.n.v===n.v&&p.n.ip===n.ip&&p.n.len===n.len); return p?`${E(short(p.name))} ${state(p.on)}`:`<span class="muted">Not yet</span>`; }
    const x=l.nbr[s.neighbor]; if(!x) return `<span class="muted">Not yet</span>`;
    return `${E(x.port?short(x.port)+(x.members.length?` (${x.members.map(short).join(", ")})`:""):"no matching port")} ${state(x.on)}`; }
  function drawSessions(hit){
    const type=TABS[view], cust=type==="Customer", old=where==="juniper", rows=S.filter(s=>s.type===type&&(!s.router&&!!s.from)===old&&hit(s.name,s.neighbor,s.router,s.asn,s.iface,s.vlan,s.ourIp,s.circuit,s.from,s.routed.join(" ")));
    const cols=[cust?"Customer":"Name",cust?"Circuit":"",cust?"BGP":"AS",old?"Now on":"Router and port","Our address","Their address",cust?"Routed to them":"",type==="Cache"?"Accepted":"","We send",old?"":"Route limit",old?"":"State",old?"":"On the router",""];
    const keep=cols.map((c,i)=>c||i===cols.length-1), row=c=>`<tr>${c.filter((x,i)=>keep[i]).join("")}</tr>`;
    q("#dbBody").innerHTML=`<table><thead>${row(cols.map(c=>`<th>${E(c)}</th>`))}</thead><tbody>`+(rows.length?rows.map(s=>row([
      `<td><b>${E(s.name)}</b></td>`,`<td>${E(s.circuit)}</td>`,`<td>${s.bgp?E(cust?"AS "+(s.asn||"?"):s.asn):'<span class="muted">No BGP</span>'}</td>`,
      `<td>${old?E(s.from):E(s.router)+"<br>"+(s.iface?E(portOf(s)):'<span class="muted">already set up</span>')}</td>`,`<td>${E(s.ourIp)||"—"}${old&&s.vlan?`<br><span class="muted">VLAN ${E(s.vlan)}</span>`:""}</td>`,`<td>${E(s.neighbor)||"—"}</td>`,`<td>${s.routed.map(E).join("<br>")||"—"}</td>`,`<td>${s.accept.map(E).join("<br>")||'<span class="muted">nothing</span>'}</td>`,
      `<td>${!s.bgp?"—":cust?E(s.send)||'<span class="muted">choose</span>':!s.ann?'<span class="muted">Nothing (receive only)</span>':"Our space and customers"+(s.pre?", prepended":"")}</td>`,`<td>${!s.bgp?"—":s.max===null?"group":E(s.max)}</td>`,
      `<td><span class="pill ${s.on?"Deployed":"Pending"}">${s.on?"On":"Off"}</span> ${s.key?'<span class="muted">needs key</span>':""} ${issue(sessionProblems(s,S,C))}</td>`,`<td>${onRouter(s)}</td>`,
      `<td style="white-space:nowrap">${old?`<button class="ghost" data-es="${E(s.id)}">Move to Arista</button>`:`<button class="ghost" data-vs="${E(s.id)}">${s.bgp?"Policy":"Config"}</button> <button class="ghost" data-es="${E(s.id)}">Edit</button>`}</td>`])).join(""):empty(cols.length,old?"Nothing left to move here.":`No ${NOUN[type]}s match.`))+`</tbody></table>`;
  }
  function drawCustomers(hit){
    const rows=C.filter(c=>hit(c.name,c.asn,c.community,c.v4.join(" "),c.v6.join(" ")));
    q("#dbBody").innerHTML=`<table><thead><tr><th>Customer</th><th>AS</th><th>Own community</th><th>Every customer</th><th>Preference</th><th>IPv4</th><th>IPv6</th><th>Connections</th><th>On Arista</th><th>Policy changes</th><th>Notes</th><th></th></tr></thead><tbody>`
      +(rows.length?rows.map(c=>`<tr><td><b>${E(c.name)}</b> ${c.active?"":'<span class="muted">community only</span>'}</td><td>${E(c.asn||"")}</td><td>11758:${E(c.community)}</td><td class="muted">65000:4000</td><td>${E(c.pref)}</td><td>${c.v4.length}</td><td>${c.v6.length}</td>
      <td>${(l=>placed().filter(x=>l.includes(x)).length+(waiting().some(x=>l.includes(x))?`<br><span class="muted">${waiting().filter(x=>l.includes(x)).length} on Juniper</span>`:""))(S.filter(s=>s.type==="Customer"&&s.name===c.name))}</td><td>${customerLive(c.name).map(x=>E(place(x.r,x))+(x.on?"":' <span class="muted">off</span>')).filter((x,i,a)=>a.indexOf(x)===i).join("<br>")||'<span class="muted">Not yet</span>'}</td><td>${c.policies.map(p=>E(label(p.target)+": "+p.action)).join("<br>")||"—"}</td><td class="notes">${E(c.notes)} ${issue(customerProblems(c,C))}</td><td style="white-space:nowrap"><button class="ghost" data-vc="${E(c.id)}">Policy</button> <button class="ghost" data-ec="${E(c.id)}">Edit</button></td></tr>`).join(""):empty(12,"No customers match."))+`</tbody></table>`;
  }
  const label=t=>t==="transit"?"All transit":t==="peering"?"All peering":t;
  function drawPolicy(hit){
    const used=[...new Set(C.flatMap(c=>c.policies.map(p=>p.target)))].filter(t=>t!=="transit"&&t!=="peering"), extra=q("#dbTarget").value;
    const cols=["transit","peering"].concat([...new Set(used.concat(extra?[extra]:[]))]), rows=C.filter(c=>hit(c.name,c.community));
    const cell=(c,t)=>{ const p=c.policies.find(x=>x.target===t), cur=p?p.action:"", spec=t!=="transit"&&t!=="peering";
      return `<td><select style="padding:6px 9px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font-size:13px" data-pc="${E(c.id)}" data-pt="${E(t)}"><option value="">${spec?"Same as the group":"Announce"}</option>${ACTIONS.map(a=>`<option value="${a.toLowerCase()}"${cur===a.toLowerCase()?" selected":""}>${a==="Deny"?"Don't announce":a+"×"}</option>`).join("")}</select></td>`; };
    q("#dbBody").innerHTML=`<table><thead><tr><th>Customer</th><th>Community</th>${cols.map(t=>`<th>${E(label(t))}</th>`).join("")}</tr></thead><tbody>`
      +(rows.length?rows.map(c=>`<tr><td><b>${E(c.name)}</b></td><td>11758:${E(c.community)}</td>${cols.map(t=>cell(c,t)).join("")}</tr>`).join(""):empty(2+cols.length,"No customers match."))+`</tbody></table>`;
  }
  function drawRuns(){
    q("#dbBody").innerHTML=`<table><thead><tr><th>When</th><th>What</th><th>Result</th><th>Change control</th><th>Requested by</th><th>Detail</th></tr></thead><tbody>`
      +(R.length?R.slice(0,30).map(r=>`<tr><td>${E(new Date(r.Title).toLocaleString())}</td><td>${E(String(r.Mode).replace("DIA BGP ",""))}</td><td>${E(r.Result)}</td><td>${E(r.ChangeControl)}</td><td class="muted">${E(r.RequestedBy)}</td><td class="notes">${E(r.Detail)}</td></tr>`).join(""):empty(6,"Nothing submitted yet."))+`</tbody></table>`;
  }

  /* ---- policy view ---- */
  const PRE="margin:8px 0 0;padding:12px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font:12.5px/1.5 ui-monospace,monospace;overflow:auto;max-height:46vh;white-space:pre";
  function view1(title,parts){ q("#dbVTitle").textContent=title; q("#dbVBody").innerHTML=parts.map(([h,t,pre])=>`<div style="margin:0 0 16px"><b style="font-size:13.5px">${E(h)}</b>${pre?`<pre style="${PRE}">${E(t)}</pre>`:`<div class="muted" style="font-size:13px;margin-top:4px;white-space:pre-line">${E(t)}</div>`}</div>`).join(""); q("#dbVEdit").style.display="none"; q("#dbView").classList.add("open"); }
  function viewCustomer(c){
    const live=customerLive(c.name), parts=[["Where it is on Arista",live.length?live.map(x=>`${place(x.r,x)} · neighbor ${x.ip} · ${x.on?"on":"off"}`).join("\n"):"Not on an Arista router yet. The import policy goes to a router with the customer's first connection there."]];
    [...new Set(live.map(x=>x.r))].forEach(r=>[[4,c.v4],[6,c.v6]].forEach(([v,want])=>{ const have=rangesOn(LIVE[r].text,c.name,v); if(!have&&!want.length) return; const h=have||[], add=want.filter(p=>!h.includes(p)), gone=h.filter(p=>!want.includes(p));
      parts.push([`${r}, IPv${v} ranges`,add.length||gone.length?add.map(p=>"+ "+p+" (waiting for a change control)").concat(gone.map(p=>"− "+p+" (still on the router)")).join("\n"):"Same as here"]); }));
    parts.push(["Announced to others",c.policies.length?c.policies.map(p=>`${label(p.target)}: ${p.action==="deny"?"not announced":p.action}`).join("\n"):"Normally, to all transit and peering. Change it on Policy manipulation."]);
    parts.push(["Policy from the settings here",customerPolicy(c),1]);
    view1(c.name,parts); const b=q("#dbVEdit"); b.style.display=""; b.onclick=()=>{ q("#dbView").classList.remove("open"); open("customer",c); };
  }
  function viewSession(s){
    const l=LIVE[s.router], x=l&&l.nbr[s.neighbor], t=`${s.name} · ${s.neighbor||s.ourIp}`, port=s.ourIp?[["Port, from the settings here",portConfig(s),1]]:[];
    if(!s.bgp) return view1(t,[["On the router",onRouter(s).replace(/<[^>]+>/g," ").trim()],...port]);
    if(!x) return view1(t,[["On the router",l?`Not on ${s.router} yet. It arrives with the next approved change control.`:`No saved config for ${s.router} yet.`],...port]);
    view1(t,[["On the router",`${place(s.router,x)} · ${x.on?"on":"off"}`],[`What we accept: ${x.rin}`,policyFrom(l.text,x.rin),1],[`What we send: ${x.rout}`,policyFrom(l.text,x.rout),1],...port]);
  }

  /* ---- editor ---- */
  const fld=(id,l,h,w)=>`<div class="field" style="${w?"grid-column:1/-1":""}"><label for="${id}">${l}</label>${h}</div>`;
  const inp=(id,v,ph)=>`<input id="${id}" value="${E(v==null?"":v)}" placeholder="${E(ph||"")}"/>`;
  const sel=(id,o,v)=>`<select id="${id}">${o.map(x=>`<option${x===v?" selected":""}>${E(x)}</option>`).join("")}</select>`;
  const area=(id,v,ph)=>`<textarea id="${id}" rows="6" placeholder="${E(ph)}" style="padding:9px 11px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font:13px ui-monospace,monospace">${E(v.join("\n"))}</textarea>`;
  const rangeRow=(v,p)=>{ const m=/^(\S*?)(?:\/(\d+))?(?: le (\d+))?$/.exec(p||"")||["",p,"",""], base=m[2]?`${m[1]}/${m[2]}`:m[1];
    return `<div class="dbR" style="display:flex;gap:8px;align-items:center;margin:0 0 6px"><input class="dbP" aria-label="IPv${v} range" value="${E(base)}" placeholder="${v===4?"203.0.113.0/24":"2001:db8::/32"}" style="flex:1 1 200px;font-family:ui-monospace,monospace"/><span class="muted" style="font-size:12.5px;white-space:nowrap">down to /</span><input class="dbL" aria-label="Longest prefix accepted" value="${E(m[3]||"")}" placeholder="same" inputmode="numeric" style="width:70px;flex:none"/><button type="button" class="ghost" data-rx title="Remove this range">Remove</button></div>`; };
  const ranges=(v,list)=>`<div class="field" style="grid-column:1/-1"><label>IPv${v} ranges we accept</label><div id="db_r${v}">${list.map(p=>rangeRow(v,p)).join("")}</div><div><button type="button" class="ghost" data-ra="${v}">+ Add IPv${v} range</button> <button type="button" class="ghost" data-rp="${v}">Paste a list</button></div></div>`;
  const readRanges=v=>[...root.querySelectorAll(`#db_r${v} .dbR`)].map(r=>{ const p=r.querySelector(".dbP").value.trim().toLowerCase(), l=r.querySelector(".dbL").value.trim().replace(/^\//,""); return p?p+(l&&l!==p.split("/")[1]?" le "+l:""):""; }).filter(Boolean);
  const GRID=`style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:0 16px"`;
  function open(kind,row){
    edit={kind,id:row?row.id:null,base:row||null,dirty:false};
    q("#dbDelete").style.display=row?"":"none";
    if(kind==="customer"){ const c=row||{name:"",asn:null,community:null,active:true,pref:100,v4:[],v6:[],policies:[],notes:""};
      q("#dbTitle").textContent=row?c.name:"New customer";
      q("#dbForm").innerHTML=`<div ${GRID}>`+fld("db_name","Name",inp("db_name",c.name,"EXAMPLE_ELECTRIC"))+fld("db_asn","AS number",inp("db_asn",c.asn))+fld("db_tag","Own community (11758:…)",inp("db_tag",c.community))
        +fld("db_status","Status",sel("db_status",["Active","Community only"],c.active?"Active":"Community only"))+fld("db_pref","Preference (100 is normal)",inp("db_pref",c.pref))
        +ranges(4,c.v4)+ranges(6,c.v6)+fld("db_notes","Notes",inp("db_notes",c.notes),1)+`</div><details id="dbPrevBox"><summary style="cursor:pointer;font-size:13px">Policy these settings become</summary><pre id="dbPrev" style="${PRE}"></pre></details>`;
    }else{ const s=row||{type:TABS[view]||"Customer",bgp:true,router:"",name:"",asn:null,neighbor:"",ourIp:"",iface:"",vlan:null,routed:[],circuit:"",hops:null,from:"",send:"Full and default",max:null,dflt:false,accept:[],bfd:false,key:false,on:false,group:"",pre:false,ann:false}, cust=s.type==="Customer", moving=!s.router&&s.from;
      q("#dbTitle").textContent=row?`${moving?"Move ":""}${s.name} · ${s.neighbor||s.ourIp}`:"New "+NOUN[s.type]; const box=(id,l,v)=>`<label style="display:flex;gap:8px;align-items:center;font-size:13px;margin:4px 0"><input type="checkbox" id="${id}"${v?" checked":""}/> ${l}</label>`;
      const head=t=>`<h3 style="font-size:14px;margin:14px 0 8px">${t}</h3>`;
      q("#dbForm").innerHTML=(s.from?`<div class="muted" style="font-size:13px;margin:0 0 10px">${moving?"Still on":"Came from"} ${E(s.from)}.${moving?" Choose its new router and port. It stays off until you turn it on.":""}</div>`:"")+`<div ${GRID}>`
        +(cust?fld("db_bgp","BGP",sel("db_bgp",["Uses BGP","No BGP"],s.bgp?"Uses BGP":"No BGP")):"")+fld("db_name",cust?"Customer":"Name",`<input id="db_name" list="dbNames" value="${E(s.name)}" placeholder="EXAMPLE_NAME"/><datalist id="dbNames"></datalist>`)+(cust?fld("db_circuit","Circuit",inp("db_circuit",s.circuit)):"")+`</div>`
        +head("Port")+`<div ${GRID}>`+fld("db_router","Router",`<select id="db_router"><option value="">${s.from?"Not moved yet":"Choose…"}</option>${ROUTERS.map(x=>`<option${x===s.router?" selected":""}>${E(x)}</option>`).join("")}</select>`)+fld("db_if","Port",inp("db_if",s.iface,"Ethernet7/1"))+fld("db_vlan","VLAN (empty = the whole port)",inp("db_vlan",s.vlan))
        +fld("db_our",cust?"Our address / length (their gateway)":"Our address / length",inp("db_our",s.ourIp,cust?"":"empty if the port is already set up"))+fld("db_nbr","Their address",inp("db_nbr",s.neighbor))+`</div>`+(s.type==="Customer"||s.type==="Cache"?fld("db_routed","Ranges routed to them, one per line (static routes to their address)",area("db_routed",s.routed,""),1):"")
        +`<div data-bgp>`+head("BGP")+`<div ${GRID}>`+fld("db_asn","Their AS number",inp("db_asn",s.asn))+fld("db_max","Route limit",inp("db_max",s.max,s.group?"from the exchange group":"e.g. 100"))+(cust?fld("db_send","We send",sel("db_send",SENDS,s.send||"Small partial and default")):"")+fld("db_hops","Multihop (only if not directly connected)",inp("db_hops",s.hops,"empty = direct"))+`</div>`
        +(s.type==="Cache"?fld("db_accept","Prefixes to accept from the cache, one per line (empty = none)",area("db_accept",s.accept,""),1):"")+(s.type==="Transit"?box("db_dflt","Accept a default route from them (preference 9)",s.dflt):"")+(s.type==="Peering"?box("db_pre","Prepend our AS once to this peer",s.pre):"")
        +(cust?"":box("db_ann","Announce our routes to them (off = receive only)",s.ann))+box("db_bfd","BFD",s.bfd)+box("db_key","Uses a BGP password (kept in Core Config, never here)",s.key)+`</div>`+box("db_on","<b>Turned on</b>",s.on)
        +`<div class="muted" id="dbPreset" style="font-size:12.5px;margin-top:10px"></div><details id="dbPrevBox"><summary style="cursor:pointer;font-size:13px">Port config these settings become</summary><pre id="dbPrev" style="${PRE}"></pre></details>`;
      edit.group=s.group; edit.type=s.type; }
    sync(); q("#dbOverlay").classList.add("open");
  }
  function read(){
    const v=id=>{ const e=q("#"+id); return e?e.value.trim():""; }, on=id=>!!(q("#"+id)||{}).checked, b=edit.base||{};
    if(edit.kind==="customer") return {...b,id:edit.id,name:v("db_name").toUpperCase(),asn:num(v("db_asn")),community:num(v("db_tag")),active:v("db_status")==="Active",pref:num(v("db_pref")),v4:readRanges(4),v6:readRanges(6),policies:b.policies||[],notes:v("db_notes")};
    const type=edit.type, cust=type==="Customer", bgp=!cust||v("db_bgp")!=="No BGP"; return {from:"",...b,id:edit.id,type,bgp,router:v("db_router"),name:v("db_name").toUpperCase(),circuit:v("db_circuit"),asn:bgp?num(v("db_asn")):null,neighbor:v("db_nbr").toLowerCase(),ourIp:v("db_our").toLowerCase(),iface:v("db_if").replace(/^(et|eth|ethernet) ?(?=\d)/i,"Ethernet"),vlan:num(v("db_vlan")),routed:lines(v("db_routed")).map(x=>x.toLowerCase()),
      hops:bgp?num(v("db_hops")):null,send:cust&&bgp?v("db_send"):"",max:bgp?num(v("db_max")):null,dflt:type==="Transit"&&on("db_dflt"),accept:type==="Cache"?lines(v("db_accept")):[],bfd:bgp&&on("db_bfd"),pre:type==="Peering"&&on("db_pre"),ann:!cust&&on("db_ann"),key:bgp&&on("db_key"),on:on("db_on"),group:type==="Peering"?edit.group:""};
  }
  function sync(e){
    const id=e&&e.target.id;
    if(edit.kind==="customer"){ if(id==="db_asn"&&!edit.id) q("#db_tag").value=suggestTag(q("#db_asn").value.trim()); q("#dbPrev").textContent=customerPolicy(read()); }
    else{ const t=edit.type, bgp=t!=="Customer"||q("#db_bgp").value!=="No BGP"; q("[data-bgp]").style.display=bgp?"":"none";
      q("#dbNames").innerHTML=(t!=="Customer"?[...new Set(S.filter(s=>s.type===t).map(s=>s.name))]:bgp?C.filter(c=>c.active).map(c=>c.name):[...new Set(S.filter(s=>!s.bgp).map(s=>s.name))]).map(n=>`<option value="${E(n)}">`).join("");
      if(t==="Customer"&&bgp&&(id==="db_name"||id==="db_bgp")){ const c=C.find(x=>x.name===q("#db_name").value.trim().toUpperCase()); if(c&&c.asn) q("#db_asn").value=c.asn; }
      q("#dbPreset").textContent=bgp?PRESET[t]+(t==="Customer"?" · We send: "+(SEND_HELP[q("#db_send").value]||""):""):"No BGP: we announce the address as part of our own space. Turning it off shuts the port or VLAN."; q("#dbPrev").textContent=portConfig(read())||"The port is already set up in Core Config."; }
    const x=read(), bad=edit.kind==="customer"?customerProblems(x,C):sessionProblems(x,S,C), touched=edit.id||edit.dirty;
    q("#dbErr").innerHTML=touched?bad.map(b=>`<div style="color:var(--danger);font-size:13px">${E(b)}</div>`).join(""):""; q("#dbSave").disabled=bad.length>0; return x;
  }
  async function save(){
    const x=read(), cust=edit.kind==="customer", list=cust?LISTS.customers:LISTS.sessions, b=q("#dbSave"), old=edit.base;
    if(cust&&old&&old.name!==x.name&&S.some(s=>s.type==="Customer"&&s.name===old.name)){ alert(`${old.name} has connections. Keep its name, or remove those first.`); return; }
    if(!cust&&x.on&&!(old&&old.on)&&!confirm(`Turn on ${x.name} (${x.neighbor||portOf(x)})?\n\nIt goes live when the next change control is approved.`)) return;
    if(!cust&&x.ann&&!(old&&old.ann)&&!confirm(`Announce our routes to ${x.name} (${x.neighbor})?\n\nThey will send us traffic for our customers through ${x.router}. Do this only when that router can reach the customers. It takes effect when the next change control is approved.`)) return;
    b.disabled=true;
    try{ const f=cust?toC(x):toS(x);
      const added=["UseBGP","Vlan","Routed","Circuit","Multihop","MovingFrom"];
      await host.save(list,edit.id,f).catch(e=>{ if(cust||!added.some(k=>e.message.includes(k))) throw e;     // the list doesn't have the newer columns yet
        if(!x.bgp||added.slice(1).some(k=>f[k])) throw new Error("the DIA BGP Sessions list is missing the newer columns. An admin runs scripts/create_dia_bgp_lists.ps1 again to add them.");
        const g={...f}; added.forEach(k=>delete g[k]); return host.save(list,edit.id,g); });
      close(true); await load(); }catch(e){ alert("Not saved: "+e.message); b.disabled=false; }
  }
  async function remove(){
    const o=edit.base, cust=edit.kind==="customer"; if(!o) return;
    if(cust&&S.some(s=>s.type==="Customer"&&s.name===o.name)){ alert(`${o.name} still has connections. Remove those first.`); return; }
    if(!cust&&o.on){ alert("Turn it off and submit that first, then delete it."); return; }
    if(!cust&&C.some(c=>c.policies.some(p=>p.target===o.name))&&S.filter(s=>s.name===o.name).length===1){ alert(`Some customers have a policy for ${o.name}. Clear those on the Policy manipulation tab first.`); return; }
    if(!confirm(`Delete ${cust?o.name:o.name+" "+(o.neighbor||o.ourIp)}? It leaves the routers with the next change control.`)) return;
    try{ await host.remove(cust?LISTS.customers:LISTS.sessions,o.id); close(true); await load(); }catch(e){ alert("Not deleted: "+e.message); }
  }
  function close(force){ if(!force&&edit&&edit.dirty&&!confirm("Close without saving?")) return; edit=null; q("#dbOverlay").classList.remove("open"); }
  async function setPolicy(el){
    const c=C.find(x=>x.id===el.dataset.pc), t=el.dataset.pt, was=c.policies, a=el.value;
    if(a==="deny"&&!confirm(`Stop announcing ${c.name} to ${label(t).toLowerCase()}?\n\nIt takes effect when the next change control is approved.`)){ draw(); return; }
    c.policies=was.filter(p=>p.target!==t).concat(a?[{target:t,action:a}]:[]); el.disabled=true;
    try{ await host.save(LISTS.customers,c.id,{Policies:JSON.stringify(c.policies),LastEditor:host.who()}); c.mod=new Date().toISOString(); }catch(e){ c.policies=was; alert("Not saved: "+e.message); }
    draw();
  }
  async function push(mode){
    const p=pending(), who=host.who(), list=p.slice(0,12).map(x=>`• ${x.name}${x.neighbor?" "+x.neighbor:""}${x.by?" ("+x.by+")":""}`).join("\n");
    if(mode==="submit"&&!confirm(`Create a change control for the DIA routers?\n\n${p.length?`It includes everyone's changes since the last one:\n${list}${p.length>12?`\n…and ${p.length-12} more`:""}`:"It includes every customer and connection as listed here."}\n\nNothing reaches a router until someone approves it in CloudVision.`)) return;
    try{ await host.queue("dia bgp "+mode,"dia:"+mode+(who?":by="+who:"")); R.unshift({Title:new Date().toISOString(),Mode:"DIA BGP "+mode,Result:"Requested",RequestedBy:who,Detail:"Takes a few minutes. Press Refresh to see the result."}); view="runs"; host.route(view); show(root,view); }
    catch(e){ alert("Couldn't send the request: "+e.message); }
  }
  function build(){
    root.innerHTML=`<div class="toolbar" style="flex-wrap:wrap"><input id="dbSearch" style="flex:1 1 240px" type="search" placeholder="Search customer, provider, AS, address, circuit…"/>
      <div class="seg" id="dbSeg" style="flex:none;white-space:nowrap"><button data-view="customers">Customers</button><button data-view="sessions">Customer connections</button><button data-view="peers">Peers</button><button data-view="caches">Caches</button><button data-view="transit">Transit</button><button data-view="policy">Policy manipulation</button><button data-view="runs">Submissions</button></div>
      <button class="ghost" id="dbRefresh">Refresh</button><button class="ghost" id="dbNew" style="white-space:nowrap"></button>
      <button class="ghost" id="dbCheck" title="Build and check everything without touching CloudVision">Check</button><button class="primary" style="white-space:nowrap" id="dbSubmit" title="Build, check and create a change control; it waits for approval in CloudVision">Submit change control</button></div>
      <div class="health" id="dbHealth"></div><div class="seg" id="dbWhere" style="display:none;margin:0 16px 12px;white-space:nowrap"></div><div class="toolbar" id="dbPolBar" style="display:none"><span class="muted" style="font-size:12.5px;flex:1">How each customer's routes are announced. A single provider overrides "All transit" or "All peering".</span>
      <select id="dbTarget" style="padding:6px 9px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font-size:13px"></select></div><div id="dbBody" style="overflow:auto"></div>
      <div class="overlay" id="dbOverlay"><div class="modal"><h2 id="dbTitle"></h2><div class="body"><div id="dbForm"></div><div id="dbErr"></div></div>
      <div class="foot"><button class="ghost danger" id="dbDelete">Delete</button><div style="display:flex;gap:10px"><button class="ghost" id="dbClose">Cancel</button><button class="primary" id="dbSave">Save</button></div></div></div></div>
      <div class="overlay" id="dbView"><div class="modal"><h2 id="dbVTitle"></h2><div class="body" id="dbVBody"></div><div class="foot"><button class="ghost" id="dbVEdit">Edit</button><button class="primary" id="dbVClose">Close</button></div></div></div>`;
    q("#dbVClose").onclick=()=>q("#dbView").classList.remove("open"); q("#dbView").onmousedown=e=>{ if(e.target===e.currentTarget) e.currentTarget.classList.remove("open"); };
    q("#dbSeg").onclick=e=>{ const b=e.target.closest("button[data-view]"); if(b){ host.route(b.dataset.view); show(root,b.dataset.view); } };
    q("#dbWhere").onclick=e=>{ const b=e.target.closest("button[data-where]"); if(b){ where=b.dataset.where; draw(); } };
    q("#dbSearch").oninput=draw; q("#dbRefresh").onclick=load; q("#dbNew").onclick=()=>open(view==="customers"?"customer":"session",null);
    q("#dbCheck").onclick=()=>push("check"); q("#dbSubmit").onclick=()=>push("submit"); q("#dbTarget").onchange=draw;
    q("#dbBody").onclick=e=>{ const b=e.target.closest("[data-es],[data-ec],[data-vs],[data-vc]"); if(!b) return; if(b.dataset.vs) return viewSession(S.find(s=>s.id===b.dataset.vs)); if(b.dataset.vc) return viewCustomer(C.find(c=>c.id===b.dataset.vc)); b.dataset.es?open("session",S.find(s=>s.id===b.dataset.es)):open("customer",C.find(c=>c.id===b.dataset.ec)); };
    q("#dbBody").onchange=e=>{ if(e.target.dataset.pc) setPolicy(e.target); };
    const dirty=e=>{ if(edit){ edit.dirty=true; sync(e); } }; q("#dbForm").oninput=dirty; q("#dbForm").onchange=dirty;
    q("#dbForm").onclick=e=>{ const b=e.target.closest("[data-rx],[data-ra],[data-rp]"); if(!b) return; const v=b.dataset.ra||b.dataset.rp, box=v&&q("#db_r"+v);
      if(b.dataset.rx!==undefined) b.closest(".dbR").remove(); else if(b.dataset.ra){ box.insertAdjacentHTML("beforeend",rangeRow(+v,"")); box.lastElementChild.querySelector("input").focus(); }
      else{ const t=prompt(`Paste IPv${v} ranges, separated by commas or spaces. Add "le 24" after a range to accept longer ones.`); if(!t) return; (t.match(/[^\s,;]+\/\d+(?:\s+le\s+\d+)?/g)||[]).forEach(p=>box.insertAdjacentHTML("beforeend",rangeRow(+v,p.replace(/\s+/g," ")))); }
      edit.dirty=true; sync(); };
    q("#dbClose").onclick=()=>close(); q("#dbSave").onclick=save; q("#dbDelete").onclick=remove; q("#dbOverlay").onmousedown=e=>{ if(e.target===e.currentTarget) close(); };
  }
  function show(el,v){
    if(!root){ root=el; build(); }
    if(TABS[v]||["customers","policy","runs"].includes(v)) view=v;
    q("#dbPolBar").style.display=view==="policy"?"":"none";
    const keep=q("#dbTarget").value; q("#dbTarget").innerHTML=`<option value="">Add a single provider…</option>`+providers().map(n=>`<option${n===keep?" selected":""}>${E(n)}</option>`).join("");
    loaded?draw():load().then(()=>show(el));
  }
  return {start(h){ host=h; }, show, close:()=>{ q("#dbView").classList.remove("open"); close(); }, test:{portConfig,readConfig,live:l=>{ LIVE=l; },policyFrom,rangesOn,customerPolicy,toS,ipNum,net,prefixProblem,customerProblems,sessionProblems,suggestTag,fromC,fromS,routers:l=>{ ROUTERS=l; }}};
})();
if(typeof module!=="undefined") module.exports=DiaBgp;
