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
  const MOST=5, TIMES=[...Array(MOST+1).keys()];                       // how often we can prepend
  const ACTIONS=[...TIMES.slice(1).map(n=>"Prepend "+n),"Deny"];
  const ANN=["Nothing","Iris routes","Customer routes","Iris and customer routes"];
  const ANN_HELP={"Nothing":"receive only","Iris routes":"our own space only","Customer routes":"every customer's routes, not our own space","Iris and customer routes":"our own space and every customer's routes"};
  const STD={Customer:100,Cache:30,Peering:20,Transit:10}, PLURAL={Customer:"customers",Cache:"caches",Peering:"peering",Transit:"transit"};
  const BELOW={Customer:99,Cache:29,Peering:19,Transit:8};               // 9 is a default route from transit
  /* the public half of the key pair made by Core Config tools/setup_bgp_keys.sh. A password is encrypted here, before it is
     saved, and only the push to CloudVision can open it. Empty = not set up yet, and no password can be saved. */
  const SEAL_KEY="MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAqiNO2ADCNbiSTuDu1+UYM+ITKeRWTpjFvxKlfnmLJ50RZjSSP+j99sy5UncUaWPgwP9kJwfPcJYFnFnSBeNGEv3uvHmvAsrN+fwK7RGqo272JCe0PIk84gbTVE5WVIq/t/b5KGjT1ZbCu7F/n6so9UACu5dYsP+pEh9Ku+eNRiDzzaQh5dX0pUn6qyrSoEg4iSzEAScCPe2hqfP06Ovrv4By8j8m2ql65UPK9bU3vDHcEDeb5R/y/ZQJUxJS+TXU6r6zFOMOoLDGJ+2N+8DfZbB9a9RusZesdgtgHUBPvcN9M9fpqVMC9b3hoy8rUB9F0PAVJ9Z5x9VPYX1Fz579vRvR9PdFKsaZZ7Rz8CU+6+9Q7k8voetYpQVXMglokqOqUwAIA22vWqDE3pZ3QcIJ3RwToeEGtVcEP7BM40gsAcY8qdm3g2uB5LMJOIG/tLAhRq1YArHTqsNo30NpwLAGYYaC/stk+ySXRgBKr8ZBimI5/mIyumuihLu0UPy+mLHnAgMBAAE=";
  const PRESET={Transit:"Tagged transit",Peering:"Tagged peering · never accepts a customer: not their ranges, and not a route with a customer's AS in it",Cache:"Tagged cache · the same rules as a peer: never accepts a customer's ranges, or a route with a customer's AS in it",Customer:"Tagged customer + this customer's own community · accepts only its prefixes"};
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
    if(!(c.pref>=1&&c.pref<=400)) bad.push("Preference must be 1 to 400");
    [[4,c.v4],[6,c.v6]].forEach(([v,l])=>l.forEach(p=>{ const e=prefixProblem(p,v); if(e) bad.push(e); }));
    return bad;
  }
  const portOf=s=>s.iface+(s.vlan?"."+(s.subif||s.vlan):"");
  /* 300/300/3, or the line as it stands on a router: interval 300 min-rx 300 multiplier 3 */
  const timers=t=>{ const n=(String(t||"").match(/\d+/g)||[]).map(Number); return n.length===3?n.join("/"):String(t||"").trim(); };
  const timersBad=t=>{ if(!t) return false; const n=/^\d+\/\d+\/\d+$/.test(t)?t.split("/").map(Number):[]; return !(n.length===3&&n[0]>=50&&n[0]<=60000&&n[1]>=50&&n[1]<=60000&&n[2]>=3&&n[2]<=50); };
  /* what the shared inbound policy does (dia_bgp/render.py), shown next to the choice */
  const NEVER="Standard policy, always on: refuses private and reserved ranges, anything smaller than /24 (IPv6 /48) and our own space";
  const STANDARD={Peering:NEVER+". Also refuses every customer's ranges, and any route with a customer's AS in it.",Cache:NEVER+". Also refuses every customer's ranges, and any route with a customer's AS in it.",Transit:NEVER+". Customers' ranges are accepted here as the backup path."};
  const custRanges=c=>c.v4.concat(c.v6), sameList=(a,b)=>a.length===b.length&&[...a].sort().join()===[...b].sort().join();
  const KINDS={CUSTOMERS:"Every customer",CACHES:"Caches",PEERINGS:"Peering",TRANSIT:"Transit"};
  /* a community to hold back, as typed: a customer, a route type or a number. Returns how it is saved, or "" */
  function community(t){ t=String(t||"").trim(); const u=t.toUpperCase().replace(/^CUST_/,""), k=Object.keys(KINDS).find(x=>x===u||KINDS[x].toUpperCase()===u); if(k) return k;
    const c=C.find(x=>x.name===u||"11758:"+x.community===t); if(c) return "CUST_"+c.name; const m=/^(\d{1,5}):(\d{1,5})$/.exec(t); return m&&+m[1]<=65535&&+m[2]<=65535?t:""; }
  const blockLabel=b=>b.startsWith("CUST_")?b.slice(5):KINDS[b]||b;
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
    if(s.inner!==null&&!(s.inner>=1&&s.inner<=4094)) bad.push("Inner VLAN must be 1 to 4094"); if(s.subif!==null&&!(s.subif>=1&&s.subif<=4294967294)) bad.push("Subinterface must be 1 or higher");
    if((s.subif||s.inner)&&!s.vlan) bad.push("A subinterface needs a VLAN");
    const o=near.find(x=>portOf(x)===portOf(s)&&x.name!==s.name); if(o) bad.push(`${portOf(s)} already belongs to ${o.name}`);
    const w=s.vlan&&near.find(x=>portOf(x)!==portOf(s)&&x.vlan===s.vlan&&(x.inner||null)===(s.inner||null)); if(w) bad.push(`VLAN ${s.vlan}${s.inner?" inner "+s.inner:""} is already on ${portOf(w)} (${w.name})`);
    if(near.some(x=>!x.vlan!==!s.vlan)) bad.push("This port has VLANs on it and a connection without one. Use one or the other");
    const t=portTaken(s); if(t) bad.push(t);
    s.routed.forEach(x=>{ const w=wide(x); if(!w) bad.push(`"${x}" is not a range`); else if(a&&w.v!==a.v) bad.push(`"${x}" and their address are not the same IP version`); else if(notOurs(w,s.router)) bad.push(`"${x}" is not our space`); });
    if(s.routed.length&&!a) bad.push("Routed ranges need their address to send them to");
    return bad;
  }
  function sessionProblems(s,sessions,customers){
    if(!s.router&&s.from) return s.on?["Choose a router before you set it to no shut"]:[];      // still on a Juniper: nothing to check yet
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
    if(s.type==="Peering"||s.type==="Cache"){ const c=customers.find(x=>x.asn&&x.asn===s.asn); if(c) bad.push(`AS ${s.asn} is our customer ${c.name}: customers are never accepted over peering or a cache`); }
    if(s.type!=="Customer"){ if(!ANN.includes(s.ann)) bad.push("Choose what we announce"); if(s.pref!==null&&!(s.pref>=1&&s.pref<=400)) bad.push("Preference must be 1 to 400"); }
    if(!(s.pre>=0&&s.pre<=MOST)) bad.push(`Prepend must be 0 to ${MOST} times`);
    s.block.forEach(b=>{ if(!community(b)) bad.push(`Held back: "${blockLabel(b)}" is not a community we know`); }); if(s.block.length>60) bad.push("At most 60 communities can be held back on one connection");
    if(s.bfd&&timersBad(s.bfdT)) bad.push("BFD timers: interval / receive / multiplier, like 300/300/3");
    if(s.hops!==null&&!(s.hops>=2&&s.hops<=10)) bad.push("Multihop must be 2 to 10");
    if(!(s.max>0)&&!(s.group&&s.max===null)) bad.push("Needs a route limit");
    if(s.type==="Customer"){ const c=customers.find(x=>x.name===s.name);
      if(!c) bad.push("Choose a customer from the Customers tab"); else{ if(!c.active) bad.push(`${c.name} is "Community only": make it active first`);
        if(c.asn!==s.asn) bad.push(`${c.name} is AS ${c.asn}`); if(a&&s.on&&!(a.v===4?c.v4:c.v6).length) bad.push(`${c.name} has no IPv${a.v} prefixes, so nothing would be accepted`); }
      if(!SENDS.includes(s.send)) bad.push("Choose what we send"); }
    if(s.acceptOnly&&!s.accept.length) bad.push("List the ranges to accept, or choose everything the standard policy allows");
    if((s.type==="Cache"||s.type==="Peering")&&a) s.accept.forEach(p=>{ const e=prefixProblem(p,a.v); if(e) bad.push(e); });
    if(s.pw&&!/^[!-~]{1,80}$/.test(s.pw)) bad.push("BGP password: 1 to 80 characters, no spaces");
    if(s.key&&!s.pw&&s.sealed&&s.sealedFor&&s.sealedFor!==s.neighbor) bad.push("Their address changed: enter the BGP password again");
    if(s.key&&s.on&&!s.pw&&!s.sealed) bad.push("Enter the BGP password, or keep the BGP session shut");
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
  const fromS=f=>({id:String(f.id),mod:f.Modified,by:f.LastEditor||"",neighbor:/^no$/i.test(f.UseBGP||"")&&f.Title===f.OurIP?"":f.Title||"",bgp:!/^no$/i.test(f.UseBGP||""),vlan:num(f.Vlan),routed:lines(f.Routed),circuit:f.Circuit||"",hops:num(f.Multihop),subif:num(f.SubIf),inner:num(f.InnerVlan),portUp:!/^shut$/i.test(f.PortState||""),bfdT:timers(f.BFDTimers),sealed:String(f.BGPKey||"").replace(/<[^>]+>|\s+/g,""),pref:num(f.LocalPref),block:lines(f.HoldBack),from:f.MovingFrom||"",router:f.Router||"",type:f.PeerType||"",name:f.PeerName||"",asn:num(f.ASN),ourIp:f.OurIP||"",iface:f.Interface||"",send:/^partial and default$/i.test(f.Send||"")?"Small partial and default":f.Send||"",
    max:num(f.MaxRoutes),dflt:yes(f.AcceptDefault),accept:lines(f.AcceptPrefixes),bfd:yes(f.BFD),key:yes(f.NeedsKey),on:yes(f.Enabled),group:f.PeerGroup||"",pre:yes(f.Prepend)?1:num(f.Prepend)||0,ann:yes(f.Announce)?ANN[3]:!f.Announce||/^no$/i.test(f.Announce)?ANN[0]:f.Announce});
  const yn=b=>b?"Yes":"No";
  // a list row needs a title: without BGP and without their address, it is our address
  const toS=s=>({Title:s.neighbor||s.ourIp,UseBGP:yn(s.bgp),Vlan:s.vlan?String(s.vlan):"",Routed:s.routed.join("\n"),Circuit:s.circuit,Multihop:s.hops?String(s.hops):"",MovingFrom:s.from,Router:s.router,PeerType:s.type,PeerName:s.name,ASN:String(s.asn||""),OurIP:s.ourIp,Interface:s.iface,Send:s.type==="Customer"&&s.bgp?s.send:"",MaxRoutes:s.max,AcceptDefault:yn(s.dflt),AcceptPrefixes:s.accept.join("\n"),
    BFD:yn(s.bfd),NeedsKey:yn(s.key),Enabled:yn(s.on),PeerGroup:s.group,Prepend:String(s.pre),Announce:s.ann,SubIf:s.vlan&&s.subif?String(s.subif):"",InnerVlan:s.inner?String(s.inner):"",PortState:s.portUp?"No shut":"Shut",BFDTimers:s.bfd?s.bfdT:"",BGPKey:s.key?s.sealed:"",LocalPref:s.pref?String(s.pref):"",HoldBack:s.block.join("\n"),LastEditor:host.who()});
  /* columns added to the list after it was made, with the value that means "not used": a list without them still takes a plain row */
  const NEWER={UseBGP:"Yes",Vlan:"",Routed:"",Circuit:"",Multihop:"",MovingFrom:"",SubIf:"",InnerVlan:"",PortState:"No shut",BFDTimers:"",BGPKey:"",LocalPref:"",HoldBack:""};
  const saveRow=(id,x)=>{ const f=toS(x); return host.save(LISTS.sessions,id,f).catch(e=>{ if(!Object.keys(NEWER).some(k=>e.message.includes(k))) throw e;
    const used=Object.keys(NEWER).filter(k=>f[k]!==NEWER[k]); if(used.some(k=>["SubIf","InnerVlan","PortState","BFDTimers","BGPKey","LocalPref","HoldBack"].includes(k))||x.bgp===false||used.some(k=>e.message.includes(k))) throw new Error("the DIA BGP Sessions list is missing the newer columns. An admin runs scripts/create_dia_bgp_lists.ps1 again to add them.");
    const g={...f}; Object.keys(NEWER).filter(k=>f[k]===NEWER[k]).forEach(k=>delete g[k]); return host.save(LISTS.sessions,id,g); }); };
  async function seal(neighbor,pw){
    const der=Uint8Array.from(atob(SEALING.replace(/-----[^-]+-----|\s/g,"")),c=>c.charCodeAt(0)), k=await crypto.subtle.importKey("spki",der,{name:"RSA-OAEP",hash:"SHA-256"},false,["encrypt"]);
    return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.encrypt({name:"RSA-OAEP"},k,new TextEncoder().encode(JSON.stringify({n:neighbor,k:pw}))))));
  }
  let SEALING=SEAL_KEY;
  async function load(){
    loaded=true; root.querySelector("#dbBody").innerHTML=`<div class="muted" style="padding:24px;text-align:center">Loading…</div>`; missing="";
    try{ const [c,s,d]=await Promise.all([host.items(LISTS.customers),host.items(LISTS.sessions),host.items(LISTS.devices)]);
      ROUTERS=d.filter(x=>x.Core==="DIA"&&/-R-/.test(x.Title||"")&&x.Status!=="Retired").map(x=>x.Title).sort();
      C=c.map(fromC).sort((a,b)=>a.name.localeCompare(b.name)); S=s.map(fromS).sort((a,b)=>(TYPES.indexOf(a.type)-TYPES.indexOf(b.type))||a.name.localeCompare(b.name)||a.neighbor.localeCompare(b.neighbor)); }
    catch(e){ missing=/List not found/.test(e.message)?"The DIA BGP lists aren't in SharePoint yet. An admin runs scripts/create_dia_bgp_lists.ps1 once.":"Couldn't load: "+e.message; C=[]; S=[]; }
    if(!missing) try{ await loadLive(); }catch(e){ liveNote="Couldn't read the saved router configs"; }
    try{ const all=await host.items(LISTS.runs), w=all.find(r=>r.Mode==="DIA BGP waiting"); SNAP=w?JSON.parse(w.Detail):null; if(SNAP) SNAP.at=w.Title;
      R=all.filter(r=>/^DIA BGP (check|submit)/.test(r.Mode||"")).sort((a,b)=>String(b.Title).localeCompare(String(a.Title))); }catch(e){ R=[]; SNAP=null; }
    draw();
  }
  const placed=()=>S.filter(s=>s.router||!s.from), waiting=()=>S.filter(s=>!s.router&&s.from);       // on Arista, still on a Juniper
  /* What differs from Core Config. SNAP is the server's last comparison: "live" has the edit time of every row that matched, so a
     row edited since is waiting too. null = never compared. Keys: c<id> customer, s<id> connection, x… gone from the lists. */
  let SNAP=null;
  function changes(){
    if(!SNAP) return null;
    const same=(a,b)=>!!a&&!!b&&Date.parse(a)===Date.parse(b), known=SNAP.waiting||[], live=SNAP.live||{};
    const out=C.map(x=>["c"+x.id,x,"Customer"]).concat(placed().map(x=>["s"+x.id,x,x.type==="Customer"?"Customer connection":x.type])).filter(([k,x])=>!same(live[k],x.mod)).map(([key,x,what])=>{
      const w=known.find(k=>k.key===key), bad=what==="Customer"?customerProblems(x,C):sessionProblems(x,S,C);
      return {key,what,kind:w?w.kind:live[key]===undefined?"new":"changed",name:x.name,at:x.neighbor||x.ourIp||"",router:x.router||"",text:w&&same(w.mod,x.mod)?w.text:live[key]===undefined&&(!w||w.kind==="new")?"":"Edited since the last comparison",by:x.by,mod:x.mod,bad,customer:x.type==="Customer"?x.name:""}; });
    return out.concat(known.filter(w=>w.key[0]==="x").map(w=>({key:w.key,what:"",kind:"removed",name:w.name,at:"",router:w.router,text:"",by:"",mod:"",bad:[],customer:""})));
  }
  const goneSince=()=>{ if(!SNAP) return 0; const have=new Set(C.map(x=>"c"+x.id).concat(placed().map(x=>"s"+x.id))); return Object.keys(SNAP.live||{}).filter(k=>!have.has(k)).length; };

  /* ---- what the routers have now, read from the latest saved configs ---- */
  let LIVE={}, liveNote="";
  const short=i=>i.replace("Port-Channel","Po").replace("Ethernet","Et");
  function readConfig(text){
    const ports=[], members={}, nbr={}, used={}, t="\n"+String(text||"").replace(/\r/g,"");
    for(const m of t.matchAll(/\ninterface (\S+)((?:\n   .*)*)/g)){
      const g=/\n   channel-group (\d+) /.exec(m[2]); if(g) (members["Port-Channel"+g[1]]=members["Port-Channel"+g[1]]||[]).push(m[1]);
      used[m[1]]={desc:((/\n   description (.*)/.exec(m[2])||[])[1]||"").replace(/^"|"$/g,""),lag:g?"Port-Channel"+g[1]:"",on:/\n   no shutdown(?=\n|$)/.test(m[2])||(!/\n   shutdown(?=\n|$)/.test(m[2])&&!m[1].startsWith("Ethernet"))};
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
  function portTaken(s){ const u=((LIVE[s.router]||{}).used||{})[s.iface]; if(!u||!u.lag&&(!u.desc||/^(CUSTOMER|TRANSIT|PEERING|CACHE): /.test(u.desc))) return ""; return `${s.iface} is already in use on that router${u.desc?": "+u.desc.replace(/"/g,""):" in "+u.lag}`; }
  /* every port a person can pick on a router: link state from the inventory, description and shut / no shut from the saved config */
  const PORTS={};
  function portList(r,cur){
    const inv=PORTS[r]||[], used=(LIVE[r]||{}).used||{}, names=[...new Set(inv.map(p=>p.name).concat(Object.keys(used)))].filter(n=>/^(Ethernet[\d/]+|Port-Channel\d+)$/.test(n)).sort((a,b)=>a.localeCompare(b,undefined,{numeric:true}));
    const out={free:[],ours:[],lag:[],busy:[]};
    names.forEach(n=>{ const i=inv.find(p=>p.name===n)||{}, u=used[n]||{desc:"",lag:"",on:false}; if(i.link==="Unused lane"&&n!==cur&&!u.desc) return;
      const mine=S.filter(s=>s.router===r&&s.iface===n&&s.ourIp), taken=portTaken({router:r,iface:n}), desc=u.desc||i.desc||"", po=n.startsWith("Port-Channel");
      const t=[n,i.link||(po?"":"state unknown"),n in used?(u.on?"no shut":"shut"):"",u.lag?"in "+u.lag:"",desc||(mine.length?mine.map(s=>s.name).filter((x,j,a)=>a.indexOf(x)===j).join(", "):po?"":"no description")].filter(Boolean).join(" · ");
      (po?out.lag:mine.length?out.ours:taken?out.busy:out.free).push([n,t]); });
    return out;
  }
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
    if(!s.ourIp) return ""; const n=net(s.ourIp), v6=n&&n.v===6, up=s.bgp?s.portUp:s.on, ip=v6?"ipv6":"ip";
    const out=[`interface ${portOf(s)||"?"}\n   description ${s.type.toUpperCase()}: ${s.name}${s.circuit?" - "+s.circuit:""}\n   ${up?"no shutdown":"shutdown"}${s.vlan?`\n   encapsulation dot1q vlan ${s.vlan}${s.inner?" inner "+s.inner:""}`:"\n   no switchport"}\n   vrf INTERNET${v6?"\n   ipv6 enable":""}\n   ${ip} address ${s.ourIp}`];
    if(s.bgp||up) s.routed.forEach(r=>out.push(`${ip} route vrf INTERNET ${r} ${s.neighbor} name ${s.name}`));
    return out.join("\n!\n");
  }
  /* the neighbor's own lines, for the preview. The saved config holds KEY-<neighbor>; the password goes in on the way to CloudVision */
  function neighborConfig(s){
    if(!s.bgp||!s.neighbor) return ""; const L=[`remote-as ${s.asn||"?"}`]; if(!s.on) L.push("shutdown"); if(s.hops) L.push("ebgp-multihop "+s.hops);
    if(s.bfd){ L.push("bfd"); const t=(s.bfdT||"").split("/"); if(t.length===3) L.push(`bfd interval ${t[0]} min-rx ${t[1]} multiplier ${t[2]}`); }
    if(s.key) L.push("password 7 (encrypted)"); if(s.max) L.push("maximum-routes "+s.max);
    return "router bgp\n   vrf INTERNET\n"+L.map(x=>`      neighbor ${s.neighbor} ${x}`).join("\n");
  }

  /* ---- drawing ---- */
  const E=s=>host.esc(s), q=s=>root.querySelector(s);
  const empty=(n,t)=>`<tr><td colspan="${n}" class="muted" style="padding:24px;text-align:center">${E(t)}</td></tr>`;
  const chip=(l,n,c)=>`<span class="chip ${c||""}"><span>${E(l)}</span><span class="n">${n}</span></span>`;
  const providers=()=>[...new Set(S.filter(s=>s.type!=="Customer"&&s.router).map(s=>s.name))];
  const SEL='style="padding:6px 9px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font-size:13px"';
  const opts=(list,v)=>list.map(o=>{ const [k,t]=Array.isArray(o)?o:[o,o]; return `<option value="${E(k)}"${String(k)===String(v)?" selected":""}>${E(t)}</option>`; }).join("");
  const TIMES_OPT=TIMES.map(n=>[n,n?n+"×":"No prepend"]);
  /* preference: normal, just above or just below any other kind of route, or any number */
  function prefs(type){ return [["","Normal ("+STD[type]+")"]].concat(...["Customer","Cache","Peering","Transit"].filter(t=>t!==type).map(t=>[[STD[t]+1,`Higher than ${PLURAL[t]} (${STD[t]+1})`],[BELOW[t],`Lower than ${PLURAL[t]} (${BELOW[t]})`]]),[["other","Type a number…"]]); }
  const prefPick=(type,v)=>v===null||v===STD[type]?"":prefs(type).some(([k])=>String(k)===String(v))?String(v):"other";
  function prefNote(type,v){ if(v===null||!v) return ""; if(type!=="Customer") return v>=100?"At 100 or more this is chosen ahead of a customer's own routes.":"";
    return v<=30?"At 30 or less, a route to this customer through a cache, a peer or transit can win. Then we stop announcing the customer.":""; }
  const upDown=on=>`<span class="pill ${on?"Deployed":"Pending"}">${on?"no shut":"shut"}</span>`;
  function draw(){
    root.querySelectorAll("#dbSeg button").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
    const type=TABS[view], n=waiting().length; if(!n) where="arista";
    q("#dbNew").style.display=type||view==="customers"?"":"none"; q("#dbNew").textContent=view==="customers"?"+ New BGP customer":"+ New "+(NOUN[type]||"");
    const here=S.filter(s=>s.type===type), left=here.filter(s=>!s.router&&s.from).length; q("#dbWhere").style.display=type&&left?"":"none";
    q("#dbWhere").innerHTML=[["arista",`On Arista (${here.length-left})`],["juniper",`Still on a Juniper (${left})`]].map(([k,t])=>`<button data-where="${k}" class="${where===k?"active":""}">${t}</button>`).join("");
    const bad=C.reduce((n,c)=>n+(customerProblems(c,C).length?1:0),0)+S.reduce((n,s)=>n+(sessionProblems(s,S,C).length?1:0),0), p=changes();
    q("#dbHealth").innerHTML=missing?`<span class="chip warn"><span>${E(missing)}</span></span>`:chip("BGP customers",C.length)+chip("Connections on Arista",placed().length)+chip("No shut",S.filter(s=>s.on).length,"ok")+(n?chip("Still on the Junipers",n):"")+(bad?chip("Need fixing",bad,"warn"):"")+(p&&p.length?chip("Waiting to be sent",p.length,"pend"):"")+(liveNote?`<span class="muted" style="font-size:12px;align-self:center">${E(liveNote)}</span>`:"");
    q("#dbSubmit").disabled=!!missing; q("#dbSubmit").textContent="Review changes"+(p?` (${p.length})`:"");
    const t=(q("#dbSearch").value||"").trim().toLowerCase(), hit=(...x)=>!t||x.join(" ").toLowerCase().includes(t);
    (TABS[view]?drawSessions:{customers:drawCustomers,policy:polBy==="customer"?drawPolicy:drawPolicyBy,communities:drawCommunities,runs:drawRuns}[view])(hit);
  }
  const issue=l=>l.length?`<span class="pill Failed" title="${E(l.join("\n"))}">Fix: ${E(l[0])}</span>`:"";
  function onRouter(s){ const l=LIVE[s.router]; if(!l) return "—"; const state=upDown;
    if(!s.bgp){ const n=net(s.ourIp), p=n&&l.ports.find(p=>p.n.v===n.v&&p.n.ip===n.ip&&p.n.len===n.len); return p?`${E(short(p.name))} ${state(p.on)}`:`<span class="muted">Not yet</span>`; }
    const x=l.nbr[s.neighbor]; if(!x) return `<span class="muted">Not yet</span>`;
    return `${E(x.port?short(x.port)+(x.members.length?` (${x.members.map(short).join(", ")})`:""):"no matching port")} ${state(x.on)}`; }
  function drawSessions(hit){
    const type=TABS[view], cust=type==="Customer", old=where==="juniper", rows=S.filter(s=>s.type===type&&(!s.router&&!!s.from)===old&&hit(s.name,s.neighbor,s.router,s.asn,s.iface,s.vlan,s.ourIp,s.circuit,s.from,s.routed.join(" ")));
    const cols=[cust?"Customer":"Name",cust?"Circuit":"",cust?"BGP":"AS",old?"Now on":"Router and port","Our address","Their address",cust?"Routed to them":"",cust?"":"Preference","We send",old?"":"Route limit",old?"":"State",old?"":"On the router",""];
    const keep=cols.map((c,i)=>c||i===cols.length-1), row=c=>`<tr>${c.filter((x,i)=>keep[i]).join("")}</tr>`;
    q("#dbBody").innerHTML=`<table><thead>${row(cols.map(c=>`<th>${E(c)}</th>`))}</thead><tbody>`+(rows.length?rows.map(s=>row([
      `<td><b>${E(s.name)}</b></td>`,`<td>${E(s.circuit)}</td>`,`<td>${s.bgp?E(cust?"AS "+(s.asn||"?"):s.asn):'<span class="muted">No BGP</span>'}</td>`,
      `<td>${old?E(s.from):E(s.router)+"<br>"+(s.iface?E(portOf(s)):'<span class="muted">already set up</span>')}</td>`,`<td>${E(s.ourIp)||"—"}${old&&s.vlan?`<br><span class="muted">VLAN ${E(s.vlan)}</span>`:""}</td>`,`<td>${E(s.neighbor)||"—"}</td>`,`<td>${s.routed.map(E).join("<br>")||"—"}</td>`,`<td>${E(s.pref||STD[type])}${s.accept.length?`<br><span class="muted">${s.accept.length} listed range${s.accept.length>1?"s":""} only</span>`:""}</td>`,
      `<td>${!s.bgp?"—":(cust?E(s.send)||'<span class="muted">choose</span>':s.ann===ANN[0]?'<span class="muted">Nothing (receive only)</span>':E(s.ann))+(s.pre?`<br><span class="muted">prepend ${s.pre}×</span>`:"")+(s.block.length?`<br><span class="muted" title="${E(s.block.map(blockLabel).join(", "))}">${s.block.length} held back</span>`:"")}</td>`,`<td>${!s.bgp?"—":s.max===null?"group":E(s.max)}</td>`,
      `<td style="white-space:nowrap">${s.bgp?`BGP ${upDown(s.on)}`+(s.ourIp&&!s.portUp?`<br>Port ${upDown(false)}`:""):`Port ${upDown(s.on)}`} ${s.key&&!s.sealed?'<span class="muted">needs password</span>':""} ${issue(sessionProblems(s,S,C))}</td>`,`<td>${onRouter(s)}</td>`,
      `<td style="white-space:nowrap">${old?`<button class="ghost" data-es="${E(s.id)}">Move to Arista</button>`:`<button class="ghost" data-vs="${E(s.id)}">${s.bgp?"Policy":"Config"}</button> <button class="ghost" data-es="${E(s.id)}">Edit</button>`}</td>`])).join(""):empty(cols.length,old?"Nothing left to move here.":`No ${NOUN[type]}s match.`))+`</tbody></table>`;
  }
  function drawCustomers(hit){
    const rows=C.filter(c=>hit(c.name,c.asn,c.community,c.v4.join(" "),c.v6.join(" ")));
    q("#dbBody").innerHTML=`<table><thead><tr><th>Customer</th><th>AS</th><th>Own community</th><th>Every customer</th><th>Preference</th><th>IPv4</th><th>IPv6</th><th>Connections</th><th>On Arista</th><th>Policy changes</th><th>Notes</th><th></th></tr></thead><tbody>`
      +(rows.length?rows.map(c=>`<tr><td><b>${E(c.name)}</b> ${c.active?"":'<span class="muted">community only</span>'}</td><td>${E(c.asn||"")}</td><td>11758:${E(c.community)}</td><td class="muted">65000:4000</td><td>${E(c.pref)}</td><td>${c.v4.length}</td><td>${c.v6.length}</td>
      <td>${(l=>placed().filter(x=>l.includes(x)).length+(waiting().some(x=>l.includes(x))?`<br><span class="muted">${waiting().filter(x=>l.includes(x)).length} on Juniper</span>`:""))(S.filter(s=>s.type==="Customer"&&s.name===c.name))}</td><td>${customerLive(c.name).map(x=>E(place(x.r,x))+(x.on?"":' <span class="muted">off</span>')).filter((x,i,a)=>a.indexOf(x)===i).join("<br>")||'<span class="muted">Not yet</span>'}</td><td>${c.policies.map(p=>E(label(p.target)+": "+p.action)).join("<br>")||"—"}</td><td class="notes">${E(c.notes)} ${issue(customerProblems(c,C))}</td><td style="white-space:nowrap"><button class="ghost" data-vc="${E(c.id)}">Policy</button> <button class="ghost" data-ec="${E(c.id)}">Edit</button></td></tr>`).join(""):empty(12,"No customers match."))+`</tbody></table>`;
  }
  const GROUPS={transit:"All transit",peering:"All peering",cache:"All caches"}, label=t=>GROUPS[t]||t; let polBy="customer";
  function drawPolicy(hit){
    const used=[...new Set(C.flatMap(c=>c.policies.map(p=>p.target)))].filter(t=>!GROUPS[t]), extra=q("#dbTarget").value;
    const cols=Object.keys(GROUPS).concat([...new Set(used.concat(extra?[extra]:[]))]), rows=C.filter(c=>hit(c.name,c.community));
    const cell=(c,t)=>{ const p=c.policies.find(x=>x.target===t), cur=p?p.action:"", spec=!GROUPS[t], held=S.filter(s=>s.router&&s.type!=="Customer"&&(s.name===t||s.type.toLowerCase()===t)&&s.block.includes("CUST_"+c.name)).length;
      return `<td><select ${SEL} aria-label="${E(c.name+" to "+label(t))}" data-pc="${E(c.id)}" data-pt="${E(t)}"><option value="">${spec?"Same as the group":"Announce"}</option>${ACTIONS.map(a=>`<option value="${a.toLowerCase()}"${cur===a.toLowerCase()?" selected":""}>${a==="Deny"?"Don't announce":a+"×"}</option>`).join("")}</select>${held?`<br><span class="muted" style="font-size:12px">held back on ${held} connection${held>1?"s":""}</span>`:""}</td>`; };
    q("#dbBody").innerHTML=`<table><thead><tr><th>Customer</th><th>Community</th><th>Preference</th>${cols.map(t=>`<th>${E(label(t))}</th>`).join("")}</tr></thead><tbody>`
      +(rows.length?rows.map(c=>`<tr><td><b>${E(c.name)}</b></td><td>11758:${E(c.community)}</td><td>${prefSelect("Customer",c.pref,`data-cp="${E(c.id)}"`)}</td>${cols.map(t=>cell(c,t)).join("")}</tr>`).join(""):empty(3+cols.length,"No customers match."))+`</tbody></table>`;
  }
  const prefSelect=(type,v,attr)=>{ const k=prefPick(type,v); return `<select ${SEL} aria-label="Preference" ${attr}>${opts(prefs(type).map(([x,t])=>[x,x==="other"&&k==="other"?`Set to ${v}`:t]),k)}${k==="other"?'<option value="new">Type a number…</option>':""}</select>`; };
  const accepts=s=>{ const n=k=>`${k} range${k===1?"":"s"}`; if(s.type!=="Customer") return s.accept.length?n(s.accept.length)+" only":"Standard"; const c=C.find(x=>x.name===s.name); return c?n(custRanges(c).length):"no customer"; };
  /* the same settings as the forms, for every BGP connection on a router, in one table */
  function drawPolicyBy(hit){
    const rows=S.filter(s=>s.bgp&&s.router&&hit(s.name,s.neighbor,s.router,s.type,s.asn,s.block.map(blockLabel).join(" ")));
    q("#dbBody").innerHTML=`<table><thead><tr><th>Connection</th><th>Router</th><th>BGP session</th><th>We announce</th><th>Prepend</th><th>Preference</th><th>We accept</th><th>Held back</th><th></th></tr></thead><tbody>`
      +(rows.length?rows.map(s=>{ const cust=s.type==="Customer", at=(k,l)=>`${SEL} aria-label="${E(l+" of "+s.name)}" data-ps="${E(s.id)}" data-k="${k}"`;
        return `<tr><td><b>${E(s.name)}</b><br><span class="muted">${E(cust?"Customer":NOUN[s.type][0].toUpperCase()+NOUN[s.type].slice(1).replace(" connection",""))} · ${E(s.neighbor)}</span></td><td>${E(s.router)}</td>
        <td><select ${at("on","BGP session")}>${opts([["1","no shut"],["","shut"]],s.on?"1":"")}</select></td><td><select ${at(cust?"send":"ann","Announcement")}>${opts(cust?SENDS:ANN,cust?s.send:s.ann)}</select></td>
        <td><select ${at("pre","Prepend")}>${opts(TIMES_OPT,s.pre)}</select></td><td>${cust?`<span class="muted">set on the customer</span>`:prefSelect(s.type,s.pref,`data-ps="${E(s.id)}" data-k="pref"`)}</td>
        <td><button class="ghost" data-es="${E(s.id)}" data-at="accept">${E(accepts(s))}</button></td><td>${s.block.map(b=>E(blockLabel(b))).join("<br>")||"—"}</td><td style="white-space:nowrap">${issue(sessionProblems(s,S,C))} <button class="ghost" data-es="${E(s.id)}" data-at="hold">Hold back…</button></td></tr>`; }).join(""):empty(9,"No connections match."))+`</tbody></table>`;
  }
  /* every community we use, and what it does. The router side is dia_bgp/render.py and internet_policy.yml in Core Config. */
  const SHEET=[
    ["What a customer can send us",[["11758:150","Raises this route to preference 150, ahead of every other customer route"],["11758:50","Lowers it to 50: below normal customer routes, still above caches and peering"],["11758:12","Lowers it to 12: below caches and peering, above transit"],["11758:5","Lowers it to 5: below transit, the last resort"],["11758:666","Blackhole: we drop all traffic to that address. Any size down to one address, inside the customer's own ranges only"]],"If a customer sends more than one, the lowest preference wins. These four numbers win over the preference set on the customer."],
    ["What we put on every route",[["65000:1000","Learned from transit. Normal preference 10"],["65000:2000","Learned from a cache. Normal preference 30"],["65000:3000","Learned from a peer. Normal preference 20"],["65000:4000","Every customer's route: the general rules for customers match this one. Normal preference 100"],["65000:64496","Our own space"],["65000:666","A blackholed route inside our network. Never announced to anyone"]],"A customer can't send these: a route that carries one is refused."],
    ["Older numbers from the Junipers",[["11758:51001","Transit"],["11758:51002","Peering"],["11758:51003","Customers"],["11758:51004","Our own space"]],"Not used on Arista. A customer route that carries one is refused, as on the Junipers."],
    ["No longer used",[["11758:270","Replaced by 11758:5, 11758:12 and 11758:50"],["11758:280","Replaced by 11758:5, 11758:12 and 11758:50"],["11758:290","Replaced by 11758:5, 11758:12 and 11758:50"]],"The Arista routers ignore these three. A customer who still sends one gets the normal preference."]];
  function drawCommunities(hit){
    const box=(title,rows,note,head)=>{ const l=rows.filter(x=>hit(title,...x)); return l.length?`<h3 style="font-size:14px;margin:18px 16px 4px">${E(title)}</h3>${note?`<div class="muted" style="font-size:12.5px;margin:0 16px 6px">${E(note)}</div>`:""}<table><thead><tr>${(head||["Community","What it does"]).map(h=>`<th>${E(h)}</th>`).join("")}</tr></thead><tbody>${l.map(x=>`<tr>${x.map((y,i)=>`<td${i?"":' style="white-space:nowrap;font-family:ui-monospace,monospace"'}>${E(y)}</td>`).join("")}</tr>`).join("")}</tbody></table>`:""; };
    const doing=c=>c.policies.map(p=>`${label(p.target)}: ${p.action==="deny"?"not announced":p.action+"×"}`).concat(S.filter(s=>s.router&&s.block.includes("CUST_"+c.name)).map(s=>`held back from ${s.name}`)).filter((x,i,a)=>a.indexOf(x)===i).join("; ")||"Announced normally";
    const typed=[...new Set(S.flatMap(s=>s.block.filter(b=>b.includes(":"))))];
    q("#dbBody").innerHTML=(SHEET.map(([t,l,n])=>box(t,l,n)).slice(0,2).join("")
      +box("Each customer's own community",C.map(c=>["11758:"+c.community,c.name,c.asn?"AS "+c.asn:"",doing(c)]),"On every route of that customer, next to 65000:4000. Exceptions for one customer match this one. Change them on Policy manipulation.",["Community","Customer","AS","What we do with it now"])
      +(typed.length?box("Numbers held back on a connection",typed.map(b=>[b,"Not announced to "+S.filter(s=>s.block.includes(b)).map(s=>s.name).filter((x,i,a)=>a.indexOf(x)===i).join(", ")])):"")
      +SHEET.map(([t,l,n])=>box(t,l,n)).slice(2).join("")
      +box("Which route wins",[["150","Customer route raised with 11758:150"],["100","Customer"],["50","Customer route lowered with 11758:50"],["30","Cache"],["20","Peering"],["12","Customer route lowered with 11758:12"],["10","Transit (9 for a default route)"],["5","Customer route lowered with 11758:5"]],"The highest preference wins. A connection or a customer can have its own number.",["Preference","Route"]))||`<div class="muted" style="padding:24px;text-align:center">No communities match.</div>`;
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
  const area=(id,v,ph,rows)=>`<textarea id="${id}" rows="${rows||6}" placeholder="${E(ph)}" style="padding:9px 11px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font:13px ui-monospace,monospace">${E(v.join("\n"))}</textarea>`;
  const rangeRow=(v,p)=>{ const m=/^(\S*?)(?:\/(\d+))?(?: le (\d+))?$/.exec(p||"")||["",p,"",""], base=m[2]?`${m[1]}/${m[2]}`:m[1];
    return `<div class="dbR" style="display:flex;gap:8px;align-items:center;margin:0 0 6px"><input class="dbP" aria-label="IPv${v} range" value="${E(base)}" placeholder="${v===4?"203.0.113.0/24":"2001:db8::/32"}" style="flex:1 1 200px;font-family:ui-monospace,monospace"/><span class="muted" style="font-size:12.5px;white-space:nowrap">down to /</span><input class="dbL" aria-label="Longest prefix accepted" value="${E(m[3]||"")}" placeholder="same" inputmode="numeric" style="width:70px;flex:none"/><button type="button" class="ghost" data-rx title="Remove this range">Remove</button></div>`; };
  const ranges=(v,list)=>`<div class="field" style="grid-column:1/-1"><label>IPv${v} ranges we accept</label><div id="db_r${v}">${list.map(p=>rangeRow(v,p)).join("")}</div><div><button type="button" class="ghost" data-ra="${v}">+ Add IPv${v} range</button> <button type="button" class="ghost" data-rp="${v}">Paste a list</button></div></div>`;
  const readRanges=v=>[...root.querySelectorAll(`#db_r${v} .dbR`)].map(r=>{ const p=r.querySelector(".dbP").value.trim().toLowerCase(), l=r.querySelector(".dbL").value.trim().replace(/^\//,""); return p?p+(l&&l!==p.split("/")[1]?" le "+l:""):""; }).filter(Boolean);
  const GRID=`style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:0 16px"`;
  const box=(id,l,v)=>`<label style="display:flex;gap:8px;align-items:center;font-size:13px;margin:4px 0"><input type="checkbox" id="${id}"${v?" checked":""}/> ${l}</label>`;
  const pick=(id,o,v)=>`<select id="${id}">${opts(o,v)}</select>`;
  const TAGS=[["none","Whole port, no VLAN"],["one","Subinterface, one VLAN tag"],["two","Subinterface, two VLAN tags (outer and inner)"]];
  const prefFields=(type,v)=>fld("db_prefm","Preference for their routes",pick("db_prefm",prefs(type),prefPick(type,v)))+`<div class="field" id="db_prefBox"><label for="db_pref">Preference number</label>${inp("db_pref",v,"1 to 400")}</div>`;
  const holdRow=b=>`<span class="chip" data-hold="${E(b)}" style="cursor:default"><span>${E(blockLabel(b))}</span><button type="button" class="ghost" data-hx title="Announce it again" aria-label="Remove ${E(blockLabel(b))}" style="padding:0 6px">×</button></span>`;
  /* the port list of a router: free ports first, the ones used by something else can't be picked */
  function fillPorts(cur){
    const r=q("#db_router").value, el=q("#db_if"); if(!el) return; const l=portList(r,cur), all=Object.values(l).flat(), known=all.some(([n])=>n===cur);
    const grp=(t,list,off)=>list.length?`<optgroup label="${E(t)}">${list.map(([n,x])=>`<option value="${E(n)}"${n===cur?" selected":""}${off&&n!==cur?" disabled":""}>${E(x)}</option>`).join("")}</optgroup>`:"";
    el.innerHTML=`<option value="">${!r?"Choose a router first":all.length?"Choose a port…":"No port list for this router yet"}</option>`+(cur&&!known?`<option selected>${E(cur)}</option>`:"")+grp("Free",l.free)+grp("Has our connections (add a subinterface)",l.ours)+grp("Port channels, already set up",l.lag)+grp("Used by something else",l.busy,true);
    if(r&&!PORTS[r]&&host.ports) host.ports(r).then(x=>{ PORTS[r]=x||[]; if(edit&&q("#db_router")&&q("#db_router").value===r){ fillPorts(q("#db_if").value||cur); sync(); } },()=>{ PORTS[r]=[]; });
  }
  function open(kind,row,at){
    edit={kind,id:row?row.id:null,base:row||null,dirty:false};
    q("#dbDelete").style.display=row?"":"none";
    if(kind==="customer"){ const c=row||{name:"",asn:null,community:null,active:true,pref:100,v4:[],v6:[],policies:[],notes:""};
      q("#dbTitle").textContent=row?c.name:"New customer";
      q("#dbForm").innerHTML=`<div ${GRID}>`+fld("db_name","Name",inp("db_name",c.name,"EXAMPLE_ELECTRIC"))+fld("db_asn","AS number",inp("db_asn",c.asn))+fld("db_tag","Own community (11758:…)",inp("db_tag",c.community))
        +fld("db_status","Status",sel("db_status",["Active","Community only"],c.active?"Active":"Community only"))+prefFields("Customer",c.pref)
        +ranges(4,c.v4)+ranges(6,c.v6)+fld("db_notes","Notes",inp("db_notes",c.notes),1)+`</div><details id="dbPrevBox"><summary style="cursor:pointer;font-size:13px">Policy these settings become</summary><pre id="dbPrev" style="${PRE}"></pre></details>`;
    }else{ const s=row||{type:TABS[view]||"Customer",bgp:true,router:"",name:"",asn:null,neighbor:"",ourIp:"",iface:"",vlan:null,subif:null,inner:null,routed:[],circuit:"",hops:null,from:"",send:"Small partial and default",max:null,dflt:false,accept:[],bfd:false,bfdT:"",key:false,sealed:"",on:false,portUp:true,group:"",pre:0,ann:ANN[0],pref:null,block:[]}, cust=s.type==="Customer", moving=!s.router&&s.from;
      q("#dbTitle").textContent=row?`${moving?"Move ":""}${s.name} · ${s.neighbor||s.ourIp}`:"New "+NOUN[s.type]; const them=cust?"their gateway":"";
      const head=t=>`<h3 style="font-size:14px;margin:14px 0 8px">${t}</h3>`, shut=[["1","no shut"],["","shut"]];
      q("#dbForm").innerHTML=(s.from?`<div class="muted" style="font-size:13px;margin:0 0 10px">${moving?"Still on":"Came from"} ${E(s.from)}.${moving?" Choose its new router and port. It stays shut until you set it to no shut.":""}</div>`:"")+`<div ${GRID}>`
        +(cust?fld("db_bgp","BGP",sel("db_bgp",["Uses BGP","No BGP"],s.bgp?"Uses BGP":"No BGP")):"")+fld("db_name",cust?"Customer":"Name",`<input id="db_name" list="dbNames" value="${E(s.name)}" placeholder="EXAMPLE_NAME"/><datalist id="dbNames"></datalist>`)+(cust?fld("db_circuit","Circuit",inp("db_circuit",s.circuit)):"")+`</div>`
        +head("Port")+`<div ${GRID}>`+fld("db_router","Router",`<select id="db_router"><option value="">${s.from?"Not moved yet":"Choose…"}</option>${ROUTERS.map(x=>`<option${x===s.router?" selected":""}>${E(x)}</option>`).join("")}</select>`)
        +fld("db_if","Port · link · state · description",`<select id="db_if"></select>`,1)+fld("db_tag2","VLANs",pick("db_tag2",TAGS,s.inner?"two":s.vlan?"one":"none"))
        +`<div class="field" data-tag="one"><label for="db_sub">Subinterface</label>${inp("db_sub",s.vlan?s.subif||s.vlan:null,"e.g. 100")}</div><div class="field" data-tag="one"><label for="db_vlan"><span id="db_vlanL">VLAN</span></label>${inp("db_vlan",s.vlan,"same as the subinterface")}</div><div class="field" data-tag="two"><label for="db_inner">Inner VLAN</label>${inp("db_inner",s.inner)}</div>`
        +fld("db_our","Our address / length"+(them?` (${them})`:""),inp("db_our",s.ourIp,cust?"":"empty if the port is already set up"))+fld("db_nbr","Their address",inp("db_nbr",s.neighbor))+`<div class="field" data-portstate><label for="db_port">Port state</label>${pick("db_port",shut,(s.bgp?s.portUp:s.on)?"1":"")}</div></div>`
        +box("db_rt","Static routes to them (ranges behind their address)",s.routed.length)+`<div class="field" id="db_rtBox"><label for="db_routed">Ranges routed to them, one per line</label>${area("db_routed",s.routed,"",3)}</div>`
        +`<div data-bgp>`+head("BGP")+`<div ${GRID}>`+fld("db_on","BGP session",pick("db_on",shut,s.on?"1":""))+fld("db_asn","Their AS number",inp("db_asn",s.asn))+fld("db_max","Route limit",inp("db_max",s.max,s.group?"from the exchange group":"e.g. 100"))+fld("db_hops","Multihop (only if not directly connected)",inp("db_hops",s.hops,"empty = direct"))+`</div>`
        +box("db_bfd","BFD",s.bfd)+`<div class="field" id="db_bfdBox"><label for="db_bfdT">BFD timers: interval / receive / multiplier</label>${inp("db_bfdT",s.bfdT,"empty = router default. Paste 300/300/3 or: interval 300 min-rx 300 multiplier 3")}</div>`
        +box("db_key","Uses a BGP password",s.key)+`<div class="field" id="db_keyBox"><label for="db_pw">BGP password</label><input id="db_pw" type="password" autocomplete="new-password" data-1p-ignore placeholder="${s.sealed?"Saved, encrypted. Paste a new one to replace it":"Paste it here"}"${SEALING?"":" disabled"}/><span class="muted" style="font-size:12px">${SEALING?"Encrypted in this browser before it is saved. Nobody can read it back here.":"Not set up yet: an admin runs tools/setup_bgp_keys.sh in Core Config once."}</span></div>`
        +head("Policy")+`<div ${GRID}>`+(cust?fld("db_send","We send",sel("db_send",SENDS,s.send||"Small partial and default")):fld("db_ann","We announce",sel("db_ann",ANN,s.ann)))+fld("db_pre","Prepend our AS",pick("db_pre",TIMES_OPT,s.pre))+(cust?"":prefFields(s.type,s.pref))+`</div>`
        +(s.type==="Transit"?box("db_dflt","Accept a default route from them (1 below their normal preference)",s.dflt):"")
        +`<div class="field" id="db_hold"><label for="db_holdIn">Don't announce to them (checked before anything is announced)</label><div id="db_holdL" style="display:flex;flex-wrap:wrap;gap:6px;margin:0 0 6px">${s.block.map(holdRow).join("")}</div><div style="display:flex;gap:8px"><input id="db_holdIn" list="db_holdO" placeholder="${cust?"Customer, Caches, Peering, Transit or a number like 11758:123":"Customer, or a number like 11758:123"}" style="flex:1 1 200px"/><button type="button" class="ghost" data-ha>Add</button></div><datalist id="db_holdO">${(cust?Object.entries(KINDS).map(([k,t])=>[t,k==="CUSTOMERS"?"65000:4000":k==="CACHES"?"65000:2000":k==="PEERINGS"?"65000:3000":"65000:1000"]):[]).concat(C.map(c=>[c.name,"11758:"+c.community])).map(([n,x])=>`<option value="${E(n)}">${E(x)}</option>`).join("")}</datalist></div>`
        +head("What we accept from them")+(cust?`<div class="field"><label for="db_cacc">Ranges, IPv4 and IPv6, one per line. "le 24" also accepts smaller pieces down to /24</label>${area("db_cacc",[],"Choose the customer first",5)}<span class="muted" id="db_caccN" style="font-size:12px"></span></div>`
          :(s.type==="Transit"?"":fld("db_accm","We accept",pick("db_accm",[["","Everything the standard policy allows"],["only","Only these ranges"]],s.accept.length?"only":""))+`<div class="field" id="db_accBox"><label for="db_accept">Accept only these ranges, one per line</label>${area("db_accept",s.accept,"",4)}</div>`)+`<div class="muted" style="font-size:12.5px">${E(STANDARD[s.type])}</div>`)+`</div>`
        +`<div class="muted" id="dbPreset" style="font-size:12.5px;margin-top:10px"></div><details id="dbPrevBox"><summary style="cursor:pointer;font-size:13px">Config these settings become</summary><pre id="dbPrev" style="${PRE}"></pre></details>`;
      edit.group=s.group; edit.type=s.type; edit.vlanTouched=!!s.vlan&&!!s.subif&&s.subif!==s.vlan; fillPorts(s.iface); }
    sync(); q("#dbOverlay").classList.add("open"); const acc=at==="accept"&&(q("#db_cacc")||q("#db_accm")||q("#dbPreset")); if(acc){ acc.scrollIntoView({block:"center"}); if(acc.focus) acc.focus(); } if(at==="hold"&&q("#db_hold")){ q("#db_hold").scrollIntoView({block:"center"}); q("#db_holdIn").focus(); }
  }
  function read(){
    const v=id=>{ const e=q("#"+id); return e?e.value.trim():""; }, pref=type=>{ const m=v("db_prefm"); return m==="other"?num(v("db_pref"))??0:m===""?null:+m; }, on=id=>!!(q("#"+id)||{}).checked, b=edit.base||{};
    if(edit.kind==="customer") return {...b,id:edit.id,name:v("db_name").toUpperCase(),asn:num(v("db_asn")),community:num(v("db_tag")),active:v("db_status")==="Active",pref:pref("Customer")??100,v4:readRanges(4),v6:readRanges(6),policies:b.policies||[],notes:v("db_notes")};
    const type=edit.type, cust=type==="Customer", bgp=!cust||v("db_bgp")!=="No BGP", tag=v("db_tag2"), sub=tag==="none"?null:num(v("db_sub")), ourIp=v("db_our").toLowerCase(), port=v("db_port")==="1", key=bgp&&on("db_key");
    return {from:"",...b,id:edit.id,type,bgp,router:v("db_router"),name:v("db_name").toUpperCase(),circuit:v("db_circuit"),asn:bgp?num(v("db_asn")):null,neighbor:v("db_nbr").toLowerCase(),ourIp,iface:v("db_if"),vlan:tag==="none"?null:num(v("db_vlan"))??sub,subif:sub,inner:tag==="two"?num(v("db_inner"))??0:null,routed:on("db_rt")?lines(v("db_routed")).map(x=>x.toLowerCase()):[],
      hops:bgp?num(v("db_hops")):null,send:cust&&bgp?v("db_send"):"",max:bgp?num(v("db_max")):null,dflt:type==="Transit"&&on("db_dflt"),accept:(type==="Cache"||type==="Peering")&&v("db_accm")==="only"?lines(v("db_accept")).map(x=>x.toLowerCase()):[],acceptOnly:v("db_accm")==="only",bfd:bgp&&on("db_bfd"),bfdT:bgp&&on("db_bfd")?timers(v("db_bfdT")):"",
      pre:bgp?+v("db_pre"):0,ann:cust?ANN[0]:v("db_ann"),pref:cust?null:pref(type),block:bgp?[...root.querySelectorAll("#db_holdL [data-hold]")].map(x=>x.dataset.hold):[],key,pw:key?v("db_pw"):"",sealed:key?b.sealed||"":"",sealedFor:b.neighbor||"",on:bgp?v("db_on")==="1":port,portUp:!ourIp||port,group:type==="Peering"?edit.group:""};
  }
  /* the customer of a connection form, with the ranges as typed there; null when nothing about the customer changed */
  function editedCustomer(x){
    if(edit.kind==="customer"||x.type!=="Customer"||!x.bgp||!q("#db_cacc")) return null; const c=C.find(y=>y.name===x.name); if(!c||edit.accFor!==c.name) return null;
    const l=lines(q("#db_cacc").value).map(y=>y.toLowerCase().replace(/\s+/g," ")); return sameList(l,custRanges(c))?null:{...c,v4:l.filter(y=>!y.includes(":")),v6:l.filter(y=>y.includes(":"))};
  }
  function sync(e){
    const id=e&&e.target.id;
    if(q("#db_prefm")){ const m=q("#db_prefm").value; q("#db_prefBox").style.display=m==="other"?"":"none"; if(m!=="other") q("#db_pref").value=m===""?"":m; }
    if(edit.kind==="customer"){ if(id==="db_asn"&&!edit.id) q("#db_tag").value=suggestTag(q("#db_asn").value.trim()); q("#dbPrev").textContent=customerPolicy(read()); }
    else{ const t=edit.type, bgp=t!=="Customer"||q("#db_bgp").value!=="No BGP"; q("[data-bgp]").style.display=bgp?"":"none"; const tag=q("#db_tag2").value;
      if(id==="db_router") fillPorts(""); if(id==="db_vlan") edit.vlanTouched=!!q("#db_vlan").value; if(id==="db_sub"&&!edit.vlanTouched) q("#db_vlan").value=q("#db_sub").value;
      root.querySelectorAll("#dbForm [data-tag]").forEach(x=>x.style.display=tag==="two"||tag==="one"&&x.dataset.tag==="one"?"":"none"); q("#db_vlanL").textContent=tag==="two"?"Outer VLAN":"VLAN";
      q("#db_bfdBox").style.display=q("#db_bfd").checked?"":"none"; q("#db_keyBox").style.display=q("#db_key").checked?"":"none"; q("[data-portstate]").style.display=q("#db_our").value.trim()?"":"none";
      q("#dbNames").innerHTML=(t!=="Customer"?[...new Set(S.filter(s=>s.type===t).map(s=>s.name))]:bgp?C.filter(c=>c.active).map(c=>c.name):[...new Set(S.filter(s=>!s.bgp).map(s=>s.name))]).map(n=>`<option value="${E(n)}">`).join("");
      if(t==="Customer"&&bgp&&(id==="db_name"||id==="db_bgp")){ const c=C.find(x=>x.name===q("#db_name").value.trim().toUpperCase()); if(c&&c.asn) q("#db_asn").value=c.asn; }
      q("#db_rtBox").style.display=q("#db_rt").checked?"":"none"; if(q("#db_accBox")) q("#db_accBox").style.display=q("#db_accm").value==="only"?"":"none";
      if(t==="Customer"){ const nm=q("#db_name").value.trim().toUpperCase(), c=C.find(x=>x.name===nm), el=q("#db_cacc"); if((c?c.name:"")!==edit.accFor){ edit.accFor=c?c.name:""; el.value=c?custRanges(c).join("\n"):""; } el.disabled=!c;
        const n=c?S.filter(x=>x.type==="Customer"&&x.bgp&&x.name===c.name&&x.id!==edit.id).length:0; q("#db_caccN").textContent=c?`Loaded from ${c.name}'s policy. A change here updates the customer: ${n?`${n} other connection${n>1?"s":""}, `:""}the Customers tab, and what we refuse from peers and caches.`:""; }
      const y=read(); q("#dbPreset").textContent=bgp?[PRESET[t],t==="Customer"?"We send: "+(SEND_HELP[y.send]||""):"We announce: "+(ANN_HELP[y.ann]||""),t==="Customer"?"":prefNote(t,y.pref)].filter(Boolean).join(" · "):"No BGP: we announce the address as part of our own space. Shut turns the port or subinterface off.";
      const ec=editedCustomer(y); q("#dbPrev").textContent=[portConfig(y)||"The port is already set up in Core Config.",neighborConfig(y),ec?customerPolicy(ec):""].filter(Boolean).join("\n!\n"); }
    if(edit.kind==="customer"){ let n=q("#dbPrefNote"); if(!n){ q("#db_prefBox").insertAdjacentHTML("afterend",`<div id="dbPrefNote" style="grid-column:1/-1;font-size:12.5px;color:var(--warning)"></div>`); n=q("#dbPrefNote"); } n.textContent=prefNote("Customer",read().pref); }
    const x=read(), ec=editedCustomer(x), bad=edit.kind==="customer"?customerProblems(x,C):ec?customerProblems(ec,C.filter(c=>c.id!==ec.id)).concat(sessionProblems(x,S,C.map(c=>c.id===ec.id?ec:c))):sessionProblems(x,S,C), touched=edit.id||edit.dirty;
    q("#dbErr").innerHTML=touched?bad.map(b=>`<div style="color:var(--danger);font-size:13px">${E(b)}</div>`).join(""):""; q("#dbSave").disabled=bad.length>0; return x;
  }
  async function save(){
    const x=read(), cust=edit.kind==="customer", list=cust?LISTS.customers:LISTS.sessions, b=q("#dbSave"), old=edit.base;
    if(cust&&old&&old.name!==x.name&&S.some(s=>s.type==="Customer"&&s.name===old.name)){ alert(`${old.name} has connections. Keep its name, or remove those first.`); return; }
    if(!cust&&x.on&&!(old&&old.on)&&!confirm(`Set ${x.name} (${x.neighbor||portOf(x)}) to no shut?\n\nIt goes live when the next change control is approved.`)) return;
    if(!cust&&x.ann!==ANN[0]&&!(old&&old.ann!==ANN[0])&&!confirm(`Announce ${x.ann} to ${x.name} (${x.neighbor})?\n\nThey will send us traffic for our customers through ${x.router}. Do this only when that router can reach the customers. It takes effect when the next change control is approved.`)) return;
    const ec=cust?null:editedCustomer(x);
    if(ec){ const was=C.find(c=>c.id===ec.id), h=custRanges(was), w=custRanges(ec), add=w.filter(p=>!h.includes(p)), gone=h.filter(p=>!w.includes(p));
      if(!confirm(`Change what we accept from ${ec.name}, on every connection they have?\n\n${add.length?"Added: "+add.join(", ")+"\n":""}${gone.length?"Removed: "+gone.join(", ")+"\n":""}\nIt takes effect when the next change control is approved.`)) return; }
    b.disabled=true;
    try{ if(ec) await host.save(LISTS.customers,ec.id,{PrefixesV4:ec.v4.join("\n"),PrefixesV6:ec.v6.join("\n"),LastEditor:host.who()});
      if(!cust&&x.pw) x.sealed=await seal(x.neighbor,x.pw);      // from here on only the encrypted text exists
      cust?await host.save(list,edit.id,toC(x)):await saveRow(edit.id,x);
      close(true); await load(); }catch(e){ alert("Not saved: "+e.message); b.disabled=false; }
  }
  async function remove(){
    const o=edit.base, cust=edit.kind==="customer"; if(!o) return;
    if(cust&&S.some(s=>s.type==="Customer"&&s.name===o.name)){ alert(`${o.name} still has connections. Remove those first.`); return; }
    if(!cust&&o.on){ alert("Set it to shut and submit that first, then delete it."); return; }
    if(cust&&S.some(s=>s.block.includes("CUST_"+o.name))){ alert(`${o.name} is held back on some connections. Remove it there first (Policy manipulation, By connection).`); return; }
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
  /* one setting of one connection, from the Policy manipulation table: the same row the form edits */
  async function setSession(el){
    const s=S.find(x=>x.id===el.dataset.ps), k=el.dataset.k, a=el.value, x={...s}; let v=a;
    if(k==="pref"){ if(a==="other"&&prefPick(s.type,s.pref)==="other"){ draw(); return; } if(a==="other"||a==="new"){ v=num((prompt(`Preference for ${s.name}, 1 to 400. Higher wins.`,s.pref||STD[s.type])||"").trim()); if(v===null){ draw(); return; } }else v=a===""?null:+a; }
    if(k==="on") v=a==="1"; if(k==="pre") v=+a; x[k]=v; x.sealedFor=s.neighbor;
    const bad=sessionProblems(x,S,C), was=sessionProblems(s,S,C), fresh=bad.filter(b=>!was.includes(b));
    if(fresh.length){ alert("Not saved: "+fresh.join("\n")); draw(); return; }
    if(k==="on"&&v&&!confirm(`Set ${s.name} (${s.neighbor}) to no shut?\n\nIt goes live when the next change control is approved.`)||k==="ann"&&s.ann===ANN[0]&&v!==ANN[0]&&!confirm(`Announce ${v} to ${s.name} (${s.neighbor})?\n\nThey will send us traffic for our customers through ${s.router}. Do this only when that router can reach the customers. It takes effect when the next change control is approved.`)||k==="pref"&&prefNote(s.type,v)&&!confirm(prefNote(s.type,v)+"\n\nUse this number?")){ draw(); return; }
    el.disabled=true;
    try{ await saveRow(s.id,x); Object.assign(s,x,{mod:new Date().toISOString(),by:host.who()}); }catch(e){ alert("Not saved: "+e.message); }
    draw();
  }
  async function setCustomerPref(el){
    const c=C.find(x=>x.id===el.dataset.cp), a=el.value; let v; if(a==="other"&&prefPick("Customer",c.pref)==="other"){ draw(); return; }
    if(a==="other"||a==="new"){ v=num((prompt(`Preference for ${c.name}, 1 to 400. Higher wins.`,c.pref)||"").trim()); if(v===null){ draw(); return; } }else v=a===""?100:+a;
    if(!(v>=1&&v<=400&&Number.isInteger(v))){ alert("Preference must be 1 to 400"); draw(); return; }
    const n=prefNote("Customer",v); if(n&&!confirm(n+"\n\nUse this number?")){ draw(); return; } el.disabled=true;
    try{ await host.save(LISTS.customers,c.id,{LocalPref:v,LastEditor:host.who()}); c.pref=v; c.mod=new Date().toISOString(); }catch(e){ alert("Not saved: "+e.message); }
    draw();
  }
  /* ---- choose what to send: nothing is ticked until someone ticks it ---- */
  function review(){
    const p=changes(), gone=goneSince(), when=x=>x?new Date(x).toLocaleString():"";
    q("#dbPBody").innerHTML=(!p?`<p style="margin:0">These lists haven't been compared with Core Config yet. Press <b>Compare again</b>, wait a minute or two, then press Refresh.</p>`
      :!p.length?`<p style="margin:0">Nothing is waiting. Everything here matches what was last sent.</p>`
      :`<p class="muted" style="margin:0 0 12px;font-size:13px">Tick what should go into the change control. Everything else stays as it is.</p><div style="overflow:auto"><table><thead><tr><th><input type="checkbox" id="dbPAll" aria-label="Tick everything"/></th><th>What</th><th>Name</th><th>Router</th><th>Change</th><th>By</th></tr></thead><tbody>`
        +p.map((x,i)=>`<tr><td><input type="checkbox" id="dbP${i}" data-pk="${E(x.key)}"${x.bad.length?" disabled":""}/></td><td>${E(x.what)}</td><td><label for="dbP${i}"><b>${E(x.name)}</b>${x.at?`<br><span class="muted">${E(x.at)}</span>`:""}</label></td><td>${E(x.router)||"—"}</td><td style="white-space:normal;min-width:220px">${E({new:"New",removed:"Removed",changed:"Changed"}[x.kind]||x.kind)}${x.text?": "+E(x.text):""}${x.bad.length?`<br><span style="color:var(--warning)">Fix first: ${E(x.bad.join("; "))}</span>`:""}</td><td class="muted">${E(x.by)}${x.mod?`<br>${E(when(x.mod))}`:""}</td></tr>`).join("")+`</tbody></table></div>`)
      +(gone?`<p class="muted" style="margin:12px 0 0;font-size:13px">${gone} deleted since the last comparison. Press Compare again to be able to send that.</p>`:"")
      +(SNAP?`<p class="muted" style="margin:12px 0 0;font-size:12.5px">Compared with Core Config ${E(when(SNAP.at))}.</p>`:"");
    chosen(); q("#dbPick").classList.add("open");
  }
  const ticked=()=>[...root.querySelectorAll("#dbPBody [data-pk]")].filter(x=>x.checked).map(x=>x.dataset.pk);
  function chosen(e){
    const boxes=[...root.querySelectorAll("#dbPBody [data-pk]")], all=q("#dbPAll");
    if(e&&e.target.id==="dbPAll") boxes.forEach(x=>{ if(!x.disabled) x.checked=all.checked; });
    // a connection can't go without its new customer
    const p=changes()||[]; p.filter(x=>x.customer&&ticked().includes(x.key)).forEach(x=>{ const c=p.find(y=>y.what==="Customer"&&y.kind==="new"&&y.name===x.customer), b=c&&boxes.find(y=>y.dataset.pk===c.key); if(b&&!b.disabled) b.checked=true; });
    const n=ticked().length; if(all) all.checked=n>0&&n===boxes.filter(x=>!x.disabled).length;
    q("#dbPCheck").disabled=q("#dbPSend").disabled=!n; q("#dbPSend").textContent=n?`Create change control (${n})`:"Create change control";
  }
  async function push(mode,only){
    const who=host.who(), req="dia:"+mode+(who?":by="+who:"")+(only.length?":only="+only.join("."):"");
    if(req.length>250){ alert("That's too many at once for one request. Send them in two parts."); return; }
    q("#dbPick").classList.remove("open");
    try{ await host.queue("dia bgp "+mode,req); R.unshift({Title:new Date().toISOString(),Mode:"DIA BGP "+mode,Result:"Requested",RequestedBy:who,Detail:"Takes a few minutes. Press Refresh to see the result."}); view="runs"; host.route(view); show(root,view); }
    catch(e){ alert("Couldn't send the request: "+e.message); }
  }
  function build(){
    root.innerHTML=`<div class="toolbar" style="flex-wrap:wrap"><input id="dbSearch" style="flex:1 1 240px" type="search" placeholder="Search customer, provider, AS, address, circuit…"/>
      <div class="seg" id="dbSeg" style="white-space:nowrap;max-width:100%;overflow-x:auto"><button data-view="customers">Customers</button><button data-view="sessions">Customer connections</button><button data-view="peers">Peers</button><button data-view="caches">Caches</button><button data-view="transit">Transit</button><button data-view="policy">Policy manipulation</button><button data-view="communities">Communities</button><button data-view="runs">Submissions</button></div>
      <button class="ghost" id="dbRefresh">Refresh</button><button class="ghost" id="dbNew" style="white-space:nowrap"></button>
      <button class="primary" style="white-space:nowrap" id="dbSubmit" title="See what is waiting and choose what to check or send">Review changes</button></div>
      <div class="health" id="dbHealth"></div><div class="seg" id="dbWhere" style="display:none;margin:0 16px 12px;white-space:nowrap"></div><div class="toolbar" id="dbPolBar" style="display:none;flex-wrap:wrap"><div class="seg" id="dbBy" style="white-space:nowrap"><button data-by="customer">By customer</button><button data-by="connection">By connection</button></div><span class="muted" id="dbPolNote" style="font-size:12.5px;flex:1 1 260px"></span>
      <select id="dbTarget" style="padding:6px 9px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font-size:13px"></select></div><div id="dbBody" style="overflow:auto"></div>
      <div class="overlay" id="dbOverlay"><div class="modal"><h2 id="dbTitle"></h2><div class="body"><div id="dbForm"></div><div id="dbErr"></div></div>
      <div class="foot"><button class="ghost danger" id="dbDelete">Delete</button><div style="display:flex;gap:10px"><button class="ghost" id="dbClose">Cancel</button><button class="primary" id="dbSave">Save</button></div></div></div></div>
      <div class="overlay" id="dbView"><div class="modal"><h2 id="dbVTitle"></h2><div class="body" id="dbVBody"></div><div class="foot"><button class="ghost" id="dbVEdit">Edit</button><button class="primary" id="dbVClose">Close</button></div></div></div>
      <div class="overlay" id="dbPick"><div class="modal wide" style="max-width:1100px"><h2>Changes waiting to be sent</h2><div class="body" id="dbPBody"></div><div class="foot" style="flex-wrap:wrap"><button class="ghost" id="dbPAgain" title="Compare the lists with Core Config again; nothing is sent">Compare again</button><div style="display:flex;gap:10px;flex-wrap:wrap"><button class="ghost" id="dbPClose">Cancel</button><button class="ghost" id="dbPCheck" title="Build and check the ticked changes without touching CloudVision">Check only</button><button class="primary" id="dbPSend" title="It waits for approval in CloudVision; nothing reaches a router before that">Create change control</button></div></div></div></div>`;
    q("#dbVClose").onclick=()=>q("#dbView").classList.remove("open"); q("#dbView").onmousedown=e=>{ if(e.target===e.currentTarget) e.currentTarget.classList.remove("open"); };
    q("#dbSeg").onclick=e=>{ const b=e.target.closest("button[data-view]"); if(b){ host.route(b.dataset.view); show(root,b.dataset.view); } };
    q("#dbWhere").onclick=e=>{ const b=e.target.closest("button[data-where]"); if(b){ where=b.dataset.where; draw(); } };
    q("#dbBy").onclick=e=>{ const b=e.target.closest("button[data-by]"); if(b){ polBy=b.dataset.by; show(root,"policy"); } };
    q("#dbSearch").oninput=draw; q("#dbRefresh").onclick=load; q("#dbNew").onclick=()=>open(view==="customers"?"customer":"session",null);
    q("#dbSubmit").onclick=review; q("#dbPClose").onclick=()=>q("#dbPick").classList.remove("open"); q("#dbPBody").onchange=chosen; q("#dbPAgain").onclick=()=>push("check",[]); q("#dbPCheck").onclick=()=>push("check",ticked()); q("#dbPSend").onclick=()=>push("submit",ticked());
    q("#dbPick").onmousedown=e=>{ if(e.target===e.currentTarget) e.currentTarget.classList.remove("open"); }; q("#dbTarget").onchange=draw;
    q("#dbBody").onclick=e=>{ const b=e.target.closest("[data-es],[data-ec],[data-vs],[data-vc]"); if(!b) return; if(b.dataset.vs) return viewSession(S.find(s=>s.id===b.dataset.vs)); if(b.dataset.vc) return viewCustomer(C.find(c=>c.id===b.dataset.vc)); b.dataset.es?open("session",S.find(s=>s.id===b.dataset.es),b.dataset.at):open("customer",C.find(c=>c.id===b.dataset.ec)); };
    q("#dbBody").onchange=e=>{ const d=e.target.dataset; if(d.pc) setPolicy(e.target); else if(d.ps) setSession(e.target); else if(d.cp) setCustomerPref(e.target); };
    const dirty=e=>{ if(edit){ edit.dirty=true; sync(e); } }; q("#dbForm").oninput=dirty; q("#dbForm").onchange=dirty;
    const hold=()=>{ const i=q("#db_holdIn"), miss=[]; i.value.split(/[\s,;]+(?=\S)/).map(x=>x.trim()).filter(Boolean).forEach(t=>{ const k=community(t); if(!k||(KINDS[k]&&edit.type!=="Customer")) miss.push(t); else if(![...root.querySelectorAll("#db_holdL [data-hold]")].some(x=>x.dataset.hold===k)) q("#db_holdL").insertAdjacentHTML("beforeend",holdRow(k)); });
      i.value=miss.join(", "); i.setCustomValidity(miss.length?"Not a customer or a community number":""); if(miss.length) i.reportValidity(); i.setCustomValidity(""); edit.dirty=true; sync(); };
    q("#dbForm").onkeydown=e=>{ if(e.key==="Enter"&&e.target.id==="db_holdIn"){ e.preventDefault(); hold(); } };
    q("#dbForm").onclick=e=>{ if(e.target.closest("[data-ha]")) return hold(); const hx=e.target.closest("[data-hx]"); if(hx){ hx.closest("[data-hold]").remove(); edit.dirty=true; sync(); return; }
      const b=e.target.closest("[data-rx],[data-ra],[data-rp]"); if(!b) return; const v=b.dataset.ra||b.dataset.rp, box=v&&q("#db_r"+v);
      if(b.dataset.rx!==undefined) b.closest(".dbR").remove(); else if(b.dataset.ra){ box.insertAdjacentHTML("beforeend",rangeRow(+v,"")); box.lastElementChild.querySelector("input").focus(); }
      else{ const t=prompt(`Paste IPv${v} ranges, separated by commas or spaces. Add "le 24" after a range to accept longer ones.`); if(!t) return; (t.match(/[^\s,;]+\/\d+(?:\s+le\s+\d+)?/g)||[]).forEach(p=>box.insertAdjacentHTML("beforeend",rangeRow(+v,p.replace(/\s+/g," ")))); }
      edit.dirty=true; sync(); };
    q("#dbClose").onclick=()=>close(); q("#dbSave").onclick=save; q("#dbDelete").onclick=remove; q("#dbOverlay").onmousedown=e=>{ if(e.target===e.currentTarget) close(); };
  }
  function show(el,v){
    if(!root){ root=el; build(); }
    if(TABS[v]||["customers","policy","communities","runs"].includes(v)) view=v;
    q("#dbPolBar").style.display=view==="policy"?"":"none";
    root.querySelectorAll("#dbBy button").forEach(b=>b.classList.toggle("active",b.dataset.by===polBy)); q("#dbTarget").style.display=polBy==="customer"?"":"none";
    q("#dbPolNote").textContent=polBy==="customer"?'How each customer\'s routes are announced. A single provider overrides its group. The same settings show on the other tabs.':"The policy of every BGP connection. These are the same settings as in its form: a change in one place shows in the other.";
    const keep=q("#dbTarget").value; q("#dbTarget").innerHTML=`<option value="">Add a single provider…</option>`+providers().map(n=>`<option${n===keep?" selected":""}>${E(n)}</option>`).join("");
    loaded?draw():load().then(()=>show(el));
  }
  return {start(h){ host=h; }, show, close:()=>{ q("#dbView").classList.remove("open"); q("#dbPick").classList.remove("open"); close(); }, test:{neighborConfig,portList,community,timers,seal,sealKey:k=>{ SEALING=k; },prefPick,prefs,setData:(c,l)=>{ C=c; S=l; },ports:(r,l)=>{ PORTS[r]=l; },portConfig,readConfig,live:l=>{ LIVE=l; },policyFrom,rangesOn,customerPolicy,toS,ipNum,net,prefixProblem,customerProblems,sessionProblems,suggestTag,fromC,fromS,routers:l=>{ ROUTERS=l; }}};
})();
if(typeof module!=="undefined") module.exports=DiaBgp;
