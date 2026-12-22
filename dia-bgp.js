/* DIA BGP Configuration: transit, peering, caches and customers on the -R- routers. A separate program from the rest of
   Net Provisioner: it only uses the page's sign-in, SharePoint helpers and deploy queue (the `host` object below), and an
   error in here can't stop another tab. Data: "DIA BGP Customers" and "DIA BGP Sessions". The server side is
   CVaaS-VPWS-Studio-codes pipeline/dia_bgp_request.py -> Core Config dia_bgp/ -> a CloudVision change control. */
"use strict";
const DiaBgp=(()=>{
  let ROUTERS=[];   // the DIA routers in Core Devices: this file is public, so no device names here
  const TYPES=["Customer","Transit","Peering","Distant peering","Cache"];
  const SENDS=["Full","Full and default","Partial and default","Default"];
  const SEND_HELP={"Full":"Every internet route, no default","Full and default":"Every internet route plus a default","Partial and default":"Our and our customers' routes plus a default","Default":"A default route only"};
  const ACTIONS=["Prepend 1","Prepend 2","Prepend 3","Deny"];
  const PRESET={Transit:"Preference 10 · tagged transit · we announce our space and customers",Peering:"Preference 20 · tagged peering · refuses our own and customer space",
    "Distant peering":"Preference 15 · tagged peering · we prepend once",Cache:"Preference 30 · tagged cache · accepts only the prefixes listed",Customer:"Preference 100 · tagged customer + this customer's own community · accepts only its prefixes"};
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
  function sessionProblems(s,sessions,customers){
    const bad=[], a=ipNum(s.neighbor), others=sessions.filter(x=>x!==s&&x.id!==s.id);
    if(!a) bad.push("Neighbor is not an IP address");
    if(!ROUTERS.includes(s.router)) bad.push("Choose a router");
    if(!/^[A-Z][A-Z0-9_]{1,30}$/.test(s.name)) bad.push("Name: capitals, digits and _ only");
    if(others.some(x=>x.router===s.router&&x.neighbor===s.neighbor)) bad.push("This neighbor already exists on that router");
    if(!(s.asn>0)) bad.push("Needs an AS number"); if(s.asn===11758||s.asn===65000) bad.push(`AS ${s.asn} is ours`);
    if(!(s.max>0)&&!(s.group&&s.max===null)) bad.push("Needs a route limit");
    if(s.type==="Customer"){ const c=customers.find(x=>x.name===s.name);
      if(!c) bad.push("Choose a customer from the Customers tab"); else{ if(!c.active) bad.push(`${c.name} is "Community only": make it active first`);
        if(c.asn!==s.asn) bad.push(`${c.name} is AS ${c.asn}`); if(a&&s.on&&!(a.v===4?c.v4:c.v6).length) bad.push(`${c.name} has no IPv${a.v} prefixes, so nothing would be accepted`); }
      if(!SENDS.includes(s.send)) bad.push("Choose what we send"); }
    if(s.type==="Cache"&&a) s.accept.forEach(p=>{ const e=prefixProblem(p,a.v); if(e) bad.push(e); });
    if(s.key&&s.on) bad.push("Needs a BGP password: keep it off until the key is in Core Config");
    if(s.ourIp){ const n=net(s.ourIp); if(!n) bad.push("Our address needs a length, like /31"); else{
        if(a&&(a.v!==n.v||a.n<n.lo||a.n>n.hi||a.n===n.ip)) bad.push("The neighbor is not in our address's subnet"); if(!isPublic(n)) bad.push("Our address is private or reserved: not allowed in the INTERNET VRF"); }
      if(!/^Ethernet\d+(\/\d+)?$/.test(s.iface)) bad.push("Our address needs a port, like Ethernet7/1"); }
    else if(a&&!isPublic({v:a.v,lo:a.n,hi:a.n})) bad.push("The neighbor's address is private or reserved");
    return bad;
  }

  /* ---- data ---- */
  let host=null, root=null, view="sessions", loaded=false, C=[], S=[], R=[], missing="", edit=null;
  const fromC=f=>({id:String(f.id),mod:f.Modified,by:f.LastEditor||"",name:f.Title||"",asn:num(f.ASN),community:num(f.Community),active:String(f.Status||"Active")==="Active",pref:num(f.LocalPref)||100,
    v4:lines(f.PrefixesV4),v6:lines(f.PrefixesV6),policies:parse(f.Policies),notes:f.Notes||""});
  const toC=c=>({Title:c.name,ASN:c.asn?String(c.asn):"",Community:c.community,Status:c.active?"Active":"Community only",LocalPref:c.pref,PrefixesV4:c.v4.join("\n"),PrefixesV6:c.v6.join("\n"),Policies:JSON.stringify(c.policies),Notes:c.notes,LastEditor:host.who()});
  const fromS=f=>({id:String(f.id),mod:f.Modified,by:f.LastEditor||"",neighbor:f.Title||"",router:f.Router||"",type:f.PeerType||"",name:f.PeerName||"",asn:num(f.ASN),ourIp:f.OurIP||"",iface:f.Interface||"",send:f.Send||"",
    max:num(f.MaxRoutes),dflt:yes(f.AcceptDefault),accept:lines(f.AcceptPrefixes),bfd:yes(f.BFD),key:yes(f.NeedsKey),on:yes(f.Enabled),group:f.PeerGroup||"",pre:yes(f.Prepend)});
  const yn=b=>b?"Yes":"No";
  const toS=s=>({Title:s.neighbor,Router:s.router,PeerType:s.type,PeerName:s.name,ASN:String(s.asn||""),OurIP:s.ourIp,Interface:s.iface,Send:s.type==="Customer"?s.send:"",MaxRoutes:s.max,AcceptDefault:yn(s.dflt),AcceptPrefixes:s.accept.join("\n"),
    BFD:yn(s.bfd),NeedsKey:yn(s.key),Enabled:yn(s.on),PeerGroup:s.group,Prepend:yn(s.pre),LastEditor:host.who()});
  async function load(){
    loaded=true; root.querySelector("#dbBody").innerHTML=`<div class="muted" style="padding:24px;text-align:center">Loading…</div>`; missing="";
    try{ const [c,s,d]=await Promise.all([host.items(LISTS.customers),host.items(LISTS.sessions),host.items(LISTS.devices)]);
      ROUTERS=d.filter(x=>x.Core==="DIA"&&/-R-/.test(x.Title||"")&&x.Status!=="Retired").map(x=>x.Title).sort();
      C=c.map(fromC).sort((a,b)=>a.name.localeCompare(b.name)); S=s.map(fromS).sort((a,b)=>(TYPES.indexOf(a.type)-TYPES.indexOf(b.type))||a.name.localeCompare(b.name)||a.neighbor.localeCompare(b.neighbor)); }
    catch(e){ missing=/List not found/.test(e.message)?"The DIA BGP lists aren't in SharePoint yet. An admin runs scripts/create_dia_bgp_lists.ps1 once.":"Couldn't load: "+e.message; C=[]; S=[]; }
    try{ R=(await host.items(LISTS.runs)).filter(r=>/^DIA BGP/.test(r.Mode||"")).sort((a,b)=>String(b.Title).localeCompare(String(a.Title))); }catch(e){ R=[]; }
    draw();
  }
  const lastSubmit=()=>{ const r=R.find(x=>x.Mode==="DIA BGP submit"&&/^(Submitted|No change)/.test(x.Result||"")); return r?Date.parse(r.Title):0; };
  const pending=()=>{ const t=lastSubmit(); return t?C.concat(S).filter(x=>Date.parse(x.mod)>t):[]; };

  /* ---- drawing ---- */
  const E=s=>host.esc(s), q=s=>root.querySelector(s);
  const empty=(n,t)=>`<tr><td colspan="${n}" class="muted" style="padding:24px;text-align:center">${E(t)}</td></tr>`;
  const chip=(l,n,c)=>`<span class="chip ${c||""}"><span>${E(l)}</span><span class="n">${n}</span></span>`;
  const providers=()=>[...new Set(S.filter(s=>["Transit","Peering","Distant peering"].includes(s.type)).map(s=>s.name))];
  function draw(){
    root.querySelectorAll("#dbSeg button").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
    q("#dbNew").style.display=view==="sessions"||view==="customers"?"":"none"; q("#dbNew").textContent=view==="customers"?"+ New customer":"+ New connection";
    const bad=C.reduce((n,c)=>n+(customerProblems(c,C).length?1:0),0)+S.reduce((n,s)=>n+(sessionProblems(s,S,C).length?1:0),0), p=pending();
    q("#dbHealth").innerHTML=missing?`<span class="chip warn"><span>${E(missing)}</span></span>`:chip("Customers",C.length)+chip("Connections",S.length)+chip("Turned on",S.filter(s=>s.on).length,"ok")+(bad?chip("Need fixing",bad,"warn"):"")+(p.length?chip("Changed since the last change control",p.length,"pend"):"");
    q("#dbCheck").disabled=q("#dbSubmit").disabled=!!missing||bad>0;
    const t=(q("#dbSearch").value||"").trim().toLowerCase(), hit=(...x)=>!t||x.join(" ").toLowerCase().includes(t);
    ({sessions:drawSessions,customers:drawCustomers,policy:drawPolicy,runs:drawRuns})[view](hit);
  }
  const issue=l=>l.length?`<span class="pill Failed" title="${E(l.join("\n"))}">Fix: ${E(l[0])}</span>`:"";
  function drawSessions(hit){
    const rows=S.filter(s=>hit(s.name,s.neighbor,s.router,s.type,s.asn,s.iface));
    q("#dbBody").innerHTML=`<table><thead><tr><th>Type</th><th>Name</th><th>AS</th><th>Router</th><th>Neighbor</th><th>Our port and address</th><th>We send</th><th>Route limit</th><th>State</th><th></th></tr></thead><tbody>`
      +(rows.length?rows.map(s=>`<tr><td>${E(s.type)}</td><td><b>${E(s.name)}</b></td><td>${E(s.asn)}</td><td>${E(s.router)}</td><td>${E(s.neighbor)}</td><td>${E([s.iface,s.ourIp].filter(Boolean).join(" · ")||"already set up")}</td>
      <td>${E(s.type==="Customer"?s.send:"Our space and customers"+(s.pre||s.type==="Distant peering"?", prepended":""))}</td><td>${s.max===null?"group":E(s.max)}</td><td><span class="pill ${s.on?"Deployed":"Pending"}">${s.on?"On":"Off"}</span> ${s.key?'<span class="muted">needs key</span>':""} ${issue(sessionProblems(s,S,C))}</td>
      <td><button class="ghost" data-es="${E(s.id)}">Edit</button></td></tr>`).join(""):empty(10,"No connections match."))+`</tbody></table>`;
  }
  function drawCustomers(hit){
    const rows=C.filter(c=>hit(c.name,c.asn,c.community,c.v4.join(" "),c.v6.join(" ")));
    q("#dbBody").innerHTML=`<table><thead><tr><th>Customer</th><th>AS</th><th>Own community</th><th>Every customer</th><th>Preference</th><th>IPv4</th><th>IPv6</th><th>Connections</th><th>Policy changes</th><th>Notes</th><th></th></tr></thead><tbody>`
      +(rows.length?rows.map(c=>`<tr><td><b>${E(c.name)}</b> ${c.active?"":'<span class="muted">community only</span>'}</td><td>${E(c.asn||"")}</td><td>11758:${E(c.community)}</td><td class="muted">65000:4000</td><td>${E(c.pref)}</td><td>${c.v4.length}</td><td>${c.v6.length}</td>
      <td>${S.filter(s=>s.type==="Customer"&&s.name===c.name).length}</td><td>${c.policies.map(p=>E(label(p.target)+": "+p.action)).join("<br>")||"—"}</td><td class="notes">${E(c.notes)} ${issue(customerProblems(c,C))}</td><td><button class="ghost" data-ec="${E(c.id)}">Edit</button></td></tr>`).join(""):empty(11,"No customers match."))+`</tbody></table>`;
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

  /* ---- editor ---- */
  const fld=(id,l,h,w)=>`<div class="field" style="${w?"grid-column:1/-1":""}"><label for="${id}">${l}</label>${h}</div>`;
  const inp=(id,v,ph)=>`<input id="${id}" value="${E(v==null?"":v)}" placeholder="${E(ph||"")}"/>`;
  const sel=(id,o,v)=>`<select id="${id}">${o.map(x=>`<option${x===v?" selected":""}>${E(x)}</option>`).join("")}</select>`;
  const area=(id,v,ph)=>`<textarea id="${id}" rows="6" placeholder="${E(ph)}" style="padding:9px 11px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font:13px ui-monospace,monospace">${E(v.join("\n"))}</textarea>`;
  const GRID=`style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:0 16px"`;
  function open(kind,row){
    edit={kind,id:row?row.id:null,base:row||null,dirty:false};
    q("#dbDelete").style.display=row?"":"none";
    if(kind==="customer"){ const c=row||{name:"",asn:null,community:null,active:true,pref:100,v4:[],v6:[],policies:[],notes:""};
      q("#dbTitle").textContent=row?c.name:"New customer";
      q("#dbForm").innerHTML=`<div ${GRID}>`+fld("db_name","Name",inp("db_name",c.name,"EXAMPLE_ELECTRIC"))+fld("db_asn","AS number",inp("db_asn",c.asn))+fld("db_tag","Own community (11758:…)",inp("db_tag",c.community))
        +fld("db_status","Status",sel("db_status",["Active","Community only"],c.active?"Active":"Community only"))+fld("db_pref","Preference (100 is normal)",inp("db_pref",c.pref))
        +fld("db_v4","IPv4 prefixes, one per line",area("db_v4",c.v4,"203.0.113.0/24\n198.51.100.0/22 le 24"),1)+fld("db_v6","IPv6 prefixes, one per line",area("db_v6",c.v6,"2001:db8::/32 le 48"),1)+fld("db_notes","Notes",inp("db_notes",c.notes),1)+`</div>`;
    }else{ const s=row||{type:"Customer",router:ROUTERS[0],name:"",asn:null,neighbor:"",ourIp:"",iface:"",send:"Full and default",max:null,dflt:false,accept:[],bfd:false,key:false,on:false,group:"",pre:false};
      q("#dbTitle").textContent=row?`${s.name} · ${s.neighbor}`:"New connection"; const box=(id,l,v)=>`<label style="display:flex;gap:8px;align-items:center;font-size:13px;margin:4px 0"><input type="checkbox" id="${id}"${v?" checked":""}/> ${l}</label>`;
      q("#dbForm").innerHTML=`<div ${GRID}>`+fld("db_type","Type",sel("db_type",TYPES,s.type))+fld("db_router","Router",sel("db_router",ROUTERS,s.router))+fld("db_name","Name",`<input id="db_name" list="dbNames" value="${E(s.name)}" placeholder="Customer or provider"/><datalist id="dbNames"></datalist>`)
        +fld("db_asn","Their AS number",inp("db_asn",s.asn))+fld("db_nbr","Their address (neighbor)",inp("db_nbr",s.neighbor))+fld("db_our","Our address / length",inp("db_our",s.ourIp,"empty if the port is already set up"))+fld("db_if","Our port",inp("db_if",s.iface,"Ethernet7/1"))
        +fld("db_max","Route limit",inp("db_max",s.max,s.group?"from the exchange group":"e.g. 100"))+`<div data-for="Customer">`+fld("db_send","We send",sel("db_send",SENDS,s.send||"Full and default"))+`</div></div>`
        +`<div data-for="Cache">`+fld("db_accept","Prefixes to accept from the cache, one per line (empty = none)",area("db_accept",s.accept,""),1)+`</div>`
        +`<div data-for="Transit">`+box("db_dflt","Accept a default route from them (preference 9)",s.dflt)+`</div>`+`<div data-for="Peering">`+box("db_pre","Prepend our AS once to this peer",s.pre)+`</div>`+box("db_bfd","BFD",s.bfd)+box("db_key","Uses a BGP password (kept in Core Config, never here)",s.key)+box("db_on","<b>Turned on</b>",s.on)
        +`<div class="muted" id="dbPreset" style="font-size:12.5px;margin-top:10px"></div>`;
      edit.group=s.group; }
    sync(); q("#dbOverlay").classList.add("open");
  }
  function read(){
    const v=id=>{ const e=q("#"+id); return e?e.value.trim():""; }, on=id=>!!(q("#"+id)||{}).checked, b=edit.base||{};
    if(edit.kind==="customer") return {...b,id:edit.id,name:v("db_name").toUpperCase(),asn:num(v("db_asn")),community:num(v("db_tag")),active:v("db_status")==="Active",pref:num(v("db_pref")),v4:lines(v("db_v4")),v6:lines(v("db_v6")),policies:b.policies||[],notes:v("db_notes")};
    const type=v("db_type"); return {...b,id:edit.id,type,router:v("db_router"),name:v("db_name").toUpperCase(),asn:num(v("db_asn")),neighbor:v("db_nbr").toLowerCase(),ourIp:v("db_our").toLowerCase(),iface:v("db_if"),send:type==="Customer"?v("db_send"):"",max:num(v("db_max")),
      dflt:type==="Transit"&&on("db_dflt"),accept:type==="Cache"?lines(v("db_accept")):[],bfd:on("db_bfd"),pre:type==="Peering"&&on("db_pre"),key:on("db_key"),on:on("db_on"),group:type==="Peering"?edit.group:""};
  }
  function sync(e){
    const id=e&&e.target.id;
    if(edit.kind==="customer"){ if(id==="db_asn"&&!edit.id) q("#db_tag").value=suggestTag(q("#db_asn").value.trim()); }
    else{ const t=q("#db_type").value; root.querySelectorAll("[data-for]").forEach(d=>d.style.display=d.dataset.for===t?"":"none");
      q("#dbNames").innerHTML=(t==="Customer"?C.filter(c=>c.active).map(c=>c.name):providers()).map(n=>`<option value="${E(n)}">`).join("");
      if(t==="Customer"&&(id==="db_name"||id==="db_type")){ const c=C.find(x=>x.name===q("#db_name").value.trim().toUpperCase()); if(c&&c.asn) q("#db_asn").value=c.asn; }
      q("#dbPreset").textContent=PRESET[t]+(t==="Customer"?" · "+(SEND_HELP[q("#db_send").value]||""):""); }
    const x=read(), bad=edit.kind==="customer"?customerProblems(x,C):sessionProblems(x,S,C), touched=edit.id||edit.dirty;
    q("#dbErr").innerHTML=touched?bad.map(b=>`<div style="color:var(--danger);font-size:13px">${E(b)}</div>`).join(""):""; q("#dbSave").disabled=bad.length>0; return x;
  }
  async function save(){
    const x=read(), cust=edit.kind==="customer", list=cust?LISTS.customers:LISTS.sessions, b=q("#dbSave"), old=edit.base;
    if(cust&&old&&old.name!==x.name&&S.some(s=>s.type==="Customer"&&s.name===old.name)){ alert(`${old.name} has connections. Keep its name, or remove those first.`); return; }
    if(!cust&&x.on&&!(old&&old.on)&&!confirm(`Turn on ${x.name} (${x.neighbor})?\n\nIt goes live when the next change control is approved.`)) return;
    b.disabled=true;
    try{ await host.save(list,edit.id,cust?toC(x):toS(x)); close(true); await load(); }catch(e){ alert("Not saved: "+e.message); b.disabled=false; }
  }
  async function remove(){
    const o=edit.base, cust=edit.kind==="customer"; if(!o) return;
    if(cust&&S.some(s=>s.type==="Customer"&&s.name===o.name)){ alert(`${o.name} still has connections. Remove those first.`); return; }
    if(!cust&&o.on){ alert("Turn it off and submit that first, then delete it."); return; }
    if(!cust&&C.some(c=>c.policies.some(p=>p.target===o.name))&&S.filter(s=>s.name===o.name).length===1){ alert(`Some customers have a policy for ${o.name}. Clear those on the Policy manipulation tab first.`); return; }
    if(!confirm(`Delete ${cust?o.name:o.name+" "+o.neighbor}? It leaves the routers with the next change control.`)) return;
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
    root.innerHTML=`<div class="toolbar" style="flex-wrap:wrap"><input id="dbSearch" style="flex:1 1 240px" type="search" placeholder="Search customer, provider, AS, address…"/>
      <div class="seg" id="dbSeg" style="flex:none;white-space:nowrap"><button data-view="sessions">Connections</button><button data-view="customers">Customers</button><button data-view="policy">Policy manipulation</button><button data-view="runs">Submissions</button></div>
      <button class="ghost" id="dbRefresh">Refresh</button><button class="ghost" id="dbNew" style="white-space:nowrap"></button>
      <button class="ghost" id="dbCheck" title="Build and check everything without touching CloudVision">Check</button><button class="primary" style="white-space:nowrap" id="dbSubmit" title="Build, check and create a change control; it waits for approval in CloudVision">Submit change control</button></div>
      <div class="health" id="dbHealth"></div><div class="toolbar" id="dbPolBar" style="display:none"><span class="muted" style="font-size:12.5px;flex:1">How each customer's routes are announced. A single provider overrides "All transit" or "All peering".</span>
      <select id="dbTarget" style="padding:6px 9px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font-size:13px"></select></div><div id="dbBody" style="overflow:auto"></div>
      <div class="overlay" id="dbOverlay"><div class="modal"><h2 id="dbTitle"></h2><div class="body"><div id="dbForm"></div><div id="dbErr"></div></div>
      <div class="foot"><button class="ghost danger" id="dbDelete">Delete</button><div style="display:flex;gap:10px"><button class="ghost" id="dbClose">Cancel</button><button class="primary" id="dbSave">Save</button></div></div></div></div>`;
    q("#dbSeg").onclick=e=>{ const b=e.target.closest("button[data-view]"); if(b){ host.route(b.dataset.view); show(root,b.dataset.view); } };
    q("#dbSearch").oninput=draw; q("#dbRefresh").onclick=load; q("#dbNew").onclick=()=>open(view==="customers"?"customer":"session",null);
    q("#dbCheck").onclick=()=>push("check"); q("#dbSubmit").onclick=()=>push("submit"); q("#dbTarget").onchange=draw;
    q("#dbBody").onclick=e=>{ const b=e.target.closest("[data-es],[data-ec]"); if(!b) return; b.dataset.es?open("session",S.find(s=>s.id===b.dataset.es)):open("customer",C.find(c=>c.id===b.dataset.ec)); };
    q("#dbBody").onchange=e=>{ if(e.target.dataset.pc) setPolicy(e.target); };
    const dirty=e=>{ if(edit){ edit.dirty=true; sync(e); } }; q("#dbForm").oninput=dirty; q("#dbForm").onchange=dirty;
    q("#dbClose").onclick=()=>close(); q("#dbSave").onclick=save; q("#dbDelete").onclick=remove; q("#dbOverlay").onmousedown=e=>{ if(e.target===e.currentTarget) close(); };
  }
  function show(el,v){
    if(!root){ root=el; build(); }
    if(["sessions","customers","policy","runs"].includes(v)) view=v;
    q("#dbPolBar").style.display=view==="policy"?"":"none";
    const keep=q("#dbTarget").value; q("#dbTarget").innerHTML=`<option value="">Add a single provider…</option>`+providers().map(n=>`<option${n===keep?" selected":""}>${E(n)}</option>`).join("");
    loaded?draw():load().then(()=>show(el));
  }
  return {start(h){ host=h; }, show, close:()=>close(), test:{ipNum,net,prefixProblem,customerProblems,sessionProblems,suggestTag,fromC,fromS,routers:l=>{ ROUTERS=l; }}};
})();
if(typeof module!=="undefined") module.exports=DiaBgp;
