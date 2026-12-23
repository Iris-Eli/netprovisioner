/* Video: channels (multicast groups), who gets them, the ports they use and the move off the old switch. Its own program, like
   dia-bgp.js: it only uses the page's sign-in and SharePoint helpers (the `host` object), and an error in here can't stop another
   tab. Data: "Video Channels", "Video Connections" and "Video Configs". Nothing is sent to a switch from here yet.
   This file is public: no device names, customer names or addresses in it. They load after sign-in. */
"use strict";
const Video=(()=>{
  const LISTS={channels:"Video Channels",conns:"Video Connections",configs:"Video Configs",devices:"Core Devices"};
  const VIEWS={lineups:"Lineups",channels:"Channels",connections:"Connections",configs:"Common configs",cutover:"Cutover"};
  const KINDS=["Customer","Off-air","Source","CDN","Equipment","Network"], MODES=["Routed","Access","Trunk"], FILTERS=["None","Lineup only"];
  const STAGES=["Planned","Cabled","Tested","Moved","Verified"];
  let host=null, root=null, view="lineups", loaded=false, missing="", CH=[], CN=[], SW=[], CF=[], noCf=false, edit=null, wait={};   // wait: lineup ticks not saved yet
  const E=s=>host.esc(String(s==null?"":s)), q=s=>root.querySelector(s);
  const lines=t=>String(t||"").replace(/<[^>]+>/g,"\n").split(/[\s,;]+/).map(x=>x.trim()).filter(Boolean), uniq=l=>[...new Set(l)];

  /* ---- addresses ---- */
  const ip=s=>{ const m=/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(String(s||"").trim()); return m&&m.slice(1).every(x=>+x<256)?m.slice(1).reduce((a,b)=>a*256+ +b,0):null; };
  const net=s=>{ const m=/^(\S+)\/(\d+)$/.exec(String(s||"").trim()), n=m&&ip(m[1]); if(n===null||!m||+m[2]>32) return null; const size=2**(32-m[2]), lo=n-n%size; return {ip:n,len:+m[2],lo,hi:lo+size-1}; };
  const PRIVATE=["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"].map(net), isPrivate=n=>PRIVATE.some(p=>n.lo>=p.lo&&n.hi<=p.hi);
  const byGroup=(a,b)=>(ip(a)||0)-(ip(b)||0);
  const mac=g=>{ const n=ip(g); return n===null?"":String(n%2**23); };     // groups with the same last 23 bits share one MAC address
  const groupBad=g=>{ const n=ip(g); return n===null||n<ip("224.0.0.0")||n>ip("239.255.255.255")?`${g||"Group"} is not a multicast address`:n<=ip("224.0.0.255")?`${g} is reserved for protocols and never routed`:""; };
  function clashes(list){ const m={}; uniq(list).forEach(g=>{ (m[mac(g)]=m[mac(g)]||[]).push(g); }); return Object.values(m).filter(x=>x.length>1); }

  /* ---- checks: `bad` has to be fixed, `warn` is worth knowing ---- */
  function channelCheck(c,all){
    const bad=[], warn=[], g=groupBad(c.group); if(g) bad.push(g);
    if(all.some(x=>x.id!==c.id&&x.group===c.group)) bad.push(`${c.group} is already in the list`);
    if(c.rp&&ip(c.rp)===null) bad.push("The RP is not an address"); if(!c.rp) warn.push("No RP: it can't reach a sparse mode receiver through another router");
    if(c.source&&ip(c.source)===null) bad.push("The source is not an address");
    return {bad,warn};
  }
  const isVlan=c=>/^Vlan\d+$/.test(c.port);
  function vlanBad(t){ return String(t||"").split(/[\s,]+/).filter(Boolean).some(v=>{ const m=/^(\d+)(?:-(\d+))?$/.exec(v); return !m||+m[1]<1||+(m[2]||m[1])>4094||+(m[2]||m[1])< +m[1]; }); }
  function connCheck(c,all,chans,sw){
    const bad=[], warn=[], others=all.filter(x=>x.id!==c.id&&x.sw===c.sw&&c.sw), d=(sw||SW).find(x=>x.name===c.sw), m=/^Ethernet(\d+)(\/\d+)?$/.exec(c.port);
    if(!c.name) bad.push("Name is needed"); if(!c.sw) warn.push("No switch chosen yet");
    if(!c.port){ if(c.sw) warn.push("No port chosen yet"); }
    else if(!m&&!/^Port-Channel\d+$/.test(c.port)&&!isVlan(c)) bad.push("Port: Ethernet5, Ethernet41/1, Port-Channel1 or Vlan100");
    if(m&&d&&/40YC6/.test(d.model)){ const n=+m[1]; if(n>=37&&n<=40) bad.push("Ethernet37 to 40 are not used on the 40YC6"); else if(n>46||n<1) bad.push("The 40YC6 has Ethernet1 to 46"); else if(n>40&&!m[2]) bad.push(`Write it as Ethernet${n}/1`); }
    const o=c.port&&others.find(x=>x.port===c.port); if(o) bad.push(`${c.port} is already used by ${o.name}`);
    if(isVlan(c)&&c.mode!=="Routed") bad.push("A VLAN interface is always routed");
    if(c.mode!=="Routed"){ if(!c.vlans) bad.push("Which VLAN?"); if(c.ip) bad.push("The address belongs on the VLAN interface, as its own connection"); if(c.lineup.length) bad.push("Channels belong on the routed port or VLAN interface"); }
    if(vlanBad(c.vlans)) bad.push("VLANs: numbers from 1 to 4094, like 171,172 or 205-207"); if(c.mode==="Access"&&/[,\s-]/.test(c.vlans)) bad.push("An access port has one VLAN");
    if(c.ip){ const n=net(c.ip); if(!n) bad.push("Our address needs a length, like 10.0.0.1/30");
      else{ if(!isPrivate(n)) warn.push("Our address is public: make sure it is ours"); const x=others.find(y=>{ const k=net(y.ip); return k&&k.lo<=n.hi&&n.lo<=k.hi; }); if(x) bad.push(`${c.ip} overlaps ${x.name} on the same switch`); } }
    else if(c.mode==="Routed"&&c.lineup.length) bad.push("Channels need our address on this port");
    if(c.dr!==""&&!(+c.dr>=0&&+c.dr<=4294967295&&/^\d+$/.test(c.dr))) bad.push("DR priority is a number");
    c.lineup.map(groupBad).filter(Boolean).forEach(x=>bad.push(x));
    if(c.cfg&&!CF.some(t=>t.title===c.cfg&&t.use===useOf(c))) warn.push(`Its common config "${c.cfg}" is gone or is for another type of port`);
    const un=c.lineup.filter(g=>!chans.some(x=>x.group===g)); if(un.length) warn.push(`${un.length} not in Channels: ${un.slice(0,4).join(", ")}${un.length>4?"…":""}`);
    if(isVlan(c)){ const k=clashes(c.lineup); if(k.length) warn.push(`${k.length} set${k.length>1?"s":""} of channels share a MAC address, so a receiver of one can get the others: ${k[0].join(", ")}${k.length>1?"…":""}`); }
    return {bad,warn};
  }

  /* ---- common configs: one text per type of port, filled in from the connection. These are the built-in ones; a row with the same
     title in "Video Configs" replaces it. {field} is filled in, and a line whose field is empty is left out ({field?} may be empty).
     {channel}, {vlan_id} and {rp} repeat their line. A line ending in [if pim], [if border] or [if filter] is only there when that is on. ---- */
  const USES={routed:"Routed port",vlan:"VLAN interface",access:"Access port",trunk:"Trunk port",switch:"Whole switch"}, STATUS=["Draft","Tested","Approved"];
  const FIELDS={name:"connection name",circuit:"circuit",port:"port",ip:"our address",vlans:"VLANs as written",vlan_id:"each VLAN, one line per VLAN",dr:"DR priority",acl:"filter name, made from the connection name",channel:"each channel, one line per channel",shut:"shutdown or no shutdown",
    switch:"switch name",rp_main:"the RP most channels use",rp:"each other RP, one line per channel",rp_group:"the channel that goes with {rp}"};
  const FILTER="ip access-list standard {acl}   [if filter]\n   permit host {channel}   [if filter]\n!   [if filter]\n", MCAST="   pim ipv4 sparse-mode   [if pim]\n   pim ipv4 dr-priority {dr}   [if pim]\n   pim ipv4 bsr-border   [if border]\n   multicast ipv4 boundary {acl} out   [if filter]\n   ip igmp static-group {channel}\n   {shut}";
  const BUILTIN=[
    {title:"Routed handoff",use:"routed",about:"A customer, CDN or partner on its own port with our address on it.",notes:"To prove on a video switch: static joins, BSR border and the outbound filter.",text:FILTER+"interface {port}\n   description VIDEO: {name} {circuit?}\n   no switchport\n   ip address {ip}\n"+MCAST},
    {title:"VLAN interface",use:"vlan",about:"Our address and the channels for a VLAN. The ports that carry the VLAN are their own connections.",notes:"To prove on a video switch: static joins, BSR border and the outbound filter.",text:FILTER+"vlan {vlan_id}\n!\ninterface {port}\n   description VIDEO: {name} {circuit?}\n   ip address {ip}\n"+MCAST},
    {title:"Access port",use:"access",about:"One untagged VLAN: encoders, their management, and sources.",notes:"",text:"vlan {vlan_id}\n!\ninterface {port}\n   description VIDEO: {name} {circuit?}\n   switchport\n   switchport mode access\n   switchport access vlan {vlans}\n   {shut}"},
    {title:"Tagged handoff",use:"trunk",about:"One or more tagged VLANs: off-airs, partners and links to other switches.",notes:"",text:"vlan {vlan_id}\n!\ninterface {port}\n   description VIDEO: {name} {circuit?}\n   switchport\n   switchport mode trunk\n   switchport trunk allowed vlan {vlans}\n   {shut}"},
    {title:"Multicast routing",use:"switch",about:"Turns on multicast routing and says which RP each channel uses. The same on every video switch.",notes:"RPs come from the Channels list.",text:"router multicast\n   ipv4\n      routing\n!\nrouter pim sparse-mode\n   ipv4\n      rp address {rp_main} 224.0.0.0/4\n      rp address {rp} {rp_group}/32"},
    {title:"RP address",use:"switch",about:"The RP itself. Only on the one switch that is the RP.",notes:"The old switch holds this address until the cutover, so it can't be on both.",text:"interface Loopback10\n   description Video RP\n   ip address {rp_main}/32\n   pim ipv4 sparse-mode"}];
  const useOf=c=>c.mode==="Access"?"access":c.mode==="Trunk"?"trunk":isVlan(c)?"vlan":"routed";
  const cfgFor=c=>CF.find(t=>t.title===c.cfg&&t.use===useOf(c))||CF.find(t=>t.use===useOf(c));
  const aclName=c=>"VIDEO_"+c.name.toUpperCase().replace(/[^A-Z0-9]+/g,"_").replace(/^_|_$/g,"").slice(0,40)+"_OUT";
  function templateBad(t){
    const bad=[], un=uniq([...String(t).matchAll(/\{([^{}]*)\}/g)].map(m=>m[1]).filter(f=>!(f.replace(/\?$/,"") in FIELDS))), ifs=uniq([...String(t).matchAll(/\[if ([^\]]*)\]/g)].map(m=>m[1]).filter(f=>!["pim","border","filter"].includes(f)));
    if(!String(t).trim()) bad.push("The config is empty"); if(un.length) bad.push(`Unknown field: ${un.map(f=>`{${f}}`).join(", ")}`); if(ifs.length) bad.push(`Unknown condition: ${ifs.join(", ")}`);
    if(/\b(password|secret|community|(auth|authentication|server|shared)[- ]key|key\s+[078]\s)/i.test(t)) bad.push("Keep passwords, keys and SNMP communities out of here");
    return bad;
  }
  function render(text,v,on){
    return String(text).replace(/\r/g,"").split("\n").flatMap(l=>{
      const m=/^(.*?)\s*\[if (\w+)\]\s*$/.exec(l); if(m){ if(!on[m[2]]) return []; l=m[1]; }
      const f=[...l.matchAll(/\{(\w+)\??\}/g)].map(x=>x[1]), rep=f.find(k=>Array.isArray(v[k])), rows=rep?v[rep].map(x=>typeof x==="object"?{...v,...x}:{...v,[rep]:x}):[v];
      return rows.flatMap(d=>[...l.matchAll(/\{(\w+)\}/g)].some(x=>d[x[1]]===undefined||d[x[1]]==="")?[]:[l.replace(/\{(\w+)\??\}/g,(_,k)=>d[k]===undefined?"":d[k]).trimEnd()]);
    }).join("\n");
  }
  function config(c,text){
    const t=text===undefined?(cfgFor(c)||{}).text||"":text, routed=c.mode==="Routed";
    return render(t,{name:c.name,circuit:c.circuit,port:c.port||"<port>",ip:c.ip||(routed?"<address>":""),vlans:c.vlans.replace(/\s+/g,""),vlan_id:isVlan(c)?[c.port.slice(4)]:expand(c.vlans),dr:c.dr,acl:aclName(c),channel:uniq(c.lineup).sort(byGroup),shut:c.up?"no shutdown":"shutdown",switch:c.sw},
      {pim:routed&&c.pim,border:routed&&c.pim&&c.border,filter:routed&&c.filter==="Lineup only"});
  }
  function switchConfig(name,text){
    const n={}; CH.forEach(c=>{ if(c.rp) n[c.rp]=(n[c.rp]||0)+1; }); const main=Object.keys(n).sort((a,b)=>n[b]-n[a])[0]||"<RP>";
    return render(text,{switch:name||"<switch>",rp_main:main,rp:CH.filter(c=>c.rp&&c.rp!==main).map(c=>({rp:c.rp,rp_group:c.group}))},{});
  }
  const expand=t=>vlanBad(t)?[]:String(t||"").split(/[\s,]+/).filter(Boolean).flatMap(v=>{ const [a,b]=v.split("-").map(Number); return Array.from({length:(b||a)-a+1},(_,i)=>a+i); });

  /* ---- data ---- */
  const fromCh=f=>({id:String(f.id),group:String(f.Title||"").trim(),name:f.ChannelName||"",source:f.SourceIP||"",from:f.SourceSite||"",rp:f.RP||"",notes:f.Notes||""});
  const toCh=c=>({Title:c.group,ChannelName:c.name,SourceIP:c.source,SourceSite:c.from,RP:c.rp,Notes:c.notes,LastEditor:host.who()});
  const no=v=>/^no$/i.test(String(v||""));
  const fromCn=f=>({id:String(f.id),name:f.Title||"",kind:f.Kind||"Customer",sw:f.Switch||"",port:f.Port||"",mode:f.PortMode||"Routed",vlans:f.Vlans||"",ip:f.OurIP||"",pim:!no(f.PIM),dr:String(f.DRPriority==null?"":f.DRPriority),border:/^yes$/i.test(f.BSRBorder||""),
    filter:f.FilterOut||"None",lineup:uniq(lines(f.Lineup)),up:/^no shut$/i.test(f.PortState||""),circuit:f.Circuit||"",old:f.MovingFrom||"",stage:f.Stage||"Planned",notes:f.Notes||"",cfg:f.Config||"",hadCfg:!!f.Config,by:f.LastEditor||""});
  const toCn=c=>({Title:c.name,Kind:c.kind,Switch:c.sw,Port:c.port,PortMode:c.mode,Vlans:c.vlans,OurIP:c.ip,PIM:c.pim?"Yes":"No",DRPriority:c.dr,BSRBorder:c.border?"Yes":"No",FilterOut:c.filter,Lineup:uniq(c.lineup).sort(byGroup).join("\n"),
    PortState:c.up?"No shut":"Shut",Circuit:c.circuit,MovingFrom:c.old,Stage:c.stage,Notes:c.notes,LastEditor:host.who(),...(c.cfg||c.hadCfg?{Config:c.cfg}:{})});
  const fromCf=f=>({id:String(f.id),title:f.Title||"",use:USES[f.UsedFor]?f.UsedFor:"routed",about:f.About||"",text:String(f.Template||"").replace(/\r/g,""),status:STATUS.includes(f.Status)?f.Status:"Draft",notes:f.Notes||"",by:f.LastEditor||""});
  const toCf=c=>({Title:c.title,UsedFor:c.use,About:c.about,Template:c.text,Status:c.status,Notes:c.notes,LastEditor:host.who()});
  const allCf=rows=>BUILTIN.map(b=>{ const x=rows.find(y=>y.title===b.title); return x?{...x,use:b.use,builtin:true}:{...b,id:"",status:"Draft",by:"",builtin:true}; }).concat(rows.filter(x=>!BUILTIN.some(b=>b.title===x.title)));
  async function load(){
    if((Object.keys(wait).length||cfDirty())&&!confirm("Some changes aren't saved yet. Reload without them?")) return;
    loaded=true; wait={}; cf=null; missing=""; q("#vdBody").innerHTML=`<div class="muted" style="padding:24px;text-align:center">Loading…</div>`;
    try{ const [a,b,d]=await Promise.all([host.items(LISTS.channels),host.items(LISTS.conns),host.items(LISTS.devices)]);
      CH=a.map(fromCh).sort((x,y)=>byGroup(x.group,y.group)); CN=b.map(fromCn).sort((x,y)=>x.name.localeCompare(y.name));
      SW=d.filter(x=>x.Core==="Video"&&x.Status!=="Retired").map(x=>({name:x.Title,model:x.Platform||"",status:x.Status||""})).sort((x,y)=>x.name.localeCompare(y.name)); }
    catch(e){ missing=/List not found/.test(e.message)?"The Video lists aren't in SharePoint yet. An admin runs scripts/create_video_lists.ps1 once.":"Couldn't load: "+e.message; CH=[]; CN=[]; }
    try{ CF=allCf((await host.items(LISTS.configs)).map(fromCf)); noCf=false; }catch(e){ CF=allCf([]); noCf=/List not found/.test(e.message)?"list":e.message; }
    draw();
  }

  /* ---- views ---- */
  const chip=(l,n,c)=>`<span class="chip ${c||""}" style="cursor:default"><span>${E(l)}</span><span class="n">${n}</span></span>`;
  const empty=(n,t)=>`<tr><td colspan="${n}" class="muted" style="padding:24px;text-align:center">${E(t)}</td></tr>`;
  const issues=x=>(x.bad.length?`<span class="pill Failed" title="${E(x.bad.join("\n"))}">Fix: ${E(x.bad[0])}</span>`:"")+(x.warn.length?` <span class="pill Pending" title="${E(x.warn.join("\n"))}">${E(x.warn[0])}</span>`:"");
  const opts=(l,v)=>l.map(o=>{ const [k,t]=Array.isArray(o)?o:[o,o]; return `<option value="${E(k)}"${String(k)===String(v)?" selected":""}>${E(t)}</option>`; }).join("");
  const SEL='style="padding:6px 9px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font-size:13px"';
  /* a VLAN interface is known by who is on it: the ports that carry the VLAN (not the big trunks), when there are one or two */
  const carriers=v=>CN.filter(c=>c.mode!=="Routed"&&c.sw===v.sw&&expand(c.vlans).includes(+v.port.slice(4)));
  const label=c=>{ if(!isVlan(c)) return c.name; const l=carriers(c).filter(x=>expand(x.vlans).length<4); return l.length&&l.length<3?l.map(x=>x.name).join(" + "):c.name; };
  const via=c=>c.mode==="Routed"?[]:CN.filter(v=>isVlan(v)&&v.sw===c.sw&&v.lineup.length&&expand(c.vlans).includes(+v.port.slice(4)));
  const receivers=()=>CN.filter(c=>c.mode==="Routed"&&(c.lineup.length||c.kind==="Customer"||c.kind==="CDN"));
  const has=(c,g)=>{ const w=wait[c.id]; return w&&g in w?w[g]:c.lineup.includes(g); };
  const waiting=()=>Object.values(wait).reduce((n,w)=>n+Object.keys(w).length,0);
  let selA="", cmpB="", show_="in", where="", cf=null;      // cf: the common config on screen, with its unsaved text
  const cfDirty=()=>!!(cf&&cf.dirty);
  const cell=(t,sub)=>`<div class="vd-cut" title="${E(t)}">${E(t)}</div>${sub?`<div class="vd-cut muted" title="${E(sub)}">${E(sub)}</div>`:""}`;
  function draw(){
    root.querySelectorAll("#vdSeg button").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
    const bad=CN.filter(c=>connCheck(c,CN,CH).bad.length).length+CH.filter(c=>channelCheck(c,CH).bad.length).length, moving=CN.filter(c=>c.old), n=waiting(), noPort=CN.filter(c=>!c.port).length, noRp=CH.filter(c=>!c.rp).length;
    q("#vdHealth").innerHTML=missing?`<span class="chip warn"><span>${E(missing)}</span></span>`:(bad?chip("Need fixing",bad,"warn"):"")+(view==="connections"&&noPort?chip("Port not chosen",noPort,"pend"):"")+(view==="channels"&&noRp?chip("No RP",noRp,"warn"):"")+(view==="cutover"&&moving.length?chip("Moved off the old switch",`${moving.filter(c=>STAGES.indexOf(c.stage)>=3).length} of ${moving.length}`,"pend"):"");
    q("#vdHealth").style.display=q("#vdHealth").innerHTML?"":"none";
    const nw={channels:"+ New channel",connections:"+ New connection",configs:"+ New config"}[view]; q("#vdNew").style.display=nw?"":"none"; q("#vdNew").textContent=nw||""; q("#vdNew").disabled=!!missing||(view==="configs"&&!!noCf);
    q("#vdSave").style.display=q("#vdUndo").style.display=n?"":"none"; q("#vdSave").textContent=`Save lineups (${n})`; q("#vdSave").disabled=false;
    const t=(q("#vdSearch").value||"").trim().toLowerCase(), hit=(...x)=>!t||x.join(" ").toLowerCase().includes(t);
    ({lineups:drawLineups,channels:drawChannels,connections:drawConns,configs:drawConfigs,cutover:drawCutover})[view](hit);
  }
  /* pick who on the left, tick channels on the right */
  function drawLineups(hit){
    const R=receivers(), ports=R.filter(c=>!isVlan(c)), vl=R.filter(isVlan).sort((a,b)=>label(a).localeCompare(label(b))); if(!R.some(c=>c.id===selA)) selA=(ports[0]||vl[0]||{}).id||""; if(cmpB===selA||!R.some(c=>c.id===cmpB)) cmpB=""; if(!cmpB&&show_==="diff") show_="in";
    const a=R.find(c=>c.id===selA), b=R.find(c=>c.id===cmpB), count=c=>CH.filter(h=>has(c,h.group)).length;
    const item=c=>`<button class="vd-item${c.id===selA?" on":""}" data-pick="${E(c.id)}" title="${E(c.name)}"><span class="vd-cut">${E(label(c))}${isVlan(c)&&!/^vlan/i.test(label(c))?` <span class="muted">${E(c.port)}</span>`:""}</span><span class="${wait[c.id]?"vd-wait":"muted"}">${count(c)}</span></button>`;
    const rows=!a?[]:CH.filter(h=>hit(h.group,h.name,h.source,h.from)&&(show_==="all"||(show_==="diff"?has(a,h.group)!==has(b,h.group):has(a,h.group)||a.lineup.includes(h.group))));
    const tick=(c,h)=>{ const w=wait[c.id]&&h.group in wait[c.id]; return `<td class="vd-tick${w?" vd-changed":""}"><input type="checkbox" data-lc="${E(c.id)}" data-lg="${E(h.group)}" aria-label="${E((h.name||h.group)+" to "+label(c))}"${has(c,h.group)?" checked":""}/></td>`; };
    const keep=q(".vd-list")?q(".vd-list").scrollTop:0;
    q("#vdBody").innerHTML=!a?`<div class="muted" style="padding:24px;text-align:center">Nobody gets channels yet. Add a connection first.</div>`:`<div class="vd-split"><div class="vd-list">${ports.length?`<h4>Own port</h4>${ports.map(item).join("")}`:""}${vl.length?`<h4>On a VLAN</h4>${vl.map(item).join("")}`:""}</div><div class="vd-main"><div class="vd-head"><div class="vd-cut"><b>${E(label(a))}</b> <span class="muted">${count(a)} channels</span></div>
      <div class="seg" id="vdShow"><button data-show="in"${show_==="in"?' class="active"':""}>Its channels</button><button data-show="all"${show_==="all"?' class="active"':""}>All channels</button><button data-show="diff"${show_==="diff"?' class="active"':""}${b?"":" disabled title=\"Choose who to compare with first\""}>Differences</button></div>
      <select ${SEL} id="vdB" aria-label="Compare with">${opts([["","Compare with…"]].concat(ports.concat(vl).filter(c=>c.id!==selA).map(c=>[c.id,label(c)])),cmpB)}</select></div>
      <div class="vd-scroll"><table class="vd-t"><thead><tr><th class="vd-tick">${b?`<span class="vd-cut" title="${E(label(a))}">${E(label(a))}</span>`:""}</th>${b?`<th class="vd-tick"><span class="vd-cut" title="${E(label(b))}">${E(label(b))}</span></th>`:""}<th>Group</th><th>Channel</th><th>Comes from</th></tr></thead><tbody>${rows.length?rows.map(h=>`<tr>${tick(a,h)}${b?tick(b,h):""}<td><b>${E(h.group)}</b></td><td>${h.name?cell(h.name):'<span class="muted">not named</span>'}</td><td>${h.source||h.from?cell([h.from,h.source].filter(Boolean).join(" · ")):'<span class="muted">no source seen</span>'}</td></tr>`).join(""):empty(b?5:4,show_==="diff"?"Both get the same channels.":"No channels here. Choose All channels to add some.")}</tbody></table></div></div></div>`;
    if(q(".vd-list")) q(".vd-list").scrollTop=keep;
  }
  function drawChannels(hit){
    const rows=CH.filter(c=>hit(c.group,c.name,c.source,c.from,c.rp,c.notes));
    q("#vdBody").innerHTML=`<div class="vd-scroll"><table class="vd-t"><thead><tr><th>Group</th><th>Channel</th><th>Comes from</th><th>RP</th><th>Sent to</th><th></th></tr></thead><tbody>`+(rows.length?rows.map(c=>{ const to=CN.filter(x=>x.lineup.includes(c.group)); return `<tr data-ec="${E(c.id)}" tabindex="0"><td><b>${E(c.group)}</b></td><td>${c.name?cell(c.name):'<span class="muted">not named</span>'}</td><td>${c.source||c.from?cell([c.from,c.source].filter(Boolean).join(" · ")):'<span class="muted">no source seen</span>'}</td><td>${E(c.rp)||'<span class="muted">none</span>'}</td><td title="${E(to.map(label).join("\n"))}">${to.length||'<span class="muted">nobody</span>'}</td><td>${issues({bad:channelCheck(c,CH).bad,warn:[]})}</td></tr>`; }).join(""):empty(6,"No channels match."))+"</tbody></table></div>";
  }
  const GROUPS=[["Customer","Customers"],["CDN","CDNs"],["Off-air","Off-airs"],["Source","Other sources"],["Equipment","Our equipment"],["Network","Links to other switches"]];
  const sent=c=>{ const v=via(c); return c.lineup.length?`${c.lineup.length}${c.filter==="Lineup only"?' <span class="muted">filtered</span>':""}`:v.length?`${uniq(v.flatMap(x=>x.lineup)).length} <span class="muted">via ${v.length>1?v.length+" VLANs":E(v[0].port)}</span>`:"—"; };
  function drawConns(hit){
    const names=uniq(SW.map(s=>s.name).concat(CN.map(c=>c.sw).filter(Boolean))); if(where&&!names.includes(where)) where="";
    const all=CN.filter(c=>!where||c.sw===where), l=all.filter(c=>hit(c.name,label(c),c.kind,c.sw,c.port,c.vlans,c.ip,c.circuit,c.old,c.lineup.join(" "))), s=SW.find(x=>x.name===where), used=all.filter(c=>/^Ethernet([1-9]|[12]\d|3[0-6])$/.test(c.port)).length;
    const row=c=>{ const k=connCheck(c,CN,CH), w=k.warn.filter(x=>!/^No (port|switch) chosen/.test(x)); return `<tr data-en="${E(c.id)}" tabindex="0"><td>${cell(label(c),label(c)!==c.name?c.name:c.circuit)}</td><td>${c.port?E(c.port):'<span class="muted">not chosen</span>'}${where||uniq(CN.map(x=>x.sw)).length<2?"":`<div class="vd-cut muted">${E(c.sw)||"no switch"}</div>`}</td><td>${c.mode==="Routed"?(isVlan(c)?"VLAN interface":"Routed"):E(c.mode)}${c.vlans?` <span class="muted" title="VLAN ${E(c.vlans)}">${E(c.vlans.length>12?expand(c.vlans).length+" VLANs":c.vlans)}</span>`:""}</td><td>${E(c.ip)||"—"}</td><td>${sent(c)}</td><td>${k.bad.length?issues({bad:k.bad,warn:[]}):state(c)}${!k.bad.length&&w.length?` <span class="vd-note" title="${E(w.join("\n"))}" aria-label="${E(w.join(". "))}">!</span>`:""}</td><td><button class="ghost vd-s" data-vn="${E(c.id)}">Config</button></td></tr>`; };
    const block=(t,x)=>x.length?`<tr class="vd-g"><td colspan="7">${E(t)} <span class="muted">${x.length}</span></td></tr>`+x.map(row).join(""):"";
    const body=GROUPS.map(([k,t])=>block(t,l.filter(c=>c.kind===k&&!isVlan(c)))).join("")+block("Other",l.filter(c=>!isVlan(c)&&!GROUPS.some(g=>g[0]===c.kind)))+block("VLAN interfaces",l.filter(isVlan).sort((a,b)=>+a.port.slice(4)-b.port.slice(4)));
    q("#vdBody").innerHTML=`<div class="vd-head"><select ${SEL} id="vdWhere" aria-label="Switch">${opts([["","All switches"]].concat(names),where)}</select>${where?`<span class="muted">${E(s?[s.model,s.status].filter(Boolean).join(" · "):"not in Core Devices yet")}${s&&/40YC6/.test(s.model)?` · ${36-used} of 36 SFP ports free`:""}</span><span style="flex:1"></span>${all.length&&names.length>1?`<select ${SEL} data-mv="${E(where)}" aria-label="Move everything on ${E(where)}">${opts([["","Move everything to…"]].concat(names.filter(x=>x!==where)),"")}</select>`:""}`:""}</div>
      <div class="vd-scroll"><table class="vd-t vd-conn"><thead><tr><th>Name</th><th>Port</th><th>Type</th><th>Our address</th><th>Channels</th><th>State</th><th></th></tr></thead><tbody>${body||empty(7,"No connections match.")}</tbody></table></div>`;
  }
  const state=c=>`<span class="pill ${c.up?"Deployed":"Pending"}">${c.up?"no shut":"shut"}</span>`;
  function drawCutover(hit){
    const l=CN.filter(c=>c.old&&hit(c.old,c.name,label(c),c.sw,c.port,c.stage)).sort((a,b)=>isVlan(a)-isVlan(b)||a.old.localeCompare(b.old,undefined,{numeric:true}));
    const row=c=>{ const k=connCheck(c,CN,CH), open=!k.bad.length&&(!c.sw||!c.port); return `<tr data-en="${E(c.id)}" tabindex="0"><td>${E(c.old)}</td><td>${cell(label(c))}</td><td>${c.port?E(c.port):'<span class="muted">not chosen</span>'}<div class="vd-cut muted">${E(c.sw)||"no switch"}</div></td><td>${sent(c)}</td><td>${k.bad.length?issues({bad:k.bad,warn:[]}):open?`<span class="pill Pending">Needs a ${c.sw?"port":"switch"}</span>`:'<span class="pill Deployed">Ready</span>'}</td><td><select ${SEL} data-st="${E(c.id)}" aria-label="Stage of ${E(label(c))}">${opts(STAGES,c.stage)}</select></td></tr>`; };
    const block=(t,x)=>x.length?`<tr class="vd-g"><td colspan="6">${t} <span class="muted">${x.length}</span></td></tr>`+x.map(row).join(""):"";
    q("#vdBody").innerHTML=`<div class="vd-scroll"><table class="vd-t"><thead><tr><th>Old port</th><th>Connection</th><th>New port</th><th>Channels to check</th><th>Ready?</th><th>Stage</th></tr></thead><tbody>${block("Ports",l.filter(c=>!isVlan(c)))+block("VLAN interfaces, moved with their ports",l.filter(isVlan))||empty(6,"Nothing is moving.")}</tbody></table></div>`;
  }

  /* ---- common configs ---- */
  const usedBy=t=>t.use==="switch"?[]:CN.filter(c=>cfgFor(c)===CF.find(x=>x.title===t.title));
  function pickCf(t){ if(cfDirty()&&!confirm("Leave this config without saving?")) return false; cf=t?{was:t,...t,dirty:false,ex:""}:{was:null,id:"",title:"",use:"routed",about:"",text:"",status:"Draft",notes:"",dirty:true,ex:""}; return true; }
  const examples=()=>cf.use==="switch"?uniq(SW.map(s=>s.name)).map(n=>[n,n]):CN.filter(c=>useOf(c)===cf.use).sort((a,b)=>b.lineup.length-a.lineup.length).map(c=>[c.id,label(c)]);
  function previewCf(){
    const ex=examples(); if(!ex.some(x=>x[0]===cf.ex)) cf.ex=(ex[0]||[""])[0];
    const c=CN.find(x=>x.id===cf.ex), bad=cfBad(); q("#vdCfPre").textContent=cf.use==="switch"?switchConfig(cf.ex,cf.text):c?config(c,cf.text):"No connection of this type yet, so there is nothing to show it with.";
    q("#vdCfErr").innerHTML=bad.map(t=>`<div style="color:var(--danger);font-size:13px;margin-top:6px">${E(t)}</div>`).join(""); q("#vdCfSave").disabled=!cf.dirty||bad.length>0||!!noCf; q("#vdCfSave").textContent=cf.dirty?"Save":"Saved";
  }
  function cfBad(){ const b=cf.text===""&&!cf.was?[]:templateBad(cf.text); if(!cf.title.trim()) b.push("Name is needed"); else if(CF.some(x=>x!==cf.was&&x.title.toLowerCase()===cf.title.trim().toLowerCase())) b.push("That name is taken"); if(!cf.was&&!cf.text.trim()) b.push("The config is empty"); return b; }
  function drawConfigs(hit){
    if(!cf) pickCf(CF[0]);
    const st=t=>`<span class="pill ${t.status==="Approved"?"Deployed":t.status==="Tested"?"s-Ready":"Pending"}">${E(t.status)}</span>`, item=t=>`<button class="vd-item${cf.was===t?" on":""}" data-cf="${E(t.title)}"><span class="vd-cut">${E(t.title)}<br><span class="muted">${t.use==="switch"?"Whole switch":`${E(USES[t.use])} · ${usedBy(t).length} use it`}</span></span>${st(t)}</button>`, L=CF.filter(t=>hit(t.title,t.about,t.text,t.notes));
    const n=cf.was?usedBy(cf.was).length:0, own=cf.was&&!cf.was.builtin;
    q("#vdBody").innerHTML=`<div class="vd-split"><div class="vd-list"><h4>For a connection</h4>${L.filter(t=>t.use!=="switch").map(item).join("")||'<p class="muted">None match.</p>'}<h4>For the whole switch</h4>${L.filter(t=>t.use==="switch").map(item).join("")||'<p class="muted">None match.</p>'}</div>
      <div class="vd-main vd-pad" id="vdCf">${noCf?`<p class="vd-info">${noCf==="list"?"These are the starting versions. To edit them, an admin runs scripts/create_video_configs_list.ps1 once.":"Couldn't load saved configs: "+E(noCf)}</p>`:""}
        <div class="vd-two"><div class="field"><label for="vf_title">Name</label><input id="vf_title" value="${E(cf.title)}"${own||!cf.was?"":" readonly"}/></div><div class="field"><label for="vf_use">Used for</label><select id="vf_use"${cf.was?" disabled":""}>${opts(Object.entries(USES),cf.use)}</select></div><div class="field"><label for="vf_status">Status</label><select id="vf_status">${opts(STATUS,cf.status)}</select></div></div>
        <div class="field"><label for="vf_about">When to use it</label><input id="vf_about" value="${E(cf.about)}"/></div>
        <div class="vd-cols"><div><div class="vd-lab"><b>Config</b></div><textarea id="vf_text" class="vd-code" spellcheck="false">${E(cf.text)}</textarea></div><div><div class="vd-lab"><b>Filled in for</b> <select ${SEL} id="vf_ex" aria-label="Example">${opts(examples(),cf.ex)}</select></div><pre id="vdCfPre" class="vd-code"></pre></div></div>
        <details class="vd-help"><summary>Fields you can use</summary><p>A line whose field is empty is left out. Write {circuit?} to keep the line anyway. End a line with [if pim], [if border] or [if filter] to have it only when that is on for the connection.</p><dl>${Object.entries(FIELDS).map(([k,t])=>`<dt>{${k}}</dt><dd>${E(t)}</dd>`).join("")}</dl></details>
        <div class="field"><label for="vf_notes">Notes: tests, open questions, why it is like this</label><textarea id="vf_notes" rows="3">${E(cf.notes)}</textarea></div><div id="vdCfErr"></div>
        <div class="vd-foot"><button class="primary" id="vdCfSave">Save</button><button class="ghost" id="vdCfUndo">Undo</button><span class="muted">${cf.by?`Last saved by ${E(cf.by)}. `:""}${n?`Saving changes what ${n} connection${n>1?"s":""} show${n>1?"":"s"} under Config. Nothing is sent to a switch.`:"Nothing is sent to a switch."}</span><span style="flex:1"></span>${cf.id?`<button class="ghost danger" id="vdCfDel">${own?"Delete":"Back to the starting version"}</button>`:""}</div></div></div>`;
    previewCf();
  }
  async function saveCf(){
    if(cfBad().length) return; const x={...cf,title:cf.title.trim()}, old=cf.was&&cf.was.title;
    if(old&&old!==x.title&&CN.some(c=>c.cfg===old)){ alert(`${old} is chosen on ${CN.filter(c=>c.cfg===old).length} connections. Choose another there before renaming it.`); return; }
    /* a new wording has to be tested again */
    if(cf.was&&cf.was.text!==x.text&&x.status===cf.was.status&&x.status!=="Draft"){ if(!confirm(`The config changed, so its status goes back to Draft. Save it?`)) return; x.status="Draft"; }
    q("#vdCfSave").disabled=true; try{ await host.save(LISTS.configs,x.id||null,toCf(x)); await refreshCf(x.title); }catch(e){ alert("Not saved: "+e.message); previewCf(); }
  }
  async function refreshCf(title){ CF=allCf((await host.items(LISTS.configs)).map(fromCf)); cf=null; pickCf(CF.find(t=>t.title===title)||CF[0]); draw(); }
  async function removeCf(){
    const t=cf.was, n=CN.filter(c=>c.cfg===t.title).length; if(!t.builtin&&n){ alert(`${t.title} is chosen on ${n} connection${n>1?"s":""}. Choose another there first.`); return; }
    if(!confirm(t.builtin?`Go back to the starting version of ${t.title}? The saved text and notes are deleted.`:`Delete ${t.title}?`)) return;
    try{ await host.remove(LISTS.configs,t.id); await refreshCf(t.title); }catch(e){ alert("Not deleted: "+e.message); }
  }

  /* ---- forms ---- */
  const fld=(id,l,h,w)=>`<div class="field"${w?' style="grid-column:1/-1"':""}><label for="${id}">${l}</label>${h}</div>`, inp=(id,v,p)=>`<input id="${id}" value="${E(v)}" placeholder="${E(p||"")}"/>`, sel=(id,l,v)=>`<select id="${id}">${opts(l,v)}</select>`;
  const area=(id,v,r)=>`<textarea id="${id}" rows="${r}">${E(v)}</textarea>`, box=(id,l,v)=>`<label style="display:flex;gap:8px;align-items:center;font-size:13px;margin:4px 0"><input type="checkbox" id="${id}"${v?" checked":""}/> ${l}</label>`;
  function open(kind,row){
    edit={kind,row,dirty:false}; const c=row||(kind==="channel"?{group:"",name:"",source:"",from:"",rp:"",notes:""}:{name:"",kind:"Customer",sw:"",port:"",mode:"Routed",vlans:"",ip:"",pim:true,dr:"",border:false,filter:"Lineup only",lineup:[],up:false,circuit:"",old:"",stage:"Planned",notes:"",cfg:""}); edit.base=c;
    q("#vdTitle").textContent=(row?"Edit ":"New ")+kind; q("#vdDelete").style.display=row?"":"none";
    q("#vdForm").innerHTML=kind==="channel"?`<div class="grid">${fld("vd_group","Group",inp("vd_group",c.group,"239.1.1.1"))}${fld("vd_name","Channel name",inp("vd_name",c.name))}${fld("vd_source","Source address",inp("vd_source",c.source))}${fld("vd_from","Where it comes in",inp("vd_from",c.from,"Site or encoder"))}${fld("vd_rp","RP",inp("vd_rp",c.rp))}${fld("vd_notes","Notes",area("vd_notes",c.notes,2),1)}</div>`
      :`<div class="grid">${fld("vd_name","Name",inp("vd_name",c.name))}${fld("vd_kind","Kind",sel("vd_kind",KINDS,c.kind))}${fld("vd_sw","Switch",sel("vd_sw",[["","Not chosen"]].concat(uniq(SW.map(s=>s.name).concat(c.sw||[]))),c.sw))}${fld("vd_port","Port",inp("vd_port",c.port,"Ethernet5 or Vlan100"))}${fld("vd_mode","Type",sel("vd_mode",MODES,c.mode))}${fld("vd_up","Port state",sel("vd_up",[["","shut"],["1","no shut"]],c.up?"1":""))}
        <div data-for="l2">${fld("vd_vlans","VLANs",inp("vd_vlans",c.vlans,"171,172"))}</div><div data-for="l3">${fld("vd_ip","Our address",inp("vd_ip",c.ip,"10.0.0.1/30"))}</div>${fld("vd_circuit","Circuit",inp("vd_circuit",c.circuit))}<div id="vdCfgPick">${fld("vd_cfg","Common config",`<select id="vd_cfg"></select>`)}</div></div>
        <div data-for="l3"><h4 class="vd-h">Channels</h4><div class="grid">${fld("vd_lineup","One group per line",area("vd_lineup",c.lineup.slice().sort(byGroup).join("\n"),7))}<div>${fld("vd_filter","What may go out",sel("vd_filter",[["Lineup only","Only these channels"],["None","Anything (no filter)"]],c.filter))}${fld("vd_copy","Add another connection's channels",sel("vd_copy",[["","Choose…"]].concat(CN.filter(x=>x.lineup.length&&x!==row).map(x=>[x.id,`${label(x)} (${x.lineup.length})`])),""))}</div></div>
        <details class="vd-help"${c.dr!==""||c.border||!c.pim?" open":""}><summary>Multicast settings</summary><div class="grid"><div class="field">${box("vd_pim","PIM sparse mode",c.pim)}${box("vd_border","Keep RP announcements out (BSR border)",c.border)}</div>${fld("vd_dr","DR priority",inp("vd_dr",c.dr,"Empty = normal (1)"))}</div></details></div>
        <details class="vd-help"${c.old||c.notes?" open":""}><summary>Move and notes</summary><div class="grid">${fld("vd_old","Moving from (old port)",inp("vd_old",c.old))}${fld("vd_stage","Stage",sel("vd_stage",STAGES,c.stage))}${fld("vd_notes","Notes",area("vd_notes",c.notes,2),1)}</div></details>`;
    if(kind==="connection"){ q("#vd_cfg").dataset.v=c.cfg; } applies();
    problems(); q("#vdOverlay").classList.add("open");
  }
  const val=id=>q("#vd_"+id).value.trim();
  /* show only what fits the type; anything filled in stays in sight so it can be cleared */
  function applies(){
    if(edit.kind==="channel") return; const x=read(), l3=x.mode==="Routed", s=q("#vd_cfg"), t=CF.filter(k=>k.use===useOf(x)), now=s.options.length?s.value:s.dataset.v;
    root.querySelectorAll("#vdForm [data-for]").forEach(d=>{ const on=d.dataset.for==="l3"?l3||!!x.ip&&!!d.querySelector("#vd_ip")||x.lineup.length>0&&!!d.querySelector("#vd_lineup"):!l3||!!x.vlans; d.style.display=on?"":"none"; });
    s.innerHTML=opts([["",`Standard${t[0]?`: ${t[0].title}`:""}`]].concat(t.slice(1).map(k=>k.title),now&&!t.some(k=>k.title===now)?[[now,`${now} (not for this type)`]]:[]),now===(t[0]||{}).title?"":now); q("#vdCfgPick").style.display=t.length>1||now?"":"none";
  }
  function read(){
    if(edit.kind==="channel") return {...edit.base,group:val("group"),name:val("name"),source:val("source"),from:val("from"),rp:val("rp"),notes:val("notes")};
    return {...edit.base,name:val("name"),kind:val("kind"),sw:val("sw"),port:val("port").replace(/^(et|eth|ethernet)\s*(?=\d)/i,"Ethernet").replace(/^(po|port-channel)\s*(?=\d)/i,"Port-Channel").replace(/^(vl|vlan)\s*(?=\d)/i,"Vlan"),mode:val("mode"),vlans:val("vlans"),ip:val("ip"),circuit:val("circuit"),pim:q("#vd_pim").checked,border:q("#vd_border").checked,dr:val("dr"),filter:val("filter"),up:val("up")==="1",lineup:uniq(lines(val("lineup"))),old:val("old"),stage:val("stage"),notes:val("notes"),cfg:q("#vd_cfg").options.length?val("cfg"):q("#vd_cfg").dataset.v||""};
  }
  function problems(){ const x=read(), k=edit.kind==="channel"?channelCheck(x,CH):connCheck(x,CN,CH); q("#vdErr").innerHTML=k.bad.map(t=>`<div style="color:var(--danger);font-size:13px;margin-top:6px">${E(t)}</div>`).join("")+k.warn.map(t=>`<div style="color:var(--warning);font-size:13px;margin-top:6px">${E(t)}</div>`).join(""); q("#vdSaveRow").disabled=k.bad.length>0; return {x,k}; }
  async function save(){
    const {x,k}=problems(); if(k.bad.length) return; const ch=edit.kind==="channel", old=edit.base.group;
    if(ch&&edit.row&&old!==x.group&&CN.some(c=>c.lineup.includes(old))){ alert(`${old} is in a lineup. Add the new group as its own channel, move the lineups, then delete this one.`); return; }
    q("#vdSaveRow").disabled=true;
    try{ await host.save(ch?LISTS.channels:LISTS.conns,edit.row?x.id:null,ch?toCh(x):toCn(x)); if(!ch&&edit.row) delete wait[x.id]; close(true); await reload(); }catch(e){ alert("Not saved: "+e.message); q("#vdSaveRow").disabled=false; }
  }
  async function reload(){ const w=wait, k=cf; wait={}; cf=null; await load(); wait=w; if(k&&k.dirty) cf={...k,was:k.was&&CF.find(t=>t.title===k.was.title)||null}; draw(); }
  async function remove(){
    const ch=edit.kind==="channel", x=edit.base, used=ch?CN.filter(c=>c.lineup.includes(x.group)):[];
    if(used.length){ alert(`${x.group} is still sent to ${used.map(c=>c.name).join(", ")}. Take it out of those lineups first.`); return; }
    if(!confirm(`Delete ${ch?x.group:x.name}?`)) return;
    try{ await host.remove(ch?LISTS.channels:LISTS.conns,x.id); delete wait[x.id]; close(true); await reload(); }catch(e){ alert("Not deleted: "+e.message); }
  }
  function close(force){ if(!force&&edit&&edit.dirty&&!confirm("Close without saving?")) return; edit=null; q("#vdOverlay").classList.remove("open"); }
  function showConfig(c){ const t=cfgFor(c); q("#vdCNote").textContent=`From the common config ${t?t.title:""}${t?` (${t.status.toLowerCase()})`:""}. For review only: nothing is sent from here yet.`; q("#vdCOpen").dataset.cf=t?t.title:""; q("#vdCTitle").textContent=label(c); q("#vdCText").textContent=config(c); q("#vdCfg").classList.add("open"); }
  async function saveLineups(){
    q("#vdSave").disabled=true;
    for(const id of Object.keys(wait)){ const c=CN.find(x=>x.id===id); if(!c){ delete wait[id]; continue; }
      const l=c.lineup.filter(g=>wait[id][g]!==false).concat(Object.keys(wait[id]).filter(g=>wait[id][g]&&!c.lineup.includes(g))), n={...c,lineup:l};
      const bad=connCheck(n,CN,CH).bad; if(l.length>c.lineup.length&&bad.length){ alert(`${c.name}: ${bad[0]}. Its changes are not saved.`); continue; }
      try{ await host.save(LISTS.conns,id,{Lineup:l.sort(byGroup).join("\n"),LastEditor:host.who()}); c.lineup=l; delete wait[id]; }catch(e){ alert(`${c.name} not saved: ${e.message}`); } }
    draw();
  }
  async function setStage(el){
    const c=CN.find(x=>x.id===el.dataset.st), s=el.value, k=connCheck(c,CN,CH);
    if(STAGES.indexOf(s)>=3&&(k.bad.length||!c.sw||!c.port)){ alert(`${c.name} isn't ready: ${k.bad[0]||"it needs a switch and a port"}`); draw(); return; }
    el.disabled=true; try{ await host.save(LISTS.conns,c.id,{Stage:s,LastEditor:host.who()}); c.stage=s; }catch(e){ alert("Not saved: "+e.message); } draw();
  }
  /* fold one switch into another: ports that are taken there, or can't exist there, are left empty to be chosen */
  async function moveAll(from,to){
    const l=CN.filter(c=>c.sw===from), moved=[]; if(!to) return;
    l.forEach(c=>{ const n={...c,sw:to}, rest=CN.filter(x=>x.sw===to).concat(moved); if(rest.some(x=>x.port&&x.port===n.port)) n.port=""; moved.push(n); });
    const clash=moved.filter(n=>net(n.ip)&&CN.some(x=>{ const a=net(n.ip), b=x.sw===to&&net(x.ip); return b&&a.lo<=b.hi&&b.lo<=a.hi; }));
    if(clash.length){ alert(`Not moved: ${clash.map(c=>c.name).join(", ")} would overlap an address on ${to}.`); draw(); return; }
    const open=moved.filter((n,i)=>l[i].port&&!n.port).length;
    if(!confirm(`Plan all ${l.length} connections of ${from} on ${to}?${open?`\n\n${open} need a new port: theirs is taken on ${to}.`:""}\n\nThis changes the plan only, nothing on a switch.`)){ draw(); return; }
    try{ for(const n of moved) await host.save(LISTS.conns,n.id,{Switch:n.sw,Port:n.port,LastEditor:host.who()}); }catch(e){ alert("Stopped part way: "+e.message); }
    await reload();
  }
  function build(){
    root.innerHTML=`<style>
      #tab-video .vd-cut{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0} #tab-video .vd-t{table-layout:fixed;min-width:820px} #tab-video .vd-t th,#tab-video .vd-t td{padding:7px 12px;overflow:hidden;text-overflow:ellipsis} #tab-video .vd-t td .muted{font-size:12px}
      #tab-video .vd-scroll{overflow:auto;max-height:calc(100vh - 270px)} #tab-video .vd-head{display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:10px 14px;border-bottom:1px solid var(--border-color)} #tab-video .vd-head>.vd-cut{flex:1 1 180px} #tab-video .vd-head select{max-width:230px}
      #tab-video .vd-g td{background:var(--bg-tertiary);font-weight:600;font-size:12.5px;position:sticky;top:31px;z-index:2} #tab-video .vd-g:hover td{background:var(--bg-tertiary);cursor:default}
      #tab-video .vd-conn th:nth-child(1){width:28%} #tab-video .vd-conn th:nth-child(6){width:15%} #tab-video .vd-conn th:nth-child(7){width:88px}
      #tab-video .vd-tick{width:52px;text-align:center} #tab-video th.vd-tick:has(.vd-cut){width:120px} #tab-video th.vd-tick .vd-cut{display:block} #tab-video .vd-changed{background:rgba(255,170,0,.14)} #tab-video .vd-wait{color:var(--warning);font-weight:700}
      #tab-video .vd-note{display:inline-block;width:17px;height:17px;line-height:17px;text-align:center;border-radius:50%;background:rgba(255,170,0,.14);color:var(--warning);font-size:11px;font-weight:700} #tab-video .vd-s{padding:4px 10px;font-size:12.5px}
      #tab-video .vd-split{display:flex;align-items:stretch} #tab-video .vd-list{flex:0 0 270px;border-right:1px solid var(--border-color);padding:6px 8px;overflow:auto;max-height:calc(100vh - 215px)} #tab-video .vd-list h4{margin:12px 8px 6px;font-size:12px;color:var(--text-tertiary);font-weight:600} #tab-video .vd-list p{margin:4px 8px;font-size:13px}
      #tab-video .vd-item{display:flex;width:100%;gap:8px;justify-content:space-between;align-items:center;text-align:left;background:transparent;border:0;border-radius:8px;color:var(--text-primary);padding:7px 8px;font-size:13px;line-height:1.45;cursor:pointer} #tab-video .vd-item:hover{background:var(--bg-hover)} #tab-video .vd-item.on{background:var(--bg-tertiary);box-shadow:inset 3px 0 0 var(--accent-primary)}
      #tab-video .vd-main{flex:1;min-width:0} #tab-video .vd-pad{padding:16px} #tab-video .vd-two{display:grid;grid-template-columns:2fr 1fr 1fr;gap:12px} #tab-video .vd-cols{display:grid;grid-template-columns:1fr 1fr;gap:12px;margin-bottom:12px} #tab-video .vd-cols>div{min-width:0} #tab-video .vd-lab{display:flex;gap:10px;align-items:center;min-height:36px;margin-bottom:6px;font-size:13px} #tab-video .vd-lab select{min-width:0;flex:1}
      #tab-video .vd-code{box-sizing:border-box;width:100%;height:340px;margin:0;padding:10px 12px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-primary);color:var(--text-primary);font:12.5px/1.5 ui-monospace,Menlo,Consolas,monospace;white-space:pre;overflow:auto;resize:vertical}
      #tab-video .vd-help{margin:4px 0 14px;font-size:13px} #tab-video .vd-help summary{cursor:pointer;color:var(--text-secondary);font-weight:600;margin-bottom:8px} #tab-video .vd-help dl{display:grid;grid-template-columns:auto 1fr auto 1fr;gap:4px 12px;margin:0} #tab-video .vd-help dt{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--accent-secondary)} #tab-video .vd-help dd{margin:0;color:var(--text-secondary)}
      #tab-video .vd-h{margin:8px 0 10px;font-size:14px} #tab-video .vd-foot{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-top:12px;font-size:13px} #tab-video .vd-info{margin:0 0 14px;padding:10px 12px;border-radius:8px;background:rgba(255,170,0,.14);color:var(--warning);font-size:13px}
      @media(max-width:900px){ #tab-video .vd-split{flex-direction:column} #tab-video .vd-list{flex:none;max-height:210px;border-right:0;border-bottom:1px solid var(--border-color)} #tab-video .vd-cols,#tab-video .vd-two{grid-template-columns:1fr} #tab-video .vd-help dl{grid-template-columns:auto 1fr} }
      </style><div class="toolbar" style="flex-wrap:wrap"><div class="seg" id="vdSeg" style="white-space:nowrap;max-width:100%;overflow-x:auto">${Object.entries(VIEWS).map(([k,t])=>`<button data-view="${k}">${t}</button>`).join("")}</div><input id="vdSearch" style="flex:1 1 220px" type="search" placeholder="Search"/><button class="ghost" id="vdUndo">Undo changes</button><button class="primary" id="vdSave">Save lineups</button><button class="ghost" id="vdRefresh">Refresh</button><button class="primary" id="vdNew" style="white-space:nowrap"></button></div>
      <div class="health" id="vdHealth" style="padding-bottom:12px"></div><div id="vdBody"></div>
      <div class="overlay" id="vdOverlay"><div class="modal"><h2 id="vdTitle"></h2><div class="body"><div id="vdForm"></div><div id="vdErr"></div></div><div class="foot"><button class="ghost danger" id="vdDelete">Delete</button><div style="display:flex;gap:10px"><button class="ghost" id="vdClose">Cancel</button><button class="primary" id="vdSaveRow">Save</button></div></div></div></div>
      <div class="overlay" id="vdCfg"><div class="modal"><h2 id="vdCTitle"></h2><div class="body"><p class="muted" id="vdCNote" style="margin:0 0 10px;font-size:13px"></p><pre id="vdCText" style="white-space:pre;overflow:auto;max-height:60vh;margin:0"></pre></div><div class="foot"><button class="ghost" id="vdCOpen">Open the common config</button><button class="primary" id="vdCClose">Close</button></div></div></div>`;
    q("#vdSeg").onclick=e=>{ const b=e.target.closest("[data-view]"); if(b){ host.route(b.dataset.view); show(root,b.dataset.view); } };
    q("#vdSearch").oninput=draw; q("#vdRefresh").onclick=load; q("#vdNew").onclick=()=>{ if(view==="configs"){ if(pickCf(null)){ draw(); q("#vf_title").focus(); } } else open(view==="channels"?"channel":"connection",null); };
    q("#vdUndo").onclick=()=>{ wait={}; draw(); }; q("#vdSave").onclick=saveLineups;
    const go=e=>{ const t=e.target, b=t.closest("[data-vn],[data-pick],[data-show],[data-cf],#vdCfSave,#vdCfUndo,#vdCfDel"); if(b){ const d=b.dataset;
        if(d.vn) showConfig(CN.find(c=>c.id===d.vn)); else if(d.pick){ selA=d.pick; if(cmpB===selA) cmpB=""; draw(); q(".vd-scroll").scrollTop=0; } else if(d.show){ show_=d.show; draw(); } else if(d.cf){ if(pickCf(CF.find(x=>x.title===d.cf))) draw(); }
        else if(b.id==="vdCfSave") saveCf(); else if(b.id==="vdCfDel") removeCf(); else if(!cf.dirty||confirm("Drop these changes?")){ const w=cf.was; cf=null; pickCf(w||CF[0]); draw(); } return; }
      if(t.closest("select,input,button")) return; const r=t.closest("tr[data-ec],tr[data-en]"); if(r) r.dataset.ec?open("channel",CH.find(c=>c.id===r.dataset.ec)):open("connection",CN.find(c=>c.id===r.dataset.en)); };
    q("#vdBody").onclick=go; q("#vdBody").onkeydown=e=>{ if(e.key==="Enter"&&e.target.matches("tr[tabindex]")) go(e); };
    q("#vdBody").oninput=e=>{ const k=/^vf_(title|about|text|notes|status|use)$/.exec(e.target.id); if(!k||!cf) return; cf[k[1]]=e.target.value; cf.dirty=true; if(k[1]==="use"){ cf.ex=""; const x=examples(); q("#vf_ex").innerHTML=opts(x,""); } previewCf(); };
    q("#vdBody").onchange=e=>{ const d=e.target.dataset, i=e.target.id; if(i==="vdB"){ cmpB=e.target.value; draw(); } else if(i==="vdWhere"){ where=e.target.value; draw(); } else if(i==="vf_ex"){ cf.ex=e.target.value; previewCf(); } else if(d.st) setStage(e.target); else if(d.mv) moveAll(d.mv,e.target.value); else if(d.lc){ const c=CN.find(x=>x.id===d.lc), w=wait[d.lc]=wait[d.lc]||{}; if(e.target.checked===c.lineup.includes(d.lg)) delete w[d.lg]; else w[d.lg]=e.target.checked; if(!Object.keys(w).length) delete wait[d.lc]; const y=q(".vd-main .vd-scroll").scrollTop; draw(); q(".vd-main .vd-scroll").scrollTop=y; const f=[...root.querySelectorAll("[data-lc]")].find(x=>x.dataset.lc===d.lc&&x.dataset.lg===d.lg); if(f) f.focus({preventScroll:true}); } };
    const ch=e=>{ if(!edit) return; edit.dirty=true; if(e.type==="change"&&e.target.id==="vd_copy"&&e.target.value){ const s=CN.find(c=>c.id===e.target.value); q("#vd_lineup").value=uniq(lines(val("lineup")).concat(s.lineup)).sort(byGroup).join("\n"); e.target.value=""; } applies(); problems(); }; q("#vdForm").oninput=ch; q("#vdForm").onchange=ch;
    q("#vdClose").onclick=()=>close(); q("#vdSaveRow").onclick=save; q("#vdDelete").onclick=remove; q("#vdOverlay").onmousedown=e=>{ if(e.target===e.currentTarget) close(); };
    q("#vdCClose").onclick=()=>q("#vdCfg").classList.remove("open"); q("#vdCOpen").onclick=e=>{ const t=CF.find(x=>x.title===e.target.dataset.cf); if(t&&pickCf(t)){ q("#vdCfg").classList.remove("open"); host.route("configs"); show(root,"configs"); } }; q("#vdCfg").onmousedown=e=>{ if(e.target===e.currentTarget) e.currentTarget.classList.remove("open"); };
    window.addEventListener("beforeunload",e=>{ if(waiting()||cfDirty()) e.preventDefault(); });
  }
  function show(el,v){ if(!root){ root=el; build(); } if(v==="switches") v="connections"; if(VIEWS[v]) view=v; loaded?draw():load(); }
  return {start(h){ host=h; }, show, close:()=>close(), test:{render,templateBad,BUILTIN,groupBad,clashes,channelCheck,connCheck,config,expand,fromCn,toCn,net}};
})();
if(typeof module!=="undefined") module.exports=Video;
