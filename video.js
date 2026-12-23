/* Video: channels (multicast groups), who gets them, the ports they use and the move off the old switch. Its own program, like
   dia-bgp.js: it only uses the page's sign-in and SharePoint helpers (the `host` object), and an error in here can't stop another
   tab. Data: "Video Channels" and "Video Connections". Nothing is sent to a switch from here yet.
   This file is public: no device names, customer names or addresses in it. They load after sign-in. */
"use strict";
const Video=(()=>{
  const LISTS={channels:"Video Channels",conns:"Video Connections",devices:"Core Devices"};
  const VIEWS={lineups:"Lineups",channels:"Channels",connections:"Connections",switches:"Switches",cutover:"Cutover"};
  const KINDS=["Customer","Off-air","Source","CDN","Equipment","Network"], MODES=["Routed","Access","Trunk"], FILTERS=["None","Lineup only"];
  const STAGES=["Planned","Cabled","Tested","Moved","Verified"];
  let host=null, root=null, view="lineups", loaded=false, missing="", CH=[], CN=[], SW=[], edit=null, wait={};   // wait: lineup ticks not saved yet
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
    const un=c.lineup.filter(g=>!chans.some(x=>x.group===g)); if(un.length) warn.push(`${un.length} not in Channels: ${un.slice(0,4).join(", ")}${un.length>4?"…":""}`);
    if(isVlan(c)){ const k=clashes(c.lineup); if(k.length) warn.push(`${k.length} set${k.length>1?"s":""} of channels share a MAC address, so a receiver of one can get the others: ${k[0].join(", ")}${k.length>1?"…":""}`); }
    return {bad,warn};
  }

  /* ---- the lines this connection needs, for review. Marked lines are still to be proven on a switch. ---- */
  const aclName=c=>"VIDEO_"+c.name.toUpperCase().replace(/[^A-Z0-9]+/g,"_").replace(/^_|_$/g,"").slice(0,40)+"_OUT";
  function config(c){
    const o=[], l=uniq(c.lineup).sort(byGroup), f=c.filter==="Lineup only"&&c.mode==="Routed";
    if(f){ o.push(`ip access-list ${aclName(c)}`); l.forEach((g,i)=>o.push(`   ${(i+1)*10} permit ip any host ${g}`)); o.push(`   ${(l.length+1)*10} permit icmp any any`,`   ${(l.length+2)*10} deny ip any any`,"!"); }
    if(c.mode!=="Routed") o.push(...expand(c.vlans).map(v=>`vlan ${v}`),"!");
    o.push(`interface ${c.port||"<port>"}`,`   description VIDEO: ${c.name}${c.circuit?" "+c.circuit:""}`);
    if(c.mode==="Routed"){
      if(!isVlan(c)) o.push("   no switchport"); if(c.ip) o.push(`   ip address ${c.ip}`);
      if(c.pim){ o.push("   pim ipv4 sparse-mode"); if(c.dr!=="") o.push(`   pim ipv4 dr-priority ${c.dr}`); if(c.border) o.push("   pim ipv4 bsr-border"); }
      if(f) o.push(`   ip access-group ${aclName(c)} out`); l.forEach(g=>o.push(`   ip igmp static-group ${g}`));
    }else if(c.mode==="Access") o.push("   switchport","   switchport mode access",`   switchport access vlan ${c.vlans}`);
    else o.push("   switchport","   switchport mode trunk",`   switchport trunk allowed vlan ${c.vlans.replace(/\s+/g,"")}`);
    o.push(c.up?"   no shutdown":"   shutdown"); return o.join("\n");
  }
  const expand=t=>vlanBad(t)?[]:String(t||"").split(/[\s,]+/).filter(Boolean).flatMap(v=>{ const [a,b]=v.split("-").map(Number); return Array.from({length:(b||a)-a+1},(_,i)=>a+i); });

  /* ---- data ---- */
  const fromCh=f=>({id:String(f.id),group:String(f.Title||"").trim(),name:f.ChannelName||"",source:f.SourceIP||"",from:f.SourceSite||"",rp:f.RP||"",notes:f.Notes||""});
  const toCh=c=>({Title:c.group,ChannelName:c.name,SourceIP:c.source,SourceSite:c.from,RP:c.rp,Notes:c.notes,LastEditor:host.who()});
  const no=v=>/^no$/i.test(String(v||""));
  const fromCn=f=>({id:String(f.id),name:f.Title||"",kind:f.Kind||"Customer",sw:f.Switch||"",port:f.Port||"",mode:f.PortMode||"Routed",vlans:f.Vlans||"",ip:f.OurIP||"",pim:!no(f.PIM),dr:String(f.DRPriority==null?"":f.DRPriority),border:/^yes$/i.test(f.BSRBorder||""),
    filter:f.FilterOut||"None",lineup:uniq(lines(f.Lineup)),up:/^no shut$/i.test(f.PortState||""),circuit:f.Circuit||"",old:f.MovingFrom||"",stage:f.Stage||"Planned",notes:f.Notes||"",by:f.LastEditor||""});
  const toCn=c=>({Title:c.name,Kind:c.kind,Switch:c.sw,Port:c.port,PortMode:c.mode,Vlans:c.vlans,OurIP:c.ip,PIM:c.pim?"Yes":"No",DRPriority:c.dr,BSRBorder:c.border?"Yes":"No",FilterOut:c.filter,Lineup:uniq(c.lineup).sort(byGroup).join("\n"),
    PortState:c.up?"No shut":"Shut",Circuit:c.circuit,MovingFrom:c.old,Stage:c.stage,Notes:c.notes,LastEditor:host.who()});
  async function load(){
    if(Object.keys(wait).length&&!confirm("Lineup changes aren't saved yet. Reload without them?")) return;
    loaded=true; wait={}; missing=""; q("#vdBody").innerHTML=`<div class="muted" style="padding:24px;text-align:center">Loading…</div>`;
    try{ const [a,b,d]=await Promise.all([host.items(LISTS.channels),host.items(LISTS.conns),host.items(LISTS.devices)]);
      CH=a.map(fromCh).sort((x,y)=>byGroup(x.group,y.group)); CN=b.map(fromCn).sort((x,y)=>x.name.localeCompare(y.name));
      SW=d.filter(x=>x.Core==="Video"&&x.Status!=="Retired").map(x=>({name:x.Title,model:x.Platform||"",status:x.Status||""})).sort((x,y)=>x.name.localeCompare(y.name)); }
    catch(e){ missing=/List not found/.test(e.message)?"The Video lists aren't in SharePoint yet. An admin runs scripts/create_video_lists.ps1 once.":"Couldn't load: "+e.message; CH=[]; CN=[]; }
    draw();
  }

  /* ---- views ---- */
  const chip=(l,n,c)=>`<span class="chip ${c||""}" style="cursor:default"><span>${E(l)}</span><span class="n">${n}</span></span>`;
  const empty=(n,t)=>`<tr><td colspan="${n}" class="muted" style="padding:24px;text-align:center">${E(t)}</td></tr>`;
  const issues=x=>(x.bad.length?`<span class="pill Failed" title="${E(x.bad.join("\n"))}">Fix: ${E(x.bad[0])}</span>`:"")+(x.warn.length?` <span class="pill Pending" title="${E(x.warn.join("\n"))}">${E(x.warn[0])}</span>`:"");
  const opts=(l,v)=>l.map(o=>{ const [k,t]=Array.isArray(o)?o:[o,o]; return `<option value="${E(k)}"${String(k)===String(v)?" selected":""}>${E(t)}</option>`; }).join("");
  const SEL='style="padding:6px 9px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-tertiary);color:var(--text-primary);font-size:13px"';
  const receivers=()=>CN.filter(c=>c.mode==="Routed"&&(c.lineup.length||c.kind==="Customer"||c.kind==="CDN"));
  const has=(c,g)=>{ const w=wait[c.id]; return w&&g in w?w[g]:c.lineup.includes(g); };
  const waiting=()=>Object.values(wait).reduce((n,w)=>n+Object.keys(w).length,0);
  let cmpA="", cmpB="", diff=false;
  function draw(){
    root.querySelectorAll("#vdSeg button").forEach(b=>b.classList.toggle("active",b.dataset.view===view));
    const ck=CN.map(c=>connCheck(c,CN,CH)), bad=ck.filter(x=>x.bad.length).length+CH.filter(c=>channelCheck(c,CH).bad.length).length, moving=CN.filter(c=>c.old), n=waiting();
    q("#vdHealth").innerHTML=missing?`<span class="chip warn"><span>${E(missing)}</span></span>`:chip("Channels",CH.length)+chip("Connections",CN.length)+(moving.length?chip("Moved off the old switch",`${moving.filter(c=>STAGES.indexOf(c.stage)>=3).length} of ${moving.length}`,"pend"):"")+(CH.some(c=>!c.rp)?chip("No RP",CH.filter(c=>!c.rp).length,"warn"):"")+(bad?chip("Need fixing",bad,"warn"):"");
    q("#vdNew").style.display=view==="channels"||view==="connections"?"":"none"; q("#vdNew").textContent=view==="channels"?"+ New channel":"+ New connection"; q("#vdNew").disabled=!!missing;
    q("#vdBar").style.display=view==="lineups"?"":"none"; q("#vdSave").disabled=!n; q("#vdSave").textContent=n?`Save lineups (${n})`:"Save lineups"; q("#vdUndo").style.display=n?"":"none";
    const t=(q("#vdSearch").value||"").trim().toLowerCase(), hit=(...x)=>!t||x.join(" ").toLowerCase().includes(t);
    ({lineups:drawLineups,channels:drawChannels,connections:drawConns,switches:drawSwitches,cutover:drawCutover})[view](hit);
  }
  function drawLineups(hit){
    const R=receivers(), names=R.map(c=>[c.id,c.name]); if(!R.some(c=>c.id===cmpA)) cmpA=""; if(!R.some(c=>c.id===cmpB)) cmpB="";
    q("#vdA").innerHTML=opts([["","Everyone"]].concat(names),cmpA); q("#vdB").innerHTML=opts([["","Compare with…"]].concat(names.filter(x=>x[0]!==cmpA)),cmpB); q("#vdB").disabled=!cmpA; q("#vdDiff").checked=diff; q("#vdDiff").disabled=!(cmpA&&cmpB);
    const cols=cmpA?R.filter(c=>c.id===cmpA||c.id===cmpB):R;
    const rows=CH.filter(c=>hit(c.group,c.name,c.source,c.from)&&!(diff&&cmpA&&cmpB&&new Set(cols.map(r=>has(r,c.group))).size<2));
    q("#vdBody").innerHTML=`<table><thead><tr><th>Channel</th>${cols.map(c=>`<th style="white-space:normal;min-width:110px">${E(c.name)}<br><span class="muted">${CH.filter(x=>has(c,x.group)).length} channels</span></th>`).join("")}</tr></thead><tbody>`+(rows.length?rows.map(h=>`<tr><td><b>${E(h.name||h.group)}</b>${h.name?`<br><span class="muted">${E(h.group)}</span>`:""}</td>`
      +cols.map(c=>{ const on=has(c,h.group), w=wait[c.id]&&h.group in wait[c.id]; return `<td${w?' style="background:rgba(255,170,0,.14)"':""}><input type="checkbox" data-lc="${E(c.id)}" data-lg="${E(h.group)}" aria-label="${E((h.name||h.group)+" to "+c.name)}"${on?" checked":""}/></td>`; }).join("")+"</tr>").join(""):empty(cols.length+1,"No channels match."))+"</tbody></table>";
  }
  function drawChannels(hit){
    const rows=CH.filter(c=>hit(c.group,c.name,c.source,c.from,c.rp,c.notes));
    q("#vdBody").innerHTML=`<table><thead><tr><th>Group</th><th>Channel</th><th>Source</th><th>RP</th><th>Sent to</th><th></th><th></th></tr></thead><tbody>`+(rows.length?rows.map(c=>{ const to=CN.filter(x=>x.lineup.includes(c.group)); return `<tr><td><b>${E(c.group)}</b></td><td>${E(c.name)||'<span class="muted">not named</span>'}</td><td>${E(c.source)||"—"}${c.from?`<br><span class="muted">${E(c.from)}</span>`:""}</td><td>${E(c.rp)||"—"}</td><td title="${E(to.map(x=>x.name).join("\n"))}">${to.length||'<span class="muted">nobody</span>'}</td><td>${issues(channelCheck(c,CH))}</td><td><button class="ghost" data-ec="${E(c.id)}">Edit</button></td></tr>`; }).join(""):empty(7,"No channels match."))+"</tbody></table>";
  }
  const state=c=>`<span class="pill ${c.up?"Deployed":"Pending"}">${c.up?"no shut":"shut"}</span>`;
  function connRows(list){
    return list.map(c=>`<tr><td><b>${E(c.name)}</b>${c.circuit?`<br><span class="muted">${E(c.circuit)}</span>`:""}</td><td>${E(c.kind)}</td><td>${E(c.sw)||"—"}<br>${E(c.port)||'<span class="muted">no port</span>'}</td><td>${E(c.mode)}${c.vlans?`<br><span class="muted">VLAN ${E(c.vlans)}</span>`:""}</td><td>${E(c.ip)||"—"}</td><td>${c.lineup.length||"—"}${c.filter==="Lineup only"?`<br><span class="muted">only these</span>`:""}</td><td>${state(c)} ${issues(connCheck(c,CN,CH))}</td><td style="white-space:nowrap"><button class="ghost" data-vn="${E(c.id)}">Config</button> <button class="ghost" data-en="${E(c.id)}">Edit</button></td></tr>`).join(""); }
  const connHead=`<table><thead><tr><th>Name</th><th>Kind</th><th>Switch and port</th><th>Type</th><th>Our address</th><th>Channels</th><th>State</th><th></th></tr></thead><tbody>`;
  function drawConns(hit){ const l=CN.filter(c=>hit(c.name,c.kind,c.sw,c.port,c.vlans,c.ip,c.circuit,c.old,c.lineup.join(" "))); q("#vdBody").innerHTML=connHead+(connRows(l)||empty(8,"No connections match."))+"</tbody></table>"; }
  function drawSwitches(hit){
    const names=uniq(SW.map(s=>s.name).concat(CN.map(c=>c.sw).filter(Boolean)));
    q("#vdBody").innerHTML=names.map(n=>{ const s=SW.find(x=>x.name===n), l=CN.filter(c=>c.sw===n), sfp=l.filter(c=>/^Ethernet([1-9]|[12]\d|3[0-6])$/.test(c.port)).length, left=l.filter(c=>!c.port).length;
      return `<div style="padding:14px 16px 6px;display:flex;gap:10px;align-items:center;flex-wrap:wrap"><b style="font-size:15px">${E(n)}</b><span class="muted">${E(s?[s.model,s.status].filter(Boolean).join(" · "):"not in Core Devices yet")}</span><span class="muted">${l.length} connections${s&&/40YC6/.test(s.model)?` · ${36-sfp} of 36 SFP ports free`:""}${left?` · ${left} without a port`:""}</span>${l.length&&names.length>1?`<select ${SEL} data-mv="${E(n)}" aria-label="Move everything on ${E(n)}">${opts([["","Move everything to…"]].concat(names.filter(x=>x!==n)),"")}</select>`:""}</div>`+connHead+(connRows(l.filter(c=>hit(c.name,c.port,c.ip,c.kind)))||empty(8,"Nothing here."))+"</tbody></table>"; }).join("")||`<div class="muted" style="padding:24px;text-align:center">No video switches in Core Devices yet. Plan them in Device Configurator with the use Video.</div>`;
  }
  function drawCutover(hit){
    const l=CN.filter(c=>c.old&&hit(c.old,c.name,c.sw,c.port,c.stage)).sort((a,b)=>a.old.localeCompare(b.old,undefined,{numeric:true}));
    q("#vdBody").innerHTML=`<table><thead><tr><th>Old port</th><th>Connection</th><th>New switch and port</th><th>Channels to check</th><th>Stage</th><th>Ready?</th><th></th></tr></thead><tbody>`+(l.length?l.map(c=>{ const k=connCheck(c,CN,CH); return `<tr><td>${E(c.old)}</td><td><b>${E(c.name)}</b></td><td>${E(c.sw)||"—"}<br>${E(c.port)||'<span class="muted">no port</span>'}</td><td>${c.lineup.length||"—"}</td><td><select ${SEL} data-st="${E(c.id)}" aria-label="Stage of ${E(c.name)}">${opts(STAGES,c.stage)}</select></td><td>${k.bad.length||k.warn.length?issues(k):'<span class="pill Deployed">Ready</span>'}</td><td><button class="ghost" data-en="${E(c.id)}">Edit</button></td></tr>`; }).join(""):empty(7,"Nothing is moving."))+"</tbody></table>";
  }

  /* ---- forms ---- */
  const fld=(id,l,h,w)=>`<div class="field"${w?' style="grid-column:1/-1"':""}><label for="${id}">${l}</label>${h}</div>`, inp=(id,v,p)=>`<input id="${id}" value="${E(v)}" placeholder="${E(p||"")}"/>`, sel=(id,l,v)=>`<select id="${id}">${opts(l,v)}</select>`;
  const area=(id,v,r)=>`<textarea id="${id}" rows="${r}">${E(v)}</textarea>`, box=(id,l,v)=>`<label style="display:flex;gap:8px;align-items:center;font-size:13px;margin:4px 0"><input type="checkbox" id="${id}"${v?" checked":""}/> ${l}</label>`;
  function open(kind,row){
    edit={kind,row,dirty:false}; const c=row||(kind==="channel"?{group:"",name:"",source:"",from:"",rp:"",notes:""}:{name:"",kind:"Customer",sw:"",port:"",mode:"Routed",vlans:"",ip:"",pim:true,dr:"",border:false,filter:"Lineup only",lineup:[],up:false,circuit:"",old:"",stage:"Planned",notes:""}); edit.base=c;
    q("#vdTitle").textContent=(row?"Edit ":"New ")+kind; q("#vdDelete").style.display=row?"":"none";
    q("#vdForm").innerHTML=kind==="channel"?`<div class="grid">${fld("vd_group","Group",inp("vd_group",c.group,"239.1.1.1"))}${fld("vd_name","Channel name",inp("vd_name",c.name))}${fld("vd_source","Source address",inp("vd_source",c.source))}${fld("vd_from","Where it comes in",inp("vd_from",c.from,"Site or encoder"))}${fld("vd_rp","RP",inp("vd_rp",c.rp))}${fld("vd_notes","Notes",area("vd_notes",c.notes,2),1)}</div>`
      :`<div class="grid">${fld("vd_name","Name",inp("vd_name",c.name))}${fld("vd_kind","Kind",sel("vd_kind",KINDS,c.kind))}${fld("vd_sw","Switch",sel("vd_sw",[["","Not chosen"]].concat(uniq(SW.map(s=>s.name).concat(c.sw||[]))),c.sw))}${fld("vd_port","Port",inp("vd_port",c.port,"Ethernet5 or Vlan100"))}${fld("vd_mode","Type",sel("vd_mode",MODES,c.mode))}${fld("vd_vlans","VLANs",inp("vd_vlans",c.vlans,"Access or trunk only"))}${fld("vd_ip","Our address",inp("vd_ip",c.ip,"10.0.0.1/30"))}${fld("vd_circuit","Circuit",inp("vd_circuit",c.circuit))}
        <div class="field"><label>Multicast routing</label>${box("vd_pim","PIM sparse mode",c.pim)}${box("vd_border","Keep RP announcements out (BSR border)",c.border)}</div>${fld("vd_dr","DR priority",inp("vd_dr",c.dr,"Empty = normal (1)"))}${fld("vd_filter","What may go out",sel("vd_filter",[["Lineup only","Only the channels below"],["None","Anything (no filter)"]],c.filter))}${fld("vd_up","Port state",sel("vd_up",[["","shut"],["1","no shut"]],c.up?"1":""))}
        ${fld("vd_lineup","Channels, one group per line",area("vd_lineup",c.lineup.slice().sort(byGroup).join("\n"),8),1)}${fld("vd_copy","Add another connection's channels",sel("vd_copy",[["","Choose…"]].concat(CN.filter(x=>x.lineup.length&&x!==row).map(x=>[x.id,`${x.name} (${x.lineup.length})`])),""),1)}
        ${fld("vd_old","Moving from (old port)",inp("vd_old",c.old))}${fld("vd_stage","Stage",sel("vd_stage",STAGES,c.stage))}${fld("vd_notes","Notes",area("vd_notes",c.notes,2),1)}</div>`;
    problems(); q("#vdOverlay").classList.add("open");
  }
  const val=id=>q("#vd_"+id).value.trim();
  function read(){
    if(edit.kind==="channel") return {...edit.base,group:val("group"),name:val("name"),source:val("source"),from:val("from"),rp:val("rp"),notes:val("notes")};
    return {...edit.base,name:val("name"),kind:val("kind"),sw:val("sw"),port:val("port").replace(/^(et|eth|ethernet)\s*(?=\d)/i,"Ethernet").replace(/^(po|port-channel)\s*(?=\d)/i,"Port-Channel").replace(/^(vl|vlan)\s*(?=\d)/i,"Vlan"),mode:val("mode"),vlans:val("vlans"),ip:val("ip"),circuit:val("circuit"),pim:q("#vd_pim").checked,border:q("#vd_border").checked,dr:val("dr"),filter:val("filter"),up:val("up")==="1",lineup:uniq(lines(val("lineup"))),old:val("old"),stage:val("stage"),notes:val("notes")};
  }
  function problems(){ const x=read(), k=edit.kind==="channel"?channelCheck(x,CH):connCheck(x,CN,CH); q("#vdErr").innerHTML=k.bad.map(t=>`<div style="color:var(--danger);font-size:13px;margin-top:6px">${E(t)}</div>`).join("")+k.warn.map(t=>`<div style="color:var(--warning);font-size:13px;margin-top:6px">${E(t)}</div>`).join(""); q("#vdSaveRow").disabled=k.bad.length>0; return {x,k}; }
  async function save(){
    const {x,k}=problems(); if(k.bad.length) return; const ch=edit.kind==="channel", old=edit.base.group;
    if(ch&&edit.row&&old!==x.group&&CN.some(c=>c.lineup.includes(old))){ alert(`${old} is in a lineup. Add the new group as its own channel, move the lineups, then delete this one.`); return; }
    q("#vdSaveRow").disabled=true;
    try{ await host.save(ch?LISTS.channels:LISTS.conns,edit.row?x.id:null,ch?toCh(x):toCn(x)); if(!ch&&edit.row) delete wait[x.id]; close(true); await reload(); }catch(e){ alert("Not saved: "+e.message); q("#vdSaveRow").disabled=false; }
  }
  async function reload(){ const w=wait; wait={}; await load(); wait=w; draw(); }
  async function remove(){
    const ch=edit.kind==="channel", x=edit.base, used=ch?CN.filter(c=>c.lineup.includes(x.group)):[];
    if(used.length){ alert(`${x.group} is still sent to ${used.map(c=>c.name).join(", ")}. Take it out of those lineups first.`); return; }
    if(!confirm(`Delete ${ch?x.group:x.name}?`)) return;
    try{ await host.remove(ch?LISTS.channels:LISTS.conns,x.id); delete wait[x.id]; close(true); await reload(); }catch(e){ alert("Not deleted: "+e.message); }
  }
  function close(force){ if(!force&&edit&&edit.dirty&&!confirm("Close without saving?")) return; edit=null; q("#vdOverlay").classList.remove("open"); }
  function showConfig(c){ q("#vdCTitle").textContent=c.name; q("#vdCText").textContent=config(c); q("#vdCfg").classList.add("open"); }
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
    root.innerHTML=`<div class="toolbar" style="flex-wrap:wrap"><input id="vdSearch" style="flex:1 1 240px" type="search" placeholder="Search channel, group, customer, port, address…"/><div class="seg" id="vdSeg" style="white-space:nowrap;max-width:100%;overflow-x:auto">${Object.entries(VIEWS).map(([k,t])=>`<button data-view="${k}">${t}</button>`).join("")}</div><button class="ghost" id="vdRefresh">Refresh</button><button class="primary" id="vdNew" style="white-space:nowrap"></button></div>
      <div class="health" id="vdHealth"></div><div class="toolbar" id="vdBar" style="flex-wrap:wrap"><select ${SEL} id="vdA" aria-label="Connection"></select><select ${SEL} id="vdB" aria-label="Compare with"></select><label style="font-size:13px;display:flex;gap:6px;align-items:center"><input type="checkbox" id="vdDiff"/> Only differences</label><span style="flex:1"></span><button class="ghost" id="vdUndo">Undo changes</button><button class="primary" id="vdSave">Save lineups</button></div>
      <div id="vdBody" style="overflow:auto"></div>
      <div class="overlay" id="vdOverlay"><div class="modal"><h2 id="vdTitle"></h2><div class="body"><div id="vdForm"></div><div id="vdErr"></div></div><div class="foot"><button class="ghost danger" id="vdDelete">Delete</button><div style="display:flex;gap:10px"><button class="ghost" id="vdClose">Cancel</button><button class="primary" id="vdSaveRow">Save</button></div></div></div></div>
      <div class="overlay" id="vdCfg"><div class="modal"><h2 id="vdCTitle"></h2><div class="body"><p class="muted" style="margin:0 0 10px;font-size:13px">For review only, nothing is sent from here yet. The outbound filter, static joins and BSR border still have to be proven on a video switch.</p><pre id="vdCText" style="white-space:pre;overflow:auto;max-height:60vh;margin:0"></pre></div><div class="foot"><span></span><button class="primary" id="vdCClose">Close</button></div></div></div>`;
    q("#vdSeg").onclick=e=>{ const b=e.target.closest("[data-view]"); if(b){ host.route(b.dataset.view); show(root,b.dataset.view); } };
    q("#vdSearch").oninput=draw; q("#vdRefresh").onclick=load; q("#vdNew").onclick=()=>open(view==="channels"?"channel":"connection",null);
    q("#vdA").onchange=e=>{ cmpA=e.target.value; if(!cmpA||cmpA===cmpB) cmpB=""; draw(); }; q("#vdB").onchange=e=>{ cmpB=e.target.value; draw(); }; q("#vdDiff").onchange=e=>{ diff=e.target.checked; draw(); };
    q("#vdUndo").onclick=()=>{ wait={}; draw(); }; q("#vdSave").onclick=saveLineups;
    q("#vdBody").onclick=e=>{ const b=e.target.closest("[data-ec],[data-en],[data-vn]"); if(!b) return; const d=b.dataset; if(d.vn) showConfig(CN.find(c=>c.id===d.vn)); else d.ec?open("channel",CH.find(c=>c.id===d.ec)):open("connection",CN.find(c=>c.id===d.en)); };
    q("#vdBody").onchange=e=>{ const d=e.target.dataset; if(d.st) setStage(e.target); else if(d.mv) moveAll(d.mv,e.target.value); else if(d.lc){ const c=CN.find(x=>x.id===d.lc), w=wait[d.lc]=wait[d.lc]||{}; if(e.target.checked===c.lineup.includes(d.lg)) delete w[d.lg]; else w[d.lg]=e.target.checked; if(!Object.keys(w).length) delete wait[d.lc]; const b=q("#vdBody"), x=b.scrollLeft, y=b.scrollTop; draw(); b.scrollLeft=x; b.scrollTop=y; } };
    const ch=e=>{ if(!edit) return; edit.dirty=true; if(e.type==="change"&&e.target.id==="vd_copy"&&e.target.value){ const s=CN.find(c=>c.id===e.target.value); q("#vd_lineup").value=uniq(lines(val("lineup")).concat(s.lineup)).sort(byGroup).join("\n"); e.target.value=""; } problems(); }; q("#vdForm").oninput=ch; q("#vdForm").onchange=ch;
    q("#vdClose").onclick=()=>close(); q("#vdSaveRow").onclick=save; q("#vdDelete").onclick=remove; q("#vdOverlay").onmousedown=e=>{ if(e.target===e.currentTarget) close(); };
    q("#vdCClose").onclick=()=>q("#vdCfg").classList.remove("open"); q("#vdCfg").onmousedown=e=>{ if(e.target===e.currentTarget) e.currentTarget.classList.remove("open"); };
    window.addEventListener("beforeunload",e=>{ if(waiting()) e.preventDefault(); });
  }
  function show(el,v){ if(!root){ root=el; build(); } if(VIEWS[v]) view=v; loaded?draw():load(); }
  return {start(h){ host=h; }, show, close:()=>close(), test:{groupBad,clashes,channelCheck,connCheck,config,expand,fromCn,toCn,net}};
})();
if(typeof module!=="undefined") module.exports=Video;
