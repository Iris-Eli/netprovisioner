/* Local VLAN: a VLAN on one switch that joins any number of its ports. (Two ports = use Local Patch.) Its own program, like
   dia-bgp.js and video.js: it only uses the page's helpers (the `host` object), and an error in here can't stop another tab.
   Data: "Arista Local VLAN Builder"; the CVaaS-VPWS-Studio-codes pipeline deploys it (pipeline/local_services.py).
   This file is public: no device names, customer names or addresses in it. */
"use strict";
const LocalVlan=(()=>{
  const LIST="Arista Local VLAN Builder", STATUSES=["Planned","Deployed","Disconnected"], SVC=["","EBH","ETH","MGMT","ENT","DIA"];
  let host=null, root=null, ROWS=[], edit=null, P=[], ports=null, loadErr="";
  const E=s=>host.esc(String(s==null?"":s)), q=s=>root.querySelector(s), n=v=>v===""||v==null||isNaN(+v)?null:+v;
  const readPorts=r=>{ try{ const p=JSON.parse(r.Ports||"[]"); return Array.isArray(p)?p:[]; }catch(e){ return []; } };
  const portName=p=>`${p.intf||"?"}.${p.sub??"?"}`;

  /* ---- config: the same lines the pipeline writes (render_vlan) ---- */
  function config(r,pdefs){
    const L=[`vlan ${r.VlanId}`]; if(r.VlanName) L.push("    name "+r.VlanName); L.push("    exit","!");
    readPorts(r).forEach(p=>{
      const name=portName(p), pol=pdefs&&pdefs[p.policer];
      if(pol) L.push(`policy-map type quality-of-service ${p.policer}`,"  class class-default",`    police cir ${pol.cir} Mbps bc ${pol.bc} bytes`,"    exit","  exit");
      L.push("interface  "+name); if(p.policer) L.push("  service-policy type qos input "+p.policer);
      L.push("    description "+(p.desc||`${r.Customer||""} ${r.CID||""}`.trim()),"    vlan id "+r.VlanId);
      L.push(...host.encapLines(p.encap||"match-1-and-pop",p.vlan,p.inner),"    exit");
      if(p.reflector) L.push("monitor ethernet reflectors","    reflector interface "+name,"        direction out","        mac swap","        exit","    exit");
      if(p.lacp) L.push("interface "+name,"    l2-protocol forwarding profile lacp","    exit");
      L.push("!"); });
    return L.join("\n");
  }
  const snap=r=>{ try{ return JSON.parse(r.LastDeployedConfig||"{}")||{}; }catch(e){ return {}; } };
  const showConfig=async r=>host.showConfig("Local VLAN Config",r.CID,[{title:"Switch "+host.devName(r.Device),text:`! Local VLAN ${r.CID}\n!\n`+config(r,await host.policerDefs())}]);
  async function showDiff(r){
    const pd=await host.policerDefs(), s=snap(r), had=Object.keys(s).length>0;
    host.showDiff(r.CID,had?"current intent vs last deployed":"new VLAN, nothing deployed yet",
      [{title:"Switch "+host.devName(r.Device||s.Device)+(had&&r.Device&&s.Device!==r.Device?`  (moved from ${host.devName(s.Device)})`:""),before:had?config({CID:r.CID,Customer:r.Customer,...s},pd):"",after:r.Device?config(r,pd):""}]);
  }

  /* ---- checks: `bad` has to be fixed ---- */
  function check(r,list,all){
    const bad=[], v=n(r.VlanId);
    if(!r.CID) bad.push("Name is needed"); if(!r.Customer) bad.push("Customer is needed"); if(!r.Device) bad.push("Choose a switch");
    if(v===null||v<2||v>4094||v%1) bad.push("VLAN ID is a number from 2 to 4094");
    if(/\s/.test(r.VlanName||"")||(r.VlanName||"").length>32) bad.push("The VLAN name has no spaces and at most 32 characters");
    const same=all.find(x=>x.__id!==r.__id&&x.Status!=="Disconnected"&&x.Device===r.Device&&n(x.VlanId)===v); if(same&&r.Device) bad.push(`VLAN ${v} on this switch is already ${same.CID}`);
    if(!list.length) bad.push("Add at least one port");
    const seen={};
    list.forEach((p,i)=>{ const t=`Port ${i+1}`;
      if(!p.intf) bad.push(`${t}: choose an interface`); if(!p.sub) bad.push(`${t}: sub-interface is needed`);
      if(host.vlanRequired(p.encap)&&!p.vlan) bad.push(`${t}: VLAN tag is needed`);
      if(host.innerRequired(p.encap)&&!p.inner) bad.push(`${t}: inner VLAN tag is needed`);
      const k=portName(p); if(p.intf&&p.sub&&seen[k]) bad.push(`${k} is in the list twice`); seen[k]=1; });
    return bad;
  }

  /* ---- list ---- */
  const pill=r=>`<select class="statusSel ${E(r.Status||"Planned")}" data-st="${E(r.__id)}">`+STATUSES.map(s=>`<option${s===(r.Status||"Planned")?" selected":""}>${s}</option>`).join("")+"</select>";
  function draw(){
    const t=(q("#lvSearch").value||"").trim().toLowerCase();
    const rows=ROWS.filter(r=>!t||(JSON.stringify(r)+" "+host.devName(r.Device)).toLowerCase().includes(t)).sort((a,b)=>host.devName(a.Device).localeCompare(host.devName(b.Device))||a.VlanId-b.VlanId);
    q("#lvBody").innerHTML=rows.map(r=>`<tr class="${r.DeployStatus==="Failed"?"failed":""}" title="${r.DeployStatus==="Failed"?E(r.DeployStatusDetail||"Deploy failed"):""}">
      <td><a href="#" class="cidlink" data-ed="${E(r.__id)}">${E(r.CID)}</a></td><td>${E(r.Customer)}</td><td>${E(host.devName(r.Device))}</td><td>${E(r.VlanId)}${r.VlanName?` <span class="muted">${E(r.VlanName)}</span>`:""}</td>
      <td>${readPorts(r).map(p=>`<div class="muted">${E(portName(p))}${p.desc?" · "+E(String(p.desc).replace(/^"|"$/g,"")):""}</div>`).join("")}</td>
      <td class="stick col-status">${pill(r)}</td><td class="stick col-edit">${r.LastDeployedConfig||r.DeployStatus==="Failed"?`<button class="ghost diffBtn" data-df="${E(r.__id)}">Δ&nbsp;Diff</button> `:""}<button class="ghost editBtn" data-ed="${E(r.__id)}">Edit</button></td></tr>`).join("")
      ||`<tr><td colspan="7" class="muted" style="padding:24px;text-align:center">${E(loadErr||(ROWS.length?"Nothing matches.":"No local VLANs yet."))}</td></tr>`;
  }
  async function refresh(){ loadErr=""; try{ ROWS=await host.rows(); }catch(e){ ROWS=[]; loadErr="Couldn't read the local VLAN list: "+e.message; } draw(); }

  /* ---- form ---- */
  function portRow(p,i){
    const sel=(k,opts)=>`<select data-i="${i}" data-k="${k}">${opts}</select>`, num=(k,ph)=>`<input type="number" data-i="${i}" data-k="${k}" value="${E(p[k])}" placeholder="${ph}">`;
    const o=(v,cur,txt)=>`<option value="${E(v)}"${String(v)===String(cur||"")?" selected":""}>${E(txt||v)}</option>`;
    return `<fieldset><legend>Port ${i+1} <button type="button" class="ghost" data-rm="${i}" style="padding:1px 8px;font-size:11px">Remove</button></legend><div class="grid">
      <div class="field"><label>Interface <span class="req">*</span></label>${sel("intf",host.portOptions(ports,p.intf))}</div>
      <div class="field"><label>Sub-interface <span class="req">*</span></label>${num("sub","e.g. 613")}</div>
      <div class="field"><label>Encapsulation</label>${sel("encap",host.encaps.map(e=>o(e,p.encap||"match-1-and-pop")).join(""))}</div>
      <div class="field"><label>VLAN tag on the port</label>${num("vlan","usually = sub-interface")}</div>
      ${host.innerRequired(p.encap)?`<div class="field"><label>Inner VLAN tag <span class="req">*</span></label>${num("inner","")}</div>`:""}
      <div class="field"><label>Policer</label>${sel("policer",o("","","—")+host.policers().map(x=>o(x,p.policer)).join(""))}</div>
      <div class="field"><label>Description</label><input data-i="${i}" data-k="desc" value="${E(p.desc)}" placeholder="blank = customer and name"></div>
      <div class="field"><label>Options</label><label style="font-weight:400"><input type="checkbox" data-i="${i}" data-k="reflector"${p.reflector?" checked":""}> Reflector</label><label style="font-weight:400"><input type="checkbox" data-i="${i}" data-k="lacp"${p.lacp?" checked":""}> LACP passthrough</label></div>
    </div></fieldset>`;
  }
  const drawPorts=()=>{ q("#lvPorts").innerHTML=P.map(portRow).join(""); };
  async function loadPorts(){ const d=q("#lv_dev").value; ports=d?await host.ports(d):null; drawPorts(); }
  async function open(id){
    const r=ROWS.find(x=>String(x.__id)===String(id))||{}; edit=r;
    q("#lvTitle").textContent=r.__id?"Edit Local VLAN — "+r.CID:"New Local VLAN"; q("#lvErr").textContent="";
    q("#lv_dev").innerHTML=`<option value="">— select device —</option>`+(await host.devices()).map(d=>`<option value="${E(d.serial)}">${E(d.hostname)}</option>`).join("");
    const set=(k,v)=>{ q("#lv_"+k).value=v==null?"":v; };
    set("cid",r.CID); set("cust",r.Customer); set("svc",r.ServiceType); set("dev",r.Device); set("id",r.VlanId); set("name",r.VlanName); set("status",r.Status||"Planned");
    P=readPorts(r); if(!P.length) P=[{encap:"match-1-and-pop"},{encap:"match-1-and-pop"}];
    q("#lvDelete").style.display=r.__id?"":"none"; q("#lvOverlay").classList.add("open"); await loadPorts();
  }
  function form(){
    const g=k=>q("#lv_"+k).value.trim(), clean=p=>{ const o={intf:p.intf||"",sub:n(p.sub),encap:p.encap||"match-1-and-pop"};
      if(n(p.vlan)&&!host.noTag(o.encap)) o.vlan=n(p.vlan); if(host.innerRequired(o.encap)&&n(p.inner)) o.inner=n(p.inner);
      if(p.policer) o.policer=p.policer; if((p.desc||"").trim()) o.desc=p.desc.trim(); if(p.reflector) o.reflector=true; if(p.lacp) o.lacp=true; return o; };
    const list=P.filter(p=>p.intf||p.sub||p.vlan).map(clean);
    return {rec:{CID:g("cid"),Customer:g("cust"),ServiceType:g("svc"),Device:g("dev"),VlanId:n(g("id")),VlanName:g("name"),Ports:JSON.stringify(list)},list};
  }
  async function save(deploy){
    const {rec,list}=form(), st=q("#lv_status").value, bad=check({...rec,__id:edit.__id},list,ROWS); let err=bad.join(". ");
    if(!err&&st!=="Disconnected"){ const u=await host.inUse("lv",edit,rec.Device,list.map(p=>[p.intf,p.sub]),rec.VlanId); if(u.bad.length) err=u.bad.join(". "); else if(u.ask&&!confirm(u.ask)) return; }
    q("#lvErr").textContent=err; if(err) return;
    Object.assign(rec,{Status:deploy?(st==="Disconnected"?st:"Deployed"):st,NeedsDeploy:deploy?"Yes":"No"}); if(rec.Status==="Disconnected") rec.DisconnectedDate=new Date().toISOString();
    try{ await host.save(edit.__id,rec); if(deploy) await host.queue(rec.CID); }catch(e){ q("#lvErr").textContent="Not saved: "+e.message; return; }
    close(); refresh();
  }
  async function del(){
    if(!edit||!edit.__id||!confirm(`Permanently DELETE local VLAN "${edit.CID}"? Use Status = Disconnected for a normal teardown.`)) return;
    try{ if(edit.Status!=="Planned"&&edit.Device) await host.queue(edit.CID,edit.Device); await host.remove(edit.__id); }catch(e){ q("#lvErr").textContent="Delete failed: "+e.message; return; }
    close(); refresh();
  }
  const close=()=>{ edit=null; q("#lvOverlay").classList.remove("open"); };

  function build(){
    root.innerHTML=`<div class="toolbar"><input id="lvSearch" type="search" placeholder="Search local VLANs by name, customer, device, VLAN, port…"/><button class="ghost" id="lvRefresh">Refresh</button>
        <span class="muted" style="flex:1;font-size:12px">A VLAN on ONE switch joining several of its ports. For just two ports use Local Patch.</span><button class="primary" id="lvNew">+ New Local VLAN</button></div>
      <div style="overflow:auto"><table><thead><tr><th>Name</th><th>Customer</th><th>Device</th><th>VLAN</th><th>Ports</th><th class="stick col-status">Status</th><th class="stick col-edit"></th></tr></thead><tbody id="lvBody"></tbody></table></div>
      <div class="overlay" id="lvOverlay"><div class="modal"><h2 id="lvTitle"></h2><div class="body"><div class="grid">
        <div class="field"><label>Name <span class="req">*</span></label><input id="lv_cid" placeholder="Circuit ID or a short name"></div>
        <div class="field"><label>Customer <span class="req">*</span></label><input id="lv_cust" list="dl_customers" autocomplete="off"></div>
        <div class="field"><label>Device <span class="req">*</span></label><select id="lv_dev"></select></div>
        <div class="field"><label>VLAN ID <span class="req">*</span></label><input id="lv_id" type="number" min="2" max="4094"></div>
        <div class="field"><label>VLAN name on switch</label><input id="lv_name" placeholder="optional, no spaces"></div>
        <div class="field"><label>Service Type</label><select id="lv_svc">${SVC.map(s=>`<option value="${s}">${s||"—"}</option>`).join("")}</select></div>
        <div class="field"><label>Status</label><select id="lv_status">${STATUSES.map(s=>`<option>${s}</option>`).join("")}</select></div></div>
        <div id="lvPorts"></div><button type="button" class="ghost" id="lvAdd">+ Add port</button><div id="lvErr" style="color:var(--danger);margin-top:10px"></div></div>
        <div class="foot"><button class="ghost danger" id="lvDelete">Delete VLAN</button><div style="display:flex;gap:8px;margin-left:auto;flex-wrap:wrap"><button class="ghost" id="lvCfg">View config</button><button class="ghost" id="lvCancel">Cancel</button><button class="ghost" id="lvSave">Save</button><button class="primary" id="lvDeploy">Save &amp; Deploy</button></div></div></div></div>`;
    q("#lvSearch").oninput=draw; q("#lvRefresh").onclick=refresh; q("#lvNew").onclick=()=>open(); q("#lvCancel").onclick=close; q("#lvSave").onclick=()=>save(false); q("#lvDeploy").onclick=()=>save(true); q("#lvDelete").onclick=del;
    q("#lvCfg").onclick=()=>showConfig(form().rec); q("#lv_dev").onchange=loadPorts; q("#lvAdd").onclick=()=>{ P.push({encap:"match-1-and-pop"}); drawPorts(); };
    q("#lvOverlay").addEventListener("mousedown",e=>{ if(e.target===e.currentTarget) close(); });
    q("#lvPorts").addEventListener("click",e=>{ const b=e.target.closest("[data-rm]"); if(b){ P.splice(+b.dataset.rm,1); drawPorts(); } });
    q("#lvPorts").addEventListener("input",e=>{ const t=e.target, p=P[t.dataset.i]; if(!p) return; const k=t.dataset.k;
      const follow=k==="sub"&&(p.vlan==null||p.vlan===""||String(p.vlan)===String(p.sub)); p[k]=t.type==="checkbox"?t.checked:t.value;      // the tag follows the sub-interface until it's changed
      if(follow){ p.vlan=t.value; const v=q(`[data-i="${t.dataset.i}"][data-k="vlan"]`); if(v) v.value=t.value; } if(k==="encap") drawPorts(); });
    q("#lvBody").addEventListener("click",e=>{ const d=e.target.closest("[data-df]"), b=e.target.closest("[data-ed]"); if(d||b) e.preventDefault();
      if(d) showDiff(ROWS.find(r=>String(r.__id)===d.dataset.df)); else if(b) open(b.dataset.ed); });
    q("#lvBody").addEventListener("change",async e=>{ const s=e.target.closest("[data-st]"); if(!s) return; const r=ROWS.find(x=>String(x.__id)===s.dataset.st), v=s.value;
      if(!host.confirmStatus(r.CID,r.Status||"Planned",v)){ draw(); return; }
      try{ await host.save(r.__id,{Status:v,NeedsDeploy:v==="Planned"?"No":"Yes",DisconnectedDate:v==="Disconnected"?new Date().toISOString():null}); if(v!=="Planned") await host.queue(r.CID); }catch(err){ alert("Status change failed: "+err.message); }
      refresh(); });
  }
  return {LIST,config,check,readPorts,close,start:h=>{ host=h; },show(el){ if(root!==el){ root=el; build(); } return refresh(); }};
})();
if(typeof module!=="undefined") module.exports=LocalVlan;
