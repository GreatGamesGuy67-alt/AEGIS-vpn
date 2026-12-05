const $=id=>document.getElementById(id),FIVE_DAYS=432e6,RISKY=/\.(exe|bat|cmd|vbs|ps1|scr|msi|dll|hta|jar|lnk|iso|docm|xlsm|pptm)$/i,DOUBLE=/\.[a-z0-9]{2,4}\.(exe|bat|cmd|vbs|ps1|scr|js|hta)$/i,EICAR="X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";let state={role:"Guest",vpn:false,alerts:[],reports:[]};function pushAlert(msg,type="info"){
  const el=document.createElement("div");
  el.className=`alert-toast ${type}`;
  el.textContent=msg;
  $("alertHub").appendChild(el);
  setTimeout(()=>el.remove(),4000);
  state.alerts.unshift({ts:Date.now(),msg,type});
  renderAlerts();
}function renderAlerts(){
  const box=$("alertHistoryList");
  if(!state.alerts.length){box.className="list-box empty";box.textContent="No alerts recorded.";return;}
  box.className="list-box";
  box.innerHTML="";
  state.alerts.slice(0,25).forEach(a=>{
    const d=document.createElement("div");
    d.className=`list-item ${a.type}`;
    d.textContent=`[${new Date(a.ts).toLocaleTimeString()}] ${a.msg}`;
    box.appendChild(d);
  });
}async function checkOwnerPass(pw){
  if(!pw)return false;
  try{
    const pool=await loadPool("Owner_Password");
    if(!pool||pool.error||!pool.data)return false;
    if(pool.data.RawData&&pool.data.salt){
      const[ivB64,cB64]=pool.data.RawData.split(":");
      const key=await _deriveKey(pw,_fromBase64(pool.data.salt));
      await crypto.subtle.decrypt({name:"AES-GCM",iv:_fromBase64(ivB64)},key,_fromBase64(cB64));
      return true;
    }
    const stored=pool.data.Owner_Password??pool.data.password??pool.data.value;
    return typeof stored==="string"&&stored===pw;
  }catch{return false;}
}async function logReport(type,details,severity="info",url=""){
  const now=Date.now();
  state.reports=state.reports.filter(r=>now-r.ts<FIVE_DAYS);
  state.reports.unshift({ts:now,type,details,severity,url});
  localStorage.setItem("aegis_reports",JSON.stringify(state.reports));
  renderReports();
  try{await savePool("Aegis_Reports",{items:state.reports.slice(0,100)});}catch{}
}async function syncReports(){
  const now=Date.now();
  try{
    const remote=await loadPool("Aegis_Reports");
    if(remote&&remote.data&&Array.isArray(remote.data.items)){
      state.reports=remote.data.items.filter(r=>now-r.ts<FIVE_DAYS);
      localStorage.setItem("aegis_reports",JSON.stringify(state.reports));
      renderReports();
      return;
    }
  }catch{}
  state.reports=JSON.parse(localStorage.getItem("aegis_reports")||"[]").filter(r=>now-r.ts<FIVE_DAYS);
  renderReports();
}function renderReports(){
  const tb=$("reportsTableBody");
  tb.innerHTML="";
  state.reports.forEach(r=>{
    const tr=document.createElement("tr"),t1=document.createElement("td"),t2=document.createElement("td"),t3=document.createElement("td"),t4=document.createElement("td");
    t1.textContent=new Date(r.ts).toLocaleString();
    t2.textContent=r.type;
    t3.textContent=r.details+" ";
    if(r.url){
      const a=document.createElement("a");
      a.href=r.url;
      a.target="_blank";
      a.rel="noopener noreferrer";
      a.textContent="[Open Shared File]";
      t3.appendChild(a);
    }
    t4.className=`sev-${r.severity}`;
    t4.textContent=r.severity.toUpperCase();
    tr.append(t1,t2,t3,t4);
    tb.appendChild(tr);
  });
}async function inspectFile(file){
  const name=file.webkitRelativePath||file.name;
  let threat=null;
  if(DOUBLE.test(name))threat="Double-extension executable disguise";
  else if(RISKY.test(name))threat="High-risk executable or macro extension";
  if(!threat&&file.size<2097152){
    const txt=await file.slice(0,65536).text();
    if(txt.includes(EICAR))threat="EICAR Antivirus Test File";
    else if(/WScript\.Shell|powershell\s+-e|eval\(atob\(/i.test(txt))threat="Suspicious embedded script";
  }
  return{name,threat};
}async function handleReportUpload(fileList){
  const files=Array.from(fileList||[]);
  if(!files.length)return;
  $("uploadStatusBar").classList.remove("hidden");
  for(let i=0;i<files.length;i++){
    const f=files[i];
    $("uploadProgressFill").style.width=`${Math.round(((i+1)/files.length)*100)}%`;
    const{name,threat}=await inspectFile(f);
    let url="";
    try{
      const res=await uploadFile(f);
      if(res&&res.url)url=res.url.startsWith("http")?res.url:`${SERVER_URL}${res.url}`;
    }catch{}
    if(threat){
      pushAlert(`Threat uploaded: ${name} (${threat})`,"danger");
      await logReport("THREAT_SHARE",`${name} - ${threat}`,"danger",url);
    }else{
      await logReport("FILE_SHARE",`${name} shared`,"info",url);
    }
  }
  pushAlert(`Uploaded ${files.length} file(s)`,"info");
}async function handleLocalScan(fileList){
  const files=Array.from(fileList||[]);
  if(!files.length)return;
  $("scanProgressWrap").classList.remove("hidden");
  const box=$("scanResultsList");
  box.className="list-box";
  box.innerHTML="";
  for(let i=0;i<files.length;i++){
    const f=files[i];
    $("scanProgressFill").style.width=`${Math.round(((i+1)/files.length)*100)}%`;
    const{name,threat}=await inspectFile(f);
    const row=document.createElement("div");
    row.className=`list-item ${threat?"danger":"ok"}`;
    row.textContent=`${name}: ${threat?"THREAT ("+threat+")":"CLEAN"}`;
    box.appendChild(row);
    if(threat){
      pushAlert(`Scan detected threat in ${name}`,"danger");
      await logReport("SCAN_THREAT",`${name} - ${threat}`,"danger");
    }
  }
  pushAlert(`Scanned ${files.length} file(s)`,"info");
}function readDroppedEntry(entry,out){
  return new Promise(res=>{
    if(entry.isFile)entry.file(f=>{out.push(f);res();},()=>res());
    else if(entry.isDirectory){
      entry.createReader().readEntries(async entries=>{
        for(const e of entries)await readDroppedEntry(e,out);
        res();
      },()=>res());
    }else res();
  });
}async function extractDropped(dt){
  const out=[];
  if(dt.items){
    for(const item of dt.items){
      const entry=item.webkitGetAsEntry&&item.webkitGetAsEntry();
      if(entry)await readDroppedEntry(entry,out);
    }
  }
  return out.length?out:Array.from(dt.files||[]);
}async function auditPrivacy(){
  const apis=["geolocation","notifications","camera","microphone","clipboard-read"],tb=$("privacyTableBody");
  tb.innerHTML="";
  for(const api of apis){
    let st="unsupported";
    try{st=(await navigator.permissions.query({name:api})).state;}catch{}
    const tr=document.createElement("tr"),c1=document.createElement("td"),c2=document.createElement("td"),c3=document.createElement("td");
    c1.textContent=api.toUpperCase();
    c2.textContent=st;
    c3.textContent=st==="granted"?"Review / Restrict":"Protected";
    tr.append(c1,c2,c3);
    tb.appendChild(tr);
  }
}function genPassword(){
  const base="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789",syms="!@#$%^&*_-+=?~",chars=$("passSymbolsCheck").checked?base+syms:base,arr=new Uint32Array(24);
  crypto.getRandomValues(arr);
  $("generatedPassOutput").value=Array.from(arr,n=>chars[n%chars.length]).join("");
}function enterWorkspace(role){
  state.role=role;
  $("roleBadge").textContent=role;
  $("authGate").classList.add("hidden");
  $("appShell").classList.remove("hidden");
  genPassword();
  syncReports();
  auditPrivacy();
  pushAlert(`Authenticated in ${role} mode`,"info");
}
$("tabGuest").onclick=()=>{
  $("tabGuest").classList.add("active");
  $("tabAdmin").classList.remove("active");
  $("guestForm").classList.remove("hidden");
  $("adminForm").classList.add("hidden");
  $("authError").classList.add("hidden");
};
$("tabAdmin").onclick=()=>{
  $("tabAdmin").classList.add("active");
  $("tabGuest").classList.remove("active");
  $("adminForm").classList.remove("hidden");
  $("guestForm").classList.add("hidden");
  $("authError").classList.add("hidden");
};
$("guestForm").onsubmit=e=>{e.preventDefault();enterWorkspace("Guest");};
$("adminForm").onsubmit=async e=>{
  e.preventDefault();
  const err=$("authError");
  err.classList.remove("hidden");
  err.textContent="Verifying Owner_Password...";
  if(await checkOwnerPass($("adminPassInput").value)){
    err.classList.add("hidden");
    enterWorkspace("Admin");
  }else{
    err.textContent="Invalid Owner_Password.";
    pushAlert("Failed Admin sign-in attempt","warn");
  }
};
$("logoutBtn").onclick=()=>{
  $("adminPassInput").value="";
  $("appShell").classList.add("hidden");
  $("authGate").classList.remove("hidden");
};
$("mainNav").onclick=e=>{
  const btn=e.target.closest(".nav-btn");
  if(!btn)return;
  document.querySelectorAll(".nav-btn").forEach(b=>b.classList.remove("active"));
  document.querySelectorAll(".view").forEach(v=>v.classList.add("hidden"));
  btn.classList.add("active");
  $(btn.dataset.view).classList.remove("hidden");
};
$("vpnToggle").onchange=e=>{
  state.vpn=e.target.checked;
  const reg=$("vpnRegion").options[$("vpnRegion").selectedIndex].text;
  $("vpnStatusText").textContent=state.vpn?"Connected":"Disconnected";
  $("vpnStatusText").className=`status-pill ${state.vpn?"on":"off"}`;
  $("vpnMeta").textContent=state.vpn?`Encrypted tunnel active via ${reg}.`:"Direct routing active. Toggle switch to encrypt traffic.";
  logReport("VPN",state.vpn?`Connected to ${reg}`:"Disconnected VPN","info");
  pushAlert(state.vpn?`VPN connected (${reg})`:"VPN disconnected",state.vpn?"info":"warn");
};
$("sensorList").onchange=e=>{
  if(e.target.type==="checkbox")pushAlert(`Sensor [${e.target.dataset.sensor}] ${e.target.checked?"enabled":"disabled"}`,e.target.checked?"info":"warn");
};
$("clearAlertsBtn").onclick=()=>{state.alerts=[];renderAlerts();};
$("uploadFilesBtn").onclick=()=>$("reportFileInput").click();
$("uploadFolderBtn").onclick=()=>$("reportFolderInput").click();
$("reportFileInput").onchange=e=>handleReportUpload(e.target.files);
$("reportFolderInput").onchange=e=>handleReportUpload(e.target.files);
$("reportDropzone").ondragover=e=>{e.preventDefault();$("reportDropzone").classList.add("drag");};
$("reportDropzone").ondragleave=()=>$("reportDropzone").classList.remove("drag");
$("reportDropzone").ondrop=async e=>{e.preventDefault();$("reportDropzone").classList.remove("drag");handleReportUpload(await extractDropped(e.dataTransfer));};
$("clearReportsBtn").onclick=async()=>{
  if(state.role!=="Admin")return pushAlert("Admin mode required to purge logs","warn");
  state.reports=[];
  localStorage.removeItem("aegis_reports");
  renderReports();
  try{await savePool("Aegis_Reports",{items:[]});}catch{}
  pushAlert("Reports purged","info");
};
$("scanFilesBtn").onclick=()=>$("scanFileInput").click();
$("scanFolderBtn").onclick=()=>$("scanFolderInput").click();
$("scanFileInput").onchange=e=>handleLocalScan(e.target.files);
$("scanFolderInput").onchange=e=>handleLocalScan(e.target.files);
$("scanDropzone").ondragover=e=>{e.preventDefault();$("scanDropzone").classList.add("drag");};
$("scanDropzone").ondragleave=()=>$("scanDropzone").classList.remove("drag");
$("scanDropzone").ondrop=async e=>{e.preventDefault();$("scanDropzone").classList.remove("drag");handleLocalScan(await extractDropped(e.dataTransfer));};
$("refreshPermsBtn").onclick=()=>auditPrivacy();
$("regenPassBtn").onclick=()=>genPassword();
$("passSymbolsCheck").onchange=()=>genPassword();
$("copyPassBtn").onclick=()=>{
  $("generatedPassOutput").select();
  document.execCommand("copy");
  pushAlert("24-character password copied","info");
};
