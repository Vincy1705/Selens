const API = "http://127.0.0.1:8000";

// role toggle (user/admin). Default user = masked PII.
let ROLE = "user";
let DOC_ID = 1;

const el = (id) => document.getElementById(id);

function fmtDateTime(iso){
  try { return new Date(iso).toLocaleString(); } catch { return iso; }
}
function fmtTimeOnly(iso){
  try{
    const d = new Date(iso);
    return d.toLocaleTimeString([], {hour:"2-digit", minute:"2-digit"});
  } catch { return "--"; }
}
function fmtNum(n){
  return new Intl.NumberFormat().format(n);
}

function statusBadge(s){
  const v = (s||"queued").toLowerCase();
  if(v==="processed") return `<span class="badge b-processed">Processed</span>`;
  if(v==="failed") return `<span class="badge b-failed">Failed</span>`;
  return `<span class="badge b-queued">Queued</span>`;
}

function riskPill(level){
  const v = (level||"low").toLowerCase();
  if(v==="high") return `<span class="pill soft-orange">High</span>`;
  if(v==="medium") return `<span class="pill soft-orange">Medium</span>`;
  return `<span class="pill soft-green">Low</span>`;
}

function confBar(pct){
  const clamped = Math.max(0, Math.min(100, Number(pct||0)));
  return `
    <span class="smallbar"><span class="smallfill" style="width:${clamped}%"></span></span>
    <b>${clamped.toFixed(0)}%</b>
  `;
}

function confLabel(pct){
  const p = Number(pct||0);
  if(p >= 90) return "High Confidence";
  if(p >= 75) return "Medium Confidence";
  return "Low Confidence";
}

function riskLabel(pct){
  const p = Number(pct||0);
  if(p >= 60) return "High Risk";
  if(p >= 25) return "Medium Risk";
  return "Low Risk";
}

async function fetchPage(){
  const res = await fetch(`${API}/page/analysis?doc_id=${DOC_ID}`, {
    headers: { "X-ROLE": ROLE }
  });
  if(!res.ok) throw new Error("API not reachable / failed");
  return await res.json();
}

function renderExtracted(fields){
  // convert to the exact visible rows in screenshot
  const map = {};
  for(const f of fields){
    map[f.field_key] = f.field_value;
  }
  const rows = [
    {icon:"#", label:"Invoice #", value: map.invoice_number || "--", green:false},
    {icon:"👥", label:"Company", value: map.company || "--", green:false},
    {icon:"📅", label:"Date", value: map.invoice_date || "--", green:false},
    {icon:"$", label:"Amount", value: map.amount || "--", green:true},
  ];

  el("extractedBox").innerHTML = rows.map(r => `
    <div class="kv-row ${r.green ? "green":""}">
      <div class="kv-left"><span style="font-size:18px">${r.icon}</span> ${r.label}</div>
      <div class="kv-right">${r.value}</div>
    </div>
  `).join("");
}

function renderRiskDist(items){
  // expects low/medium/high with count & percent
  const order = ["low","medium","high"];
  const icons = {low:"✅", medium:"⚠️", high:"⛔"};
  const dots = {low:"green", medium:"orange", high:"red"};
  const fill = {low:"green", medium:"orange", high:"red"};
  const title = {low:"Low Risk", medium:"Medium Risk", high:"High Risk"};

  const byBucket = {};
  for(const it of items) byBucket[it.bucket] = it;

  el("riskDist").innerHTML = order.map(b => {
    const it = byBucket[b] || {count:0, percent:0};
    return `
      <div class="risk-row">
        <div class="risk-top">
          <div class="risk-name">
            <span class="pill soft-green" style="gap:10px">
              <span>${icons[b]}</span>
            </span>
            ${title[b]}
          </div>
          <div style="font-weight:900;font-size:30px">${fmtNum(it.count)}</div>
        </div>

        <div class="risk-bar">
          <div class="risk-fill ${fill[b]}" style="width:${it.percent}%"></div>
        </div>

        <div class="muted">${it.percent}% of total documents</div>
      </div>
    `;
  }).join("");
}

function renderSecurityOverview(sec){
  const items = [
    {icon:"🔒", label:"Documents Encrypted", value:`${sec.documents_encrypted_percent}%`, trail:""},
    {icon:"🛡️", label:"Security Incidents", value:`${sec.security_incidents}`, trail:"↘"},
    {icon:"👤", label:"Access Requests", value:`${sec.access_requests}`, trail:"↗"},
    {icon:"🎯", label:"Compliance Score", value:`${sec.compliance_score}%`, trail:"↗"},
  ];
  el("securityOverview").innerHTML = items.map(x => `
    <div class="sec-item">
      <div class="sec-left">
        <div class="sec-ico">${x.icon}</div>
        <div>
          <div class="muted">${x.label}</div>
          <div class="strong">${x.value}</div>
        </div>
      </div>
      <div style="font-size:26px;color:#16a34a;font-weight:900">${x.trail || ""}</div>
    </div>
  `).join("");
}

function renderPII(pii){
  // color mapping like screenshot variety
  const colorClass = {
    full_name: "blue",
    id_number: "purple",
    address: "green",
    phone: "blue",
    email: "orange",
  };
  const icon = {
    full_name:"👥",
    id_number:"#",
    address:"🌐",
    phone:"📈",
    email:"👤",
  };
  const title = {
    full_name:"FULL NAME",
    id_number:"ID NUMBER",
    address:"ADDRESS",
    phone:"PHONE NUMBER",
    email:"EMAIL ADDRESS",
  };

  el("piiGrid").innerHTML = pii.items.map(p => `
    <div class="pii-card ${colorClass[p.pii_type] || ""}">
      <div class="pii-top">
        <div class="pii-left">
          <div class="pii-ico">${icon[p.pii_type] || "🔒"}</div>
          <div>
            <div class="muted" style="font-weight:900;letter-spacing:.06em">${title[p.pii_type] || p.pii_type}</div>
            <div class="pill soft-blue">🔒 Encrypted</div>
          </div>
        </div>
        <div style="color:#16a34a;font-weight:900;font-size:20px">🛡️</div>
      </div>
      <div class="pii-box">${p.value}</div>
    </div>
  `).join("");

  // button label based on role
  el("toggleAuthorized").textContent = (pii.authorized_only ? "Viewing Authorized" : "View Authorized");
}

function renderTrend(trend){
  el("trendBars").innerHTML = trend.months.map(m => `
    <div style="display:flex;align-items:center;gap:16px;margin:18px 0">
      <div style="width:40px;font-weight:900;color:#0f172a">${m.month_key}</div>
      <div style="flex:1;background:#eef2f7;border-radius:999px;height:58px;position:relative;overflow:hidden">
        <div style="
          width:${Math.max(0, Math.min(100, Number(m.confidence)))}%;
          height:100%;
          background:linear-gradient(90deg,#2563eb,#4f46e5);
          border-radius:999px;
          display:flex;align-items:center;justify-content:flex-end;
          padding-right:18px;color:#fff;font-weight:900;font-size:22px
        ">
          ${Number(m.confidence).toFixed(0)}%
        </div>
      </div>
    </div>
  `).join("");

  el("currentVal").textContent = `${trend.summary.current.toFixed(0)}%`;
  el("growthVal").textContent = `${trend.summary.growth >= 0 ? "+" : ""}${trend.summary.growth.toFixed(0)}%`;
  el("avgVal").textContent = `${trend.summary.average.toFixed(0)}%`;
}

function renderActivity(items){
  el("activityBody").innerHTML = items.map(x => `
    <tr>
      <td>${fmtTimeOnly(x.uploaded_at)}<br><span class="muted">PM</span></td>
      <td>📄 <b>${x.filename}</b></td>
      <td>${statusBadge(x.status)}</td>
      <td>${confBar(x.confidence)}</td>
      <td>${riskPill(x.risk_level)}</td>
      <td><span class="link" onclick="alert('Demo: open details for doc ${x.id}')">View Details</span> &nbsp; ›</td>
    </tr>
  `).join("");
}

function setBars(extractionConfidence, fraudRisk){
  el("extractConf").textContent = `${Number(extractionConfidence).toFixed(0)}%`;
  el("fraudRisk").textContent = `${Number(fraudRisk).toFixed(0)}%`;

  el("extractConfBar").style.width = `${Math.max(0, Math.min(100, Number(extractionConfidence)))}%`;
  el("fraudRiskBar").style.width = `${Math.max(0, Math.min(100, Number(fraudRisk)))}%`;

  el("extractLabel").textContent = confLabel(extractionConfidence);
  el("fraudLabel").textContent = riskLabel(fraudRisk);
}

async function load(){
  const data = await fetchPage();

  // doc header
  el("docType").textContent = capitalize(data.document.doc_type);
  el("fileExt").textContent = data.document.file_ext || "PDF";
  el("uploadTime").textContent = fmtDateTime(data.document.uploaded_at);

  // status pill
  el("statusPill").textContent = (data.document.status === "processed") ? "Completed" : capitalize(data.document.status);

  // extracted info
  renderExtracted(data.extracted_fields);

  // AI analysis
  const ra = data.risk_assessment || {extraction_confidence:0, fraud_risk_score:0, notes:"--"};
  setBars(ra.extraction_confidence, ra.fraud_risk_score);
  el("fraudNotes").textContent = ra.notes || "--";

  // distribution
  renderRiskDist(data.risk_distribution);

  // security overview
  renderSecurityOverview(data.security_overview);

  // integrity status
  el("allSecure").textContent = data.integrity_status.status;
  el("lastVerified").textContent = data.integrity_status.last_verified
    ? `Last verified: ${fmtDateTime(data.integrity_status.last_verified)}`
    : "Last verified: --";
  el("encText").textContent = data.integrity_status.encryption;
  el("rbacText").textContent = data.integrity_status.access_control;
  el("classText").textContent = data.integrity_status.data_classification;
  el("integrityText").textContent = data.integrity_status.file_integrity;

  // pii
  renderPII(data.pii_protection);

  // trend
  renderTrend(data.confidence_trend);

  // activity
  renderActivity(data.recent_activity);
}

function capitalize(s){
  if(!s) return "";
  return s.charAt(0).toUpperCase() + s.slice(1).replaceAll("_"," ");
}

// Toggle role (authorized view)
el("toggleAuthorized").addEventListener("click", async () => {
  ROLE = (ROLE === "user") ? "admin" : "user";
  // optional audit endpoint
  await fetch(`${API}/auth/authorize`, { method:"POST", headers: {"X-ROLE": ROLE} });
  await load();
});

load().catch(err => {
  console.error(err);
  alert("Backend not running. Start FastAPI first.");
});