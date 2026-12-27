// NETRA-HIVE Command Center Client (Vanilla ES2022 + Real-Time WebSockets)
let currentConvId = null;
let currentDetail = null;
let rightTab = "indicators";
let casesCache = [];

const STATUS_BADGE = {
  CONNECTED: "bg-emerald-500/20 text-emerald-300 border border-emerald-500/40",
  PENDING_APPROVAL: "bg-amber-500/20 text-amber-300 border border-amber-500/40",
  RESTRICTED: "bg-orange-500/20 text-orange-300 border border-orange-500/40",
  ERROR: "bg-rose-500/20 text-rose-300 border border-rose-500/40",
  ACTIVE: "bg-sky-500/20 text-sky-300 border border-sky-500/40",
  PAUSED: "bg-amber-500/20 text-amber-300 border border-amber-500/40",
  COMPLETED: "bg-slate-600/30 text-slate-300 border border-slate-600",
};

function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(err || `HTTP ${res.status}`);
  }
  return res.json();
}

function switchTab(name) {
  ["console", "graph", "ecommerce", "forensics"].forEach((t) => {
    document.getElementById(`tab-${t}`).classList.toggle("hidden", t !== name);
  });
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === name);
  });
  if (name === "graph") loadGraph();
  if (name === "forensics") { loadAudit(); }
}

function switchRight(rt) {
  rightTab = rt;
  document.querySelectorAll(".r-tab").forEach((b) => {
    const act = b.dataset.rt === rt;
    b.className = `r-tab px-2 py-1 rounded ${act ? "bg-sky-500/20 text-sky-300 font-semibold" : "text-slate-400"}`;
  });
  renderRightPanel();
}

async function loadPlatforms() {
  const data = await api("/api/platforms/status");
  const strip = document.getElementById("platformStrip");
  strip.innerHTML = `<span class="text-slate-400 font-semibold mr-1">Connectors:</span>`;
  data.platforms.forEach((p) => {
    const cls = STATUS_BADGE[p.status] || "bg-slate-800 text-slate-300";
    strip.innerHTML += `<span title="${esc(p.reason)}" class="chip ${cls} cursor-help">${esc(p.capabilities.display_name)}: ${esc(p.status)}</span>`;
  });
  strip.innerHTML += `<span class="ml-auto chip bg-indigo-500/20 text-indigo-300 border border-indigo-500/40">AI Mode: ${esc(data.ai_processing_mode)} (${esc(data.llm_provider)})</span>`;
}

async function loadCases() {
  casesCache = await api("/api/cases");
  ["ecCase", "expCase"].forEach((id) => {
    const sel = document.getElementById(id);
    if (!sel) return;
    sel.innerHTML = casesCache.map((c) => `<option value="${c.id}">${esc(c.case_reference)} — ${esc(c.title)}</option>`).join("");
  });
}

async function loadConversations() {
  const convs = await api("/api/conversations");
  document.getElementById("convCount").textContent = convs.length;
  const list = document.getElementById("convList");
  if (!convs.length) {
    list.innerHTML = `<div class="text-xs text-slate-500 p-3 text-center">No conversations yet.<br/>Click <b>Load Lab Sandbox Demo</b> or create a case.</div>`;
    return;
  }
  list.innerHTML = convs.map((c) => {
    const active = c.id === currentConvId;
    const badge = STATUS_BADGE[c.status] || "bg-slate-800 text-slate-300";
    return `
      <div onclick="selectConversation(${c.id})" class="p-2.5 rounded-lg border cursor-pointer transition ${active ? "bg-sky-500/15 border-sky-500/60" : "bg-slate-950/60 border-slate-800 hover:border-slate-600"}">
        <div class="flex items-center justify-between gap-1">
          <span class="text-[11px] font-bold uppercase text-sky-400">${esc(c.platform)}</span>
          <span class="chip ${badge}">${esc(c.status)}</span>
        </div>
        <div class="text-xs font-semibold text-white mt-1 truncate">${esc(c.suspect_account_id)}</div>
        <div class="text-[10px] text-slate-400 truncate mt-0.5">${esc(c.suggested_mo)}</div>
        <div class="flex items-center justify-between mt-1.5 text-[10px] text-slate-500">
          <span>IOCs: <b class="text-slate-200">${c.indicator_count}</b> • Turns: ${c.ai_turns_taken}/${c.max_turns}</span>
          ${c.is_lab_sandbox ? `<span class="text-amber-400 font-bold">SANDBOX</span>` : `<span class="text-emerald-400 font-bold">LIVE</span>`}
        </div>
      </div>
    `;
  }).join("");
  if (!currentConvId && convs.length) {
    selectConversation(convs[0].id);
  }
}

async function selectConversation(id) {
  currentConvId = id;
  currentDetail = await api(`/api/conversations/${id}/detail`);
  renderChat();
  renderRightPanel();
  document.querySelectorAll("#convList > div").forEach((el) => {
    el.classList.remove("border-sky-500/60", "bg-sky-500/15");
  });
  await loadConversationsQuietHighlight();
}

async function loadConversationsQuietHighlight() {
  const convs = await api("/api/conversations");
  document.getElementById("convCount").textContent = convs.length;
  const list = document.getElementById("convList");
  list.innerHTML = convs.map((c) => {
    const active = c.id === currentConvId;
    const badge = STATUS_BADGE[c.status] || "bg-slate-800 text-slate-300";
    return `
      <div onclick="selectConversation(${c.id})" class="p-2.5 rounded-lg border cursor-pointer transition ${active ? "bg-sky-500/15 border-sky-500/60" : "bg-slate-950/60 border-slate-800 hover:border-slate-600"}">
        <div class="flex items-center justify-between gap-1">
          <span class="text-[11px] font-bold uppercase text-sky-400">${esc(c.platform)}</span>
          <span class="chip ${badge}">${esc(c.status)}</span>
        </div>
        <div class="text-xs font-semibold text-white mt-1 truncate">${esc(c.suspect_account_id)}</div>
        <div class="text-[10px] text-slate-400 truncate mt-0.5">${esc(c.suggested_mo)}</div>
        <div class="flex items-center justify-between mt-1.5 text-[10px] text-slate-500">
          <span>IOCs: <b class="text-slate-200">${c.indicator_count}</b> • Turns: ${c.ai_turns_taken}/${c.max_turns}</span>
          ${c.is_lab_sandbox ? `<span class="text-amber-400 font-bold">SANDBOX</span>` : `<span class="text-emerald-400 font-bold">LIVE</span>`}
        </div>
      </div>
    `;
  }).join("");
}

function renderChat() {
  if (!currentDetail) return;
  const c = currentDetail.conversation;
  document.getElementById("chatHeader").querySelector("h2").innerHTML =
    `${esc(c.platform.toUpperCase())} — ${esc(c.suspect_account_id)} ${c.is_lab_sandbox ? '<span class="chip bg-amber-500/20 text-amber-300 ml-1">LAB SANDBOX</span>' : ""}`;
  document.getElementById("chatHeader").querySelector("p").textContent =
    `Objective: ${c.engagement_objective} • Autonomy: ${c.autonomy_enabled ? "ON" : "OFF"} • Turns: ${c.ai_turns_taken}/${c.max_turns}`;

  const btns = document.getElementById("controlBtns");
  btns.innerHTML = `
    ${c.status !== "ACTIVE" || !c.autonomy_enabled ? `<button onclick="approveConv(${c.id})" class="px-2 py-1 rounded bg-emerald-500/20 border border-emerald-500/50 text-emerald-300 text-[11px] font-bold">Approve &amp; Auto</button>` : ""}
    <button onclick="pauseConv(${c.id})" class="px-2 py-1 rounded bg-amber-500/20 border border-amber-500/50 text-amber-300 text-[11px] font-bold">Pause AI</button>
    <button onclick="terminateConv(${c.id})" class="px-2 py-1 rounded bg-rose-500/20 border border-rose-500/50 text-rose-300 text-[11px] font-bold">Stop</button>
  `;

  const escBanner = document.getElementById("escalationBanner");
  if (c.escalation_reason) {
    escBanner.classList.remove("hidden");
    escBanner.innerHTML = `<b>🚨 Investigator Escalation / Pause:</b> ${esc(c.escalation_reason)}`;
  } else {
    escBanner.classList.add("hidden");
  }

  document.getElementById("sandboxBar").classList.toggle("hidden", !c.is_lab_sandbox);

  const box = document.getElementById("chatTimeline");
  box.innerHTML = currentDetail.messages.map((m) => {
    const isIncoming = m.direction === "INCOMING";
    const bubbleCls = isIncoming
      ? "bg-slate-900 border-slate-700 mr-8"
      : m.sender_origin === "INVESTIGATOR"
        ? "bg-emerald-950/50 border-emerald-700/60 ml-8"
        : m.delivery_status === "BLOCKED"
          ? "bg-rose-950/60 border-rose-600/60 ml-8"
          : "bg-sky-950/50 border-sky-700/60 ml-8";
    return `
      <div class="p-2.5 rounded-xl border ${bubbleCls} text-xs">
        <div class="flex items-center justify-between text-[10px] text-slate-400 mb-1">
          <span><b>#${m.id}</b> • ${esc(m.sender_origin)}</span>
          <span class="chip ${m.delivery_status === "BLOCKED" || m.delivery_status === "FAILED" ? "bg-rose-500/20 text-rose-300" : "bg-slate-800 text-slate-300"}">${esc(m.delivery_status)}</span>
        </div>
        <div class="text-slate-100 whitespace-pre-wrap">${esc(m.body)}</div>
        ${m.error_detail ? `<div class="text-[10px] text-rose-300 mt-1">⚠ ${esc(m.error_detail)}</div>` : ""}
        <div class="text-[9px] text-slate-500 mt-1 font-mono">SHA-256: ${esc(m.record_hash.slice(0, 26))}… • ${new Date(m.recorded_at).toLocaleTimeString()}</div>
      </div>
    `;
  }).join("");
  box.scrollTop = box.scrollHeight;
}

function renderRightPanel() {
  const el = document.getElementById("rightContent");
  if (!currentDetail) {
    el.innerHTML = `<div class="text-slate-500 p-4 text-center">No conversation selected.</div>`;
    return;
  }

  if (rightTab === "indicators") {
    const inds = currentDetail.indicators;
    if (!inds.length) { el.innerHTML = `<div class="text-slate-500 p-3">No indicators extracted yet.</div>`; return; }
    el.innerHTML = inds.map((i) => `
      <div class="p-2.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
        <div class="flex items-center justify-between gap-1">
          <span class="text-[10px] uppercase font-bold text-sky-400">${esc(i.indicator_type)}</span>
          <span class="chip ${i.epistemic_class === "DIRECTLY_OBSERVED" ? "bg-emerald-500/20 text-emerald-300" : "bg-amber-500/20 text-amber-300"}">${esc(i.epistemic_class)}</span>
        </div>
        <div class="font-mono text-white text-[11px] break-all">${esc(i.raw_value)}</div>
        <div class="text-[10px] text-slate-400">Msg #${i.raw_message_id} • Span [${i.span_start}:${i.span_end}] • Conf ${i.confidence}</div>
        <div class="flex items-center justify-between pt-1">
          <span class="text-[10px] text-slate-500">Status: <b class="text-slate-200">${esc(i.human_verification)}</b></span>
          <div class="flex gap-1">
            <button onclick="reviewIndicator(${i.id}, '${esc(i.raw_value).replace(/'/g, "")}', '${esc(i.indicator_type)}', 'ACCEPTED')" class="px-1.5 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px]">Accept</button>
            <button onclick="reviewIndicator(${i.id}, '${esc(i.raw_value).replace(/'/g, "")}', '${esc(i.indicator_type)}', 'REJECTED')" class="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 text-[10px]">Reject</button>
          </div>
        </div>
      </div>
    `).join("");
  } else if (rightTab === "profile") {
    const p = currentDetail.profile;
    if (!p) { el.innerHTML = `<div class="text-slate-500 p-3">Profile not generated yet.</div>`; return; }
    el.innerHTML = `
      <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2">
        <div class="text-[10px] uppercase text-slate-400">Suggested Fraud / MO Classification</div>
        <div class="text-sm font-bold text-amber-300">${esc(p.suggested_fraud_category)}</div>
        <div class="text-[11px] text-slate-300">Phase: <b>${esc(p.mo_phase)}</b> • Confidence: <b>${p.mo_confidence}</b></div>
        <p class="text-[11px] text-slate-400 leading-relaxed">${esc(p.summary_text)}</p>
      </div>
      <div class="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
        <div class="text-[10px] font-bold uppercase text-sky-400 mb-1">Unresolved Questions</div>
        <ul class="list-disc ml-4 space-y-1 text-[11px] text-slate-300">${p.unresolved_questions.map((q) => `<li>${esc(q)}</li>`).join("") || "<li>None</li>"}</ul>
      </div>
      <div class="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
        <div class="text-[10px] font-bold uppercase text-emerald-400 mb-1">Recommended Follow-Up</div>
        <ul class="list-disc ml-4 space-y-1 text-[11px] text-slate-300">${p.recommended_followup.map((q) => `<li>${esc(q)}</li>`).join("")}</ul>
      </div>
    `;
  } else if (rightTab === "traces") {
    el.innerHTML = currentDetail.traces.map((t) => `
      <div class="p-2 rounded-lg bg-slate-950 border border-slate-800">
        <div class="flex justify-between text-[10px]">
          <span class="font-bold text-indigo-300">${esc(t.agent_name)}</span>
          <span class="text-slate-500">${esc(t.action)}</span>
        </div>
        <div class="text-[11px] text-slate-300 mt-1">${esc(t.reasoning_summary)}</div>
      </div>
    `).join("") || `<div class="text-slate-500 p-3">No agent trace events yet.</div>`;
  } else {
    const cs = currentDetail.contradictions;
    el.innerHTML = cs.length
      ? cs.map((c) => `
          <div class="p-2.5 rounded-lg bg-rose-950/30 border border-rose-500/40">
            <div class="text-[10px] font-bold text-rose-300">${esc(c.severity)} CONTRADICTION — ${esc(c.attribute)}</div>
            <div class="text-[11px] text-rose-100 mt-1">${esc(c.explanation)}</div>
          </div>
        `).join("")
      : `<div class="text-slate-500 p-3">No contradictions detected in this conversation yet.</div>`;
  }
}

async function approveConv(id) {
  await api(`/api/conversations/${id}/approve`, { method: "POST", body: JSON.stringify({ officer_id: "inspector_demo", autonomy_enabled: true }) });
  await selectConversation(id);
}
async function pauseConv(id) {
  await api(`/api/conversations/${id}/pause`, { method: "POST" });
  await selectConversation(id);
}
async function terminateConv(id) {
  await api(`/api/conversations/${id}/terminate`, { method: "POST" });
  await selectConversation(id);
}
async function sendManual() {
  const input = document.getElementById("manualInput");
  if (!currentConvId || !input.value.trim()) return;
  await api(`/api/conversations/${currentConvId}/manual-reply`, { method: "POST", body: JSON.stringify({ text: input.value.trim() }) });
  input.value = "";
  await selectConversation(currentConvId);
}
async function sendSandbox() {
  const input = document.getElementById("sandboxInput");
  if (!currentConvId || !input.value.trim()) return;
  await api(`/api/conversations/${currentConvId}/sandbox-incoming`, { method: "POST", body: JSON.stringify({ text: input.value.trim() }) });
  input.value = "";
  await selectConversation(currentConvId);
}
async function reviewIndicator(id, val, type, status) {
  await api(`/api/indicators/${id}/review`, {
    method: "POST",
    body: JSON.stringify({ corrected_value: val, corrected_type: type, verification_status: status }),
  });
  await selectConversation(currentConvId);
}

// --- Cross-Platform Graph ---
async function loadGraph() {
  const data = await api("/api/correlations");
  const list = document.getElementById("edgeList");
  list.innerHTML = data.edges.length
    ? data.edges.map((e) => `
        <div class="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 text-xs">
          <div class="flex justify-between items-center">
            <span class="chip ${e.match_tier === "TIER_1_EXACT_HARD_ID" ? "bg-sky-500/20 text-sky-300" : "bg-amber-500/20 text-amber-300"}">${esc(e.match_tier)}</span>
            <span class="text-[11px] font-bold text-white">Score: ${e.composite_score}</span>
          </div>
          <div class="font-mono text-sky-300">${esc(e.shared_indicator_type)}: ${esc(e.shared_indicator_value)}</div>
          <p class="text-[11px] text-slate-300">${esc(e.rationale)}</p>
          <div class="flex justify-between items-center pt-1">
            <span class="text-[10px] text-slate-400">Verification: <b class="text-white">${esc(e.human_verification)}</b></span>
            <div class="flex gap-1.5">
              <button onclick="reviewEdge(${e.id}, 'ACCEPTED')" class="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 text-[10px] font-semibold">Accept Lead</button>
              <button onclick="reviewEdge(${e.id}, 'REJECTED')" class="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 text-[10px] font-semibold">Reject</button>
            </div>
          </div>
        </div>
      `).join("")
    : `<div class="text-xs text-slate-500 p-4 text-center">No cross-platform edges discovered yet.</div>`;

  // Draw crisp Canvas node-link graph
  const canvas = document.getElementById("graphCanvas");
  const rect = canvas.getBoundingClientRect();
  canvas.width = Math.max(400, rect.width);
  canvas.height = Math.max(320, rect.height);
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  const cx = canvas.width / 2, cy = canvas.height / 2;
  const r = Math.min(cx, cy) * 0.65;
  const pos = {};
  data.nodes.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(1, data.nodes.length) - Math.PI / 2;
    pos[n.id] = { x: cx + r * Math.cos(angle), y: cy + r * Math.sin(angle), node: n };
  });

  // Edges
  data.edges.forEach((e) => {
    const a = pos[e.source], b = pos[e.target];
    if (!a || !b) return;
    ctx.save();
    ctx.beginPath();
    if (e.match_tier === "TIER_1_EXACT_HARD_ID") {
      ctx.strokeStyle = e.human_verification === "REJECTED" ? "#475569" : "#38bdf8";
      ctx.lineWidth = 3;
      ctx.setLineDash([]);
    } else if (e.match_tier === "TIER_2_QUASI_ID") {
      ctx.strokeStyle = "#f59e0b";
      ctx.lineWidth = 2;
      ctx.setLineDash([8, 6]);
    } else {
      ctx.strokeStyle = "#94a3b8";
      ctx.lineWidth = 1.5;
      ctx.setLineDash([3, 5]);
    }
    ctx.moveTo(a.x, a.y);
    ctx.lineTo(b.x, b.y);
    ctx.stroke();
    ctx.restore();
    ctx.fillStyle = "#e2e8f0";
    ctx.font = "11px monospace";
    ctx.fillText(e.shared_indicator_value.slice(0, 24), (a.x + b.x) / 2 - 40, (a.y + b.y) / 2 - 6);
  });

  // Nodes
  Object.values(pos).forEach(({ x, y, node }) => {
    ctx.beginPath();
    ctx.arc(x, y, 26, 0, Math.PI * 2);
    ctx.fillStyle = node.platform === "telegram" ? "#0369a1" : node.platform === "whatsapp" ? "#15803d" : "#6d28d9";
    ctx.fill();
    ctx.lineWidth = 2;
    ctx.strokeStyle = "#e2e8f0";
    ctx.stroke();
    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 10px sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(node.platform.toUpperCase(), x, y + 4);
    ctx.fillStyle = "#cbd5e1";
    ctx.font = "11px sans-serif";
    ctx.fillText(node.label.slice(0, 28), x, y + 42);
  });
}

async function reviewEdge(id, decision) {
  await api(`/api/correlations/${id}/review`, { method: "POST", body: JSON.stringify({ decision }) });
  await loadGraph();
}

// --- Adaptive E-Commerce ---
async function runEcommerceInspect() {
  const case_id = Number(document.getElementById("ecCase").value || 0);
  if (!case_id) { alert("Create a case or load Lab Sandbox first."); return; }
  const url = document.getElementById("ecUrl").value.trim();
  const message_to_send = document.getElementById("ecMsg").value.trim();
  document.getElementById("ecResult").textContent = "Running adaptive semantic inspection…";
  try {
    const res = await api("/api/ecommerce/inspect", {
      method: "POST",
      body: JSON.stringify({ case_id, url, message_to_send }),
    });
    document.getElementById("ecResult").textContent = JSON.stringify(res, null, 2);
    await loadConversations();
  } catch (err) {
    document.getElementById("ecResult").textContent = `Error: ${err.message}`;
  }
}

// --- Forensics & Export ---
async function verifyChain() {
  const res = await api("/api/evidence/verify-chain");
  const btn = document.getElementById("chainBtn");
  btn.textContent = res.valid ? `SHA-256 VALID (${res.total_records})` : `CHAIN BROKEN @ #${res.broken_at_id}`;
  document.getElementById("chainResult").innerHTML = `
    <div class="font-bold ${res.valid ? "text-emerald-400" : "text-rose-400"}">${res.valid ? "✓ MERKLE CHAIN INTEGRITY VERIFIED" : "✕ TAMPER DETECTED"}</div>
    <div class="mt-1 text-slate-300">Records checked: <b>${res.total_records}</b></div>
    <div class="mt-1 font-mono text-[10px] break-all text-slate-400">Root Hash: ${esc(res.root_hash)}</div>
    <div class="mt-1 text-slate-400">${esc(res.reason)}</div>
  `;
}

async function loadAudit() {
  const rows = await api("/api/audit");
  document.getElementById("auditList").innerHTML = rows.map((a) => `
    <div class="p-2 rounded bg-slate-950 border border-slate-800 flex items-start justify-between gap-2">
      <div>
        <span class="font-bold text-sky-400">${esc(a.actor)}</span>
        <span class="text-slate-300 mx-1">→</span>
        <span class="font-semibold text-white">${esc(a.action)}</span>
        <span class="text-slate-400 ml-1">(${esc(a.entity_type)} #${esc(a.entity_id)})</span>
      </div>
      <span class="text-[10px] text-slate-500 whitespace-nowrap">${new Date(a.created_at).toLocaleTimeString()}</span>
    </div>
  `).join("");
}

function downloadExport(fmt) {
  const cid = document.getElementById("expCase").value;
  if (!cid) { alert("Select a case first."); return; }
  window.open(`/api/cases/${cid}/export/${fmt}`, "_blank");
}

// --- Case Modal & Lab Seed ---
function openCaseModal() { document.getElementById("caseModal").classList.remove("hidden"); }
function closeCaseModal() { document.getElementById("caseModal").classList.add("hidden"); }

async function submitCase() {
  const payload = {
    case_reference: document.getElementById("cRef").value.trim() || `TN-CYB-${Date.now().toString().slice(-5)}`,
    title: document.getElementById("cTitle").value.trim() || "New Cybercrime Lead",
    suspected_category: document.getElementById("cCat").value,
    platform: document.getElementById("cPlat").value,
    suspect_handle: document.getElementById("cHandle").value.trim(),
    website_url: document.getElementById("cUrl").value.trim(),
    background_info: document.getElementById("cBg").value.trim(),
    is_lab_sandbox: document.getElementById("cSandbox").checked,
  };
  const created = await api("/api/cases", { method: "POST", body: JSON.stringify(payload) });
  await api("/api/conversations", {
    method: "POST",
    body: JSON.stringify({
      case_id: created.id,
      platform: payload.platform,
      suspect_account_id: payload.suspect_handle || payload.website_url || "pending_handle",
      website_url: payload.website_url,
      is_lab_sandbox: payload.is_lab_sandbox,
    }),
  });
  closeCaseModal();
  await loadCases();
  await loadConversations();
}

async function seedLab() {
  await api("/api/lab/seed", { method: "POST" });
  await loadCases();
  await loadConversations();
}

// --- WebSocket Live Updates ---
function connectWS() {
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/events`);
  const badge = document.getElementById("liveBadge");
  ws.onopen = () => { badge.textContent = "WS: LIVE"; badge.className = "ml-auto chip bg-emerald-500/20 text-emerald-300"; };
  ws.onclose = () => { badge.textContent = "WS: offline"; badge.className = "ml-auto chip bg-slate-800 text-slate-400"; setTimeout(connectWS, 4000); };
  ws.onmessage = () => {
    loadConversationsQuietHighlight();
    if (currentConvId) selectConversation(currentConvId);
  };
}

// Boot
(async function init() {
  await loadPlatforms();
  await loadCases();
  await loadConversations();
  connectWS();
})();
