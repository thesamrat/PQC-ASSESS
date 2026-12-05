const QUESTIONS = [
  { id: "GOV_1", dim: "GOV", dimName: "Governance", prompt: "Formally named senior owner accountable for PQC transition", defaultVal: 1 },
  { id: "GOV_2", dim: "GOV", dimName: "Governance", prompt: "Written PQC roadmap and approved budget line", defaultVal: 1 },
  { id: "VIS_1", dim: "VIS", dimName: "Visibility", prompt: "Inventory of where RSA/ECC keys and certificates are used", defaultVal: 1 },
  { id: "VIS_2", dim: "VIS", dimName: "Visibility", prompt: "Critical systems classified by confidentiality lifetime (HNDL risk)", defaultVal: 0 },
  { id: "AGI_1", dim: "AGI", dimName: "Tech Agility", prompt: "Centralised crypto libraries/PKI enabling config-level algorithm swaps", defaultVal: 2 },
  { id: "AGI_2", dim: "AGI", dimName: "Tech Agility", prompt: "TLS 1.3 enabled and hybrid PQC TLS (X25519MLKEM768) tested in lab/staging", defaultVal: 1 },
  { id: "HUM_1", dim: "HUM", dimName: "Human Capital", prompt: "Core security/DevOps staff trained on NIST FIPS 203, 204, and 205", defaultVal: 1 },
  { id: "HUM_2", dim: "HUM", dimName: "Human Capital", prompt: "Reliable access to specialist cryptographic expertise", defaultVal: 1 },
  { id: "ECO_1", dim: "ECO", dimName: "Ecosystem", prompt: "Cryptographic Bills of Materials (CBOMs) requested from key vendors", defaultVal: 1 },
  { id: "ECO_2", dim: "ECO", dimName: "Ecosystem", prompt: "PQC clauses in procurement templates and active client roadmap discussions", defaultVal: 1 }
];

const SCALE_LABELS = [
  "0 - Not started",
  "1 - Ad hoc",
  "2 - Defined / Piloted",
  "3 - Operational",
  "4 - Institutionalised"
];

const state = {};
QUESTIONS.forEach((q) => { state[q.id] = q.defaultVal; });

let radarChart = null;

function renderQuestions() {
  const container = document.getElementById("questionsContainer");
  container.innerHTML = "";
  QUESTIONS.forEach((q) => {
    const row = document.createElement("div");
    row.className = "p-3.5 rounded-lg bg-slate-950/80 border border-slate-800";
    row.innerHTML = `
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
        <div>
          <span class="text-xs font-mono text-cyan-400 mr-1.5">${q.id}</span>
          <span class="text-sm text-slate-200">${q.prompt}</span>
        </div>
        <select data-id="${q.id}" class="q-select bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs text-slate-100 shrink-0">
          ${SCALE_LABELS.map((lbl, idx) => `<option value="${idx}" ${idx === state[q.id] ? "selected" : ""}>${lbl}</option>`).join("")}
        </select>
      </div>
    `;
    container.appendChild(row);
  });

  document.querySelectorAll(".q-select").forEach((el) => {
    el.addEventListener("change", (e) => {
      state[e.target.dataset.id] = parseInt(e.target.value, 10);
      updateDashboard();
    });
  });
}

function computeScores() {
  const dims = ["GOV", "VIS", "AGI", "HUM", "ECO"];
  const dimScores = {};
  dims.forEach((d) => {
    const items = QUESTIONS.filter((q) => q.dim === d);
    const avg = items.reduce((acc, q) => acc + (state[q.id] / 4.0), 0) / items.length;
    dimScores[d] = Math.round(avg * 1000) / 10;
  });
  const overall = Math.round((dims.reduce((a, d) => a + dimScores[d], 0) / dims.length) * 10) / 10;

  let tier = "Tier 1: Unprepared / Latent";
  if (overall >= 75) tier = "Tier 4: Transition-Ready / Agile";
  else if (overall >= 50) tier = "Tier 3: Developing / Foundation-Building";
  else if (overall >= 25) tier = "Tier 2: Exploratory / Monitoring";

  const floorReasons = [];
  if (dimScores.VIS < 25) floorReasons.push("Cryptographic Visibility < 25");
  if (dimScores.GOV < 25) floorReasons.push("Governance < 25");
  const constrained = overall >= 25 && floorReasons.length > 0;

  return { dimScores, overall, tier, constrained, floorReasons };
}

function getActions(dimScores, subsector) {
  const isServices = subsector === "IT Services & Outsourcing";
  const pool = [
    { id: "ACT_INV", score: 115 - dimScores.VIS, text: "Take a cryptographic inventory and classify data by confidentiality lifetime (NSA Step 1)." },
    { id: "ACT_OWN", score: 110 - dimScores.GOV, text: "Assign a named senior PQC owner and publish a phased roadmap." },
    { id: "ACT_BUD", score: 105 - dimScores.GOV, text: "Approve a dedicated budget line for discovery tooling and lab testing." },
    { id: "ACT_TLS", score: 104 - dimScores.AGI, text: "Enforce TLS 1.3 and test hybrid X25519MLKEM768 in staging (NSA Step 2)." },
    { id: "ACT_CBM", score: 106 - dimScores.ECO + (isServices ? 8 : 0), text: "Request Cryptographic Bills of Materials (CBOMs) from critical vendors." },
    { id: "ACT_PRO", score: 100 - dimScores.ECO, text: "Add PQC readiness and crypto-agility clauses to new procurement RFPs." },
    { id: "ACT_TRN", score: 100 - dimScores.HUM, text: "Train security, architecture, and DevOps staff on NIST FIPS 203, 204, and 205." },
    { id: "ACT_CLI", score: 95 - dimScores.ECO + (isServices ? 20 : 0), text: "Plan client migration engagements and build an intermediary advisory playbook." }
  ];
  return pool.sort((a, b) => b.score - a.score).slice(0, 5);
}

function updateMosca() {
  const x = parseInt(document.getElementById("sliderX").value, 10);
  const y = parseInt(document.getElementById("sliderY").value, 10);
  const z = parseInt(document.getElementById("sliderZ").value, 10);
  document.getElementById("valX").textContent = `${x} yrs`;
  document.getElementById("valY").textContent = `${y} yrs`;
  document.getElementById("valZ").textContent = `${z} yrs`;

  const badge = document.getElementById("moscaBadge");
  const summary = document.getElementById("moscaSummary");
  if (x + y > z) {
    badge.textContent = `Action Required Now (X+Y = ${x + y} > Z = ${z})`;
    badge.className = "px-3.5 py-1.5 rounded-lg text-sm font-bold bg-red-950 text-red-300 border border-red-700";
    summary.textContent = `Data encrypted today must stay confidential for ${x} years and migration takes ~${y} years (${x + y} years combined), exceeding your ${z}-year threat horizon. Prioritise inventory and hybrid TLS immediately.`;
  } else {
    badge.textContent = `Monitor & Plan (X+Y = ${x + y} <= Z = ${z})`;
    badge.className = "px-3.5 py-1.5 rounded-lg text-sm font-bold bg-emerald-950 text-emerald-300 border border-emerald-700";
    summary.textContent = `Your combined lifetime and migration window (${x + y} years) currently sits within your ${z}-year threat horizon. Use this buffer to build inventory and add vendor PQC clauses.`;
  }
}

function updateDashboard() {
  const { dimScores, overall, tier, constrained, floorReasons } = computeScores();
  const subsector = document.getElementById("subsectorSelect").value;

  document.getElementById("overallScore").textContent = overall.toFixed(1);
  document.getElementById("tierDisplay").textContent = constrained ? `${tier}*` : tier;

  const fw = document.getElementById("floorWarning");
  if (constrained) {
    fw.classList.remove("hidden");
    fw.textContent = `Formative Floor Constraint: ${floorReasons.join("; ")}. Strength in other dimensions cannot offset missing baseline visibility or governance.`;
  } else {
    fw.classList.add("hidden");
  }

  document.getElementById("contextNote").textContent =
    subsector === "IT Services & Outsourcing"
      ? "IT Services Intermediary Mode: Client migration readiness and vendor CBOMs are elevated."
      : `Adapted for ${subsector}: Prioritising cryptographic inventory, TLS 1.3/ML-KEM agility, and vendor roadmaps.`;

  const actions = getActions(dimScores, subsector);
  const list = document.getElementById("actionsList");
  list.innerHTML = actions.map((a) => `<li>${a.text}</li>`).join("");

  const dataVals = [dimScores.GOV, dimScores.VIS, dimScores.AGI, dimScores.HUM, dimScores.ECO];
  if (!radarChart) {
    const ctx = document.getElementById("poriRadar").getContext("2d");
    radarChart = new Chart(ctx, {
      type: "radar",
      data: {
        labels: ["Governance", "Visibility", "Tech Agility", "Human Capital", "Ecosystem"],
        datasets: [{
          label: "PORI Score",
          data: dataVals,
          backgroundColor: "rgba(34, 211, 238, 0.2)",
          borderColor: "rgb(34, 211, 238)",
          pointBackgroundColor: "rgb(34, 211, 238)"
        }]
      },
      options: {
        scales: {
          r: {
            min: 0,
            max: 100,
            ticks: { stepSize: 25, color: "#94a3b8", backdropColor: "transparent" },
            grid: { color: "#1e293b" },
            angleLines: { color: "#1e293b" },
            pointLabels: { color: "#e2e8f0", font: { size: 12 } }
          }
        },
        plugins: { legend: { display: false } }
      }
    });
  } else {
    radarChart.data.datasets[0].data = dataVals;
    radarChart.update();
  }
}

function exportMarkdown() {
  const { dimScores, overall, tier, constrained, floorReasons } = computeScores();
  const org = document.getElementById("orgNameInput").value || "My Organisation";
  const subsector = document.getElementById("subsectorSelect").value;
  const actions = getActions(dimScores, subsector);
  const dateStr = new Date().toISOString().slice(0, 10);

  const md = [
    `# PQC-ASSESS Board Brief: ${org}`,
    `**Date:** ${dateStr} | **Subsector:** ${subsector} | **Weights:** Provisional Equal Weights (v1.0.0)`,
    ``,
    `> Assessment aid only (PORI Framework, Pandey & Navle, 2026). Not a compliance certification.`,
    ``,
    `## Executive Scorecard`,
    `- **Overall PORI Score:** ${overall.toFixed(1)} / 100`,
    `- **Readiness Tier:** ${constrained ? `${tier}* (Constrained: ${floorReasons.join("; ")})` : tier}`,
    ``,
    `| Dimension | Score (0-100) |`,
    `| :--- | :---: |`,
    `| Governance & Strategic Commitment | ${dimScores.GOV.toFixed(1)} |`,
    `| Cryptographic Visibility | ${dimScores.VIS.toFixed(1)} |`,
    `| Technical Agility | ${dimScores.AGI.toFixed(1)} |`,
    `| Human Capital | ${dimScores.HUM.toFixed(1)} |`,
    `| Ecosystem Coordination | ${dimScores.ECO.toFixed(1)} |`,
    ``,
    `## Top Prioritised Actions`,
    ...actions.map((a, i) => `${i + 1}. ${a.text}`)
  ].join("\n");

  const blob = new Blob([md], { type: "text/markdown;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `pori-board-brief-${dateStr}.md`;
  a.click();
  URL.revokeObjectURL(url);
}

["sliderX", "sliderY", "sliderZ"].forEach((id) => {
  document.getElementById(id).addEventListener("input", updateMosca);
});
document.getElementById("subsectorSelect").addEventListener("change", updateDashboard);
document.getElementById("exportMdBtn").addEventListener("click", exportMarkdown);

renderQuestions();
updateMosca();
updateDashboard();
