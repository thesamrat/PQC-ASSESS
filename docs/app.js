/* PQC-ASSESS web app. All logic is local; scoring lives in scoring.js. */
(function () {
  "use strict";

  var DATA = window.PORI_DATA;
  var S = window.PoriScoring;
  var STORE_KEY = "pqc-assess:v1.1";
  var SCALE = ["Not started", "Ad hoc", "Defined / piloted", "Operational", "Institutionalised"];
  var EVIDENCE = [
    ["E0", "E0 self-report"], ["E1", "E1 policy / plan"], ["E2", "E2 operational record"], ["E3", "E3 automated artefact"]
  ];
  var SVGNS = "http://www.w3.org/2000/svg";

  function todayIso() { return new Date().toISOString().slice(0, 10); }
  function uuid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return "web-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
  }
  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function blankState() {
    return {
      instrument_version: DATA.instrument.version,
      assessment_uuid: uuid(),
      assessment_date: todayIso(),
      mode: "lite",
      context: { organisation_label: "My Organisation", subsector: "IT Services & Outsourcing" },
      mosca: { data_shelf_life_years: 10, migration_years: 5, crqc_horizon_years: 10 },
      responses: {},
      completed_actions: {}
    };
  }

  function load() {
    try {
      var raw = localStorage.getItem(STORE_KEY);
      if (raw) {
        var s = JSON.parse(raw);
        if (s && s.responses && s.mosca) return s;
      }
    } catch (e) { /* storage disabled: fall through */ }
    return blankState();
  }

  var state = load();
  function save() {
    try { localStorage.setItem(STORE_KEY, JSON.stringify(state)); } catch (e) { /* private mode */ }
  }

  function toast(msg) {
    var t = $("toast");
    t.textContent = msg;
    t.classList.remove("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.classList.add("hidden"); }, 2600);
  }

  /* ------------------------------------------------------------- Mosca */

  function renderMosca() {
    var m = state.mosca;
    $("sliderX").value = m.data_shelf_life_years;
    $("sliderY").value = m.migration_years;
    $("sliderZ").value = m.crqc_horizon_years;
    $("valX").textContent = m.data_shelf_life_years + " yrs";
    $("valY").textContent = m.migration_years + " yrs";
    $("valZ").textContent = m.crqc_horizon_years + " yrs";
    var x = m.data_shelf_life_years, y = m.migration_years, z = m.crqc_horizon_years;
    var span = Math.max(x + y, z) * 1.1 || 1;
    $("segX").style.width = (100 * x / span) + "%";
    $("segY").style.left = (100 * x / span) + "%";
    $("segY").style.width = (100 * y / span) + "%";
    $("zLine").style.left = "calc(" + (100 * z / span) + "% - 1px)";
    var badge = $("moscaBadge"), summary = $("moscaSummary");
    var margin = x + y - z;
    if (margin > 0) {
      badge.className = "status bad";
      badge.textContent = "Exposed: X + Y = " + (x + y) + " > Z = " + z;
      summary.textContent = "Data you encrypt today must stay secret for " + x + " years and migration takes about " + y +
        " years, so it remains sensitive " + margin + " year(s) after the assumed CRQC arrival. Traffic recorded now is at risk: " +
        "prioritise a cryptographic inventory and hybrid ML-KEM key exchange (TLS X25519MLKEM768, SSH mlkem768x25519-sha256).";
    } else {
      badge.className = "status ok";
      badge.textContent = "Within margin: X + Y = " + (x + y) + " ≤ Z = " + z;
      summary.textContent = "You have " + (-margin) + " year(s) of buffer under this assumption. The buffer shrinks every year migration is deferred; " +
        "use it to build inventory, automate certificates and add PQC clauses to procurement.";
    }
  }

  /* --------------------------------------------------------- Questions */

  function renderQuestions() {
    var host = $("questions");
    host.textContent = "";
    var items = S.itemsForMode(DATA, state.mode);
    Object.keys(items).forEach(function (code) {
      var dim = DATA.instrument.dimensions[code];
      var block = el("div", "dim-block");
      block.appendChild(el("h3", "dim-title", dim.name));
      items[code].forEach(function (it) { block.appendChild(renderQuestion(it)); });
      host.appendChild(block);
    });
  }

  function renderQuestion(it) {
    var r = state.responses[it.id];
    var card = el("div", "q" + (r ? "" : " unanswered"));
    card.id = "q-" + it.id;
    var head = el("div", "q-head");
    head.appendChild(el("span", "q-id mono", it.id));
    head.appendChild(el("span", "q-text", it.prompt));
    card.appendChild(head);

    var controls = el("div", "q-controls");
    var seg = el("div", "seg");
    seg.setAttribute("role", "radiogroup");
    seg.setAttribute("aria-label", it.id + " rating");
    var options = [0, 1, 2, 3, 4];
    if (it.allow_na) options.push("na");
    options.forEach(function (v) {
      var label = el("label");
      var input = el("input");
      input.type = "radio";
      input.name = "r-" + it.id;
      input.value = String(v);
      input.checked = !!r && (v === "na" ? !!r.is_na : !r.is_na && r.score === v);
      input.addEventListener("change", function () {
        var prev = state.responses[it.id] || { evidence_level: "E0" };
        state.responses[it.id] = v === "na"
          ? { score: null, is_na: true, evidence_level: prev.evidence_level || "E0" }
          : { score: v, is_na: false, evidence_level: prev.evidence_level || "E0" };
        card.classList.remove("unanswered");
        hint.textContent = v === "na" ? "Not applicable: excluded from scoring." : v + " = " + SCALE[v];
        update();
      });
      label.appendChild(input);
      label.appendChild(el("span", null, v === "na" ? "N/A" : String(v)));
      label.title = v === "na" ? "Not applicable" : SCALE[v];
      seg.appendChild(label);
    });
    controls.appendChild(seg);

    var ev = el("select", "ev");
    ev.setAttribute("aria-label", it.id + " evidence level");
    EVIDENCE.forEach(function (pair) {
      var o = el("option", null, pair[1]);
      o.value = pair[0];
      ev.appendChild(o);
    });
    ev.value = (r && r.evidence_level) || "E0";
    ev.addEventListener("change", function () {
      if (!state.responses[it.id]) state.responses[it.id] = { score: 0, is_na: false };
      state.responses[it.id].evidence_level = ev.value;
      card.classList.remove("unanswered");
      update();
    });
    controls.appendChild(ev);
    card.appendChild(controls);

    var hint = el("div", "scale-hint", r ? (r.is_na ? "Not applicable: excluded from scoring." : r.score + " = " + SCALE[r.score]) : "Unanswered (scored as 0)");
    card.appendChild(hint);
    return card;
  }

  /* --------------------------------------------------------- Scorecard */

  function radar(dims) {
    var size = 300, cx = 150, cy = 150, r = 100, n = dims.length;
    function pt(i, v) {
      var a = -Math.PI / 2 + 2 * Math.PI * i / n;
      return [cx + r * v / 100 * Math.cos(a), cy + r * v / 100 * Math.sin(a)];
    }
    function poly(vals) { return vals.map(function (v, i) { return pt(i, v).map(function (c) { return c.toFixed(1); }).join(","); }).join(" "); }
    var svg = document.createElementNS(SVGNS, "svg");
    svg.setAttribute("viewBox", "-60 -6 " + (size + 120) + " " + (size + 12));
    svg.setAttribute("width", size + 120);
    svg.setAttribute("height", size);
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Radar chart: " + dims.map(function (d) { return d.short + " " + Math.round(d.score); }).join(", "));
    [25, 50, 75, 100].forEach(function (ring) {
      var p = document.createElementNS(SVGNS, "polygon");
      p.setAttribute("points", poly(dims.map(function () { return ring; })));
      p.setAttribute("class", "ring");
      svg.appendChild(p);
    });
    dims.forEach(function (d, i) {
      var e = pt(i, 100), l = pt(i, 124);
      var line = document.createElementNS(SVGNS, "line");
      line.setAttribute("x1", cx); line.setAttribute("y1", cy);
      line.setAttribute("x2", e[0]); line.setAttribute("y2", e[1]);
      line.setAttribute("class", "axis");
      svg.appendChild(line);
      var t = document.createElementNS(SVGNS, "text");
      t.setAttribute("x", l[0]); t.setAttribute("y", l[1]);
      t.setAttribute("text-anchor", Math.abs(l[0] - cx) < 10 ? "middle" : l[0] > cx ? "start" : "end");
      t.setAttribute("dominant-baseline", "middle");
      t.textContent = d.short;
      svg.appendChild(t);
    });
    var area = document.createElementNS(SVGNS, "polygon");
    area.setAttribute("points", poly(dims.map(function (d) { return d.score; })));
    area.setAttribute("class", "area");
    svg.appendChild(area);
    return svg;
  }

  function renderScore(res) {
    $("overall").textContent = res.overall.toFixed(1);
    $("tier").textContent = res.tier.tier.name + (res.tier.constrained ? "*" : "");
    $("tierSummary").textContent = res.tier.tier.summary;
    var fw = $("floorWarning");
    if (res.tier.constrained) {
      fw.classList.remove("hidden");
      fw.textContent = "Floor rule: " + res.tier.reason + ". Strength elsewhere cannot offset missing visibility or governance, so the tier is held at Tier " + res.tier.tier.id + " until this is fixed.";
    } else {
      fw.classList.add("hidden");
    }
    var rad = $("radar");
    rad.textContent = "";
    rad.appendChild(radar(res.dims));
    var bars = $("bars");
    bars.textContent = "";
    res.dims.forEach(function (d) {
      var row = el("div", "bar-row");
      row.appendChild(el("span", null, d.short));
      var bar = el("div", "bar");
      var fill = el("span", d.score < 25 ? "low" : d.score < 50 ? "mid" : "");
      fill.style.width = d.score + "%";
      bar.appendChild(fill);
      row.appendChild(bar);
      row.appendChild(el("span", "v", d.score.toFixed(0)));
      bars.appendChild(row);
    });
    $("confidence").textContent = res.confidence.toFixed(0) + "%";
    var total = 0;
    var items = S.itemsForMode(DATA, state.mode);
    Object.keys(items).forEach(function (c) { total += items[c].length; });
    var answered = total - res.missing.length;
    $("answered").textContent = answered + " / " + total;
    $("progress").textContent = answered + " of " + total + " answered";
  }

  /* ----------------------------------------------------------- Roadmap */

  function renderActions(res) {
    var list = $("actions");
    list.textContent = "";
    res.actions.forEach(function (a) {
      var key = a.horizon.split(" ")[0];
      var li = el("li", "action h-" + key + (a.completed ? " done" : ""));
      var box = el("input", "done-box");
      box.type = "checkbox";
      box.checked = a.completed;
      box.title = "Mark as completed";
      box.setAttribute("aria-label", "Mark " + a.id + " completed");
      box.addEventListener("change", function () {
        state.completed_actions[a.id] = box.checked;
        update();
      });
      li.appendChild(box);
      var body = el("div");
      var title = el("div", "title");
      title.appendChild(el("span", "tag h-" + key, a.horizon));
      title.appendChild(document.createTextNode(a.title));
      body.appendChild(title);
      body.appendChild(el("div", "why", a.why));
      if (a.drivers.length) body.appendChild(el("div", "why", "Driven by: " + a.drivers.join(", ")));
      body.appendChild(el("div", "xw", a.crosswalk.join(" · ")));
      li.appendChild(body);
      list.appendChild(li);
    });
    var sub = (state.context || {}).subsector;
    $("contextNote").textContent = sub === "IT Services & Outsourcing"
      ? "IT services intermediary mode: vendor CBOMs and client migration readiness are weighted up."
      : "Tailored for " + sub + ". Tick actions as you complete them.";
  }

  function renderClock(res) {
    var ul = $("clock");
    ul.textContent = "";
    res.clock.forEach(function (c) {
      var li = el("li");
      li.appendChild(el("span", "date mono", c.date));
      var mid = el("div");
      mid.appendChild(el("div", "m", c.milestone));
      var fw = el("div", "fw");
      if (c.url) {
        var a = el("a", null, c.framework);
        a.href = c.url;
        a.rel = "noopener noreferrer";
        a.target = "_blank";
        fw.appendChild(a);
      } else {
        fw.textContent = c.framework;
      }
      mid.appendChild(fw);
      li.appendChild(mid);
      li.appendChild(el("span", "pill " + c.status, c.days < 0 ? "passed" : c.days + " days"));
      ul.appendChild(li);
    });
  }

  /* ------------------------------------------------------------ Update */

  var last = null;
  function update() {
    state.assessment_date = todayIso();
    last = S.computeResult(state, DATA, todayIso());
    renderScore(last);
    renderActions(last);
    renderClock(last);
    save();
  }

  /* ------------------------------------------------------------ Export */

  function download(name, text, type) {
    var blob = new Blob([text], { type: type });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function exportJson() {
    var items = S.itemsForMode(DATA, state.mode);
    var ids = {};
    Object.keys(items).forEach(function (c) { items[c].forEach(function (it) { ids[it.id] = true; }); });
    var out = JSON.parse(JSON.stringify(state));
    out.responses = {};
    Object.keys(state.responses).forEach(function (k) { if (ids[k]) out.responses[k] = state.responses[k]; });
    download("pori-assessment-" + todayIso() + ".json", JSON.stringify(out, null, 2), "application/json");
    toast("Saved. Run: pqc-assess assess -i <file> -e scan.json");
  }

  function mdCell(s) { return String(s).replace(/\|/g, "\\|").replace(/\n/g, " "); }

  function exportMarkdown() {
    var r = last;
    var org = (state.context.organisation_label || "My Organisation").replace(/[<>`*_#\[\]|]/g, "").trim() || "My Organisation";
    var m = r.mosca;
    var lines = [
      "# PQC Readiness Board Brief: " + org,
      "",
      "**Date:** " + todayIso() + " | **Instrument:** PORI-" + (r.mode === "full" ? "Full" : "Lite") + " " + DATA.instrument.version +
        " | **Subsector:** " + state.context.subsector,
      "",
      "> Assessment aid only (PORI framework, Pandey & Navle, 2026), provisional equal weights. Self-reported: verify with `pqc-assess` evidence before external use. Not a compliance certification.",
      "",
      "## Bottom line",
      "",
      "* **PORI readiness:** " + r.overall.toFixed(1) + " / 100, **" + r.tier.name + "**",
      "* **Verification confidence:** " + r.confidence.toFixed(0) + "% of answers backed by evidence",
      m ? "* **Harvest-Now-Decrypt-Later (Mosca):** " + (m.exposed
        ? "EXPOSED. Data must stay secret " + m.x + " yrs + " + m.y + " yrs migration > " + m.z + "-yr CRQC planning horizon (" + m.margin + " yrs of exposure)."
        : "within margin by " + (-m.margin) + " yrs under a " + m.z + "-yr CRQC planning horizon.") : "",
      r.missing.length ? "* **Note:** " + r.missing.length + " indicator(s) unanswered and counted as 0." : "",
      "",
      "| Dimension | Score (0-100) | Status |",
      "| :--- | :---: | :--- |"
    ];
    r.dims.forEach(function (d) { lines.push("| " + d.name + " | " + d.score.toFixed(1) + " | " + d.status + " |"); });
    lines.push("", "## Decisions requested: next 90 days", "");
    r.actions.filter(function (a) { return !a.completed; }).slice(0, 3).forEach(function (a, i) {
      lines.push((i + 1) + ". **" + a.title + "**: " + a.why, "   _" + a.crosswalk.join("; ") + "_");
    });
    var next = r.actions.filter(function (a) { return !a.completed; }).slice(3, 6);
    if (next.length) {
      lines.push("", "## Then (3-6 months)", "");
      next.forEach(function (a) { lines.push("* " + a.title); });
    }
    var done = r.actions.filter(function (a) { return a.completed; });
    if (done.length) {
      lines.push("", "## Already done", "");
      done.forEach(function (a) { lines.push("* " + a.title); });
    }
    lines.push("", "## Regulatory clock", "", "| Date | Milestone | Days remaining |", "| :--- | :--- | ---: |");
    r.clock.filter(function (c) { return c.days >= 0; }).slice(0, 6).forEach(function (c) {
      lines.push("| " + c.date + " | " + mdCell(c.milestone) + " | " + c.days + " |");
    });
    lines.push("", "_Generated locally by PQC-ASSESS. No data left the browser._", "");
    download("pqc-board-brief-" + todayIso() + ".md", lines.filter(function (l) { return l !== null; }).join("\n"), "text/markdown;charset=utf-8");
  }

  function importJson(file) {
    var reader = new FileReader();
    reader.onload = function () {
      try {
        var d = JSON.parse(reader.result);
        if (!d || typeof d !== "object" || !d.responses) throw new Error("not a PQC-ASSESS assessment file");
        if (d.instrument_version && d.instrument_version !== DATA.instrument.version) {
          throw new Error("instrument " + d.instrument_version + " file: migrate it first with `pqc-assess assess -i file --save-json new.json`");
        }
        var fresh = blankState();
        fresh.mode = d.mode === "full" ? "full" : "lite";
        fresh.assessment_uuid = d.assessment_uuid || fresh.assessment_uuid;
        fresh.context = Object.assign(fresh.context, d.context || {});
        if (d.toe) fresh.toe = d.toe;
        if (d.mosca) fresh.mosca = Object.assign(fresh.mosca, d.mosca);
        var valid = {};
        Object.keys(DATA.instrument.dimensions).forEach(function (c) {
          DATA.instrument.dimensions[c].items.forEach(function (it) { valid[it.id] = true; });
        });
        Object.keys(d.responses).forEach(function (k) {
          var id = String(k).toUpperCase(), r = d.responses[k] || {};
          if (!valid[id]) return;
          var sc = r.score == null ? null : Math.max(0, Math.min(4, parseInt(r.score, 10) || 0));
          fresh.responses[id] = { score: sc, is_na: !!r.is_na, evidence_level: /^E[0-3]$/.test(r.evidence_level) ? r.evidence_level : "E0" };
        });
        Object.keys(d.completed_actions || {}).forEach(function (k) {
          if (DATA.crosswalk.actions[k]) fresh.completed_actions[k] = !!d.completed_actions[k];
        });
        state = fresh;
        syncInputs();
        renderQuestions();
        renderMosca();
        update();
        toast("Assessment loaded");
      } catch (e) {
        toast("Could not load: " + e.message);
      }
    };
    reader.readAsText(file);
  }

  /* ------------------------------------------------------------ Wiring */

  function syncInputs() {
    $("orgName").value = state.context.organisation_label || "";
    $("subsector").value = state.context.subsector || "IT Services & Outsourcing";
    $("modeLite").setAttribute("aria-pressed", String(state.mode !== "full"));
    $("modeFull").setAttribute("aria-pressed", String(state.mode === "full"));
  }

  [["sliderX", "data_shelf_life_years"], ["sliderY", "migration_years"], ["sliderZ", "crqc_horizon_years"]].forEach(function (p) {
    $(p[0]).addEventListener("input", function (e) {
      state.mosca[p[1]] = parseInt(e.target.value, 10);
      renderMosca();
      update();
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll(".chip[data-z]"), function (c) {
    c.addEventListener("click", function () {
      state.mosca.crqc_horizon_years = parseInt(c.getAttribute("data-z"), 10);
      renderMosca();
      update();
    });
  });
  $("orgName").addEventListener("input", function (e) { state.context.organisation_label = e.target.value; save(); });
  $("subsector").addEventListener("change", function (e) { state.context.subsector = e.target.value; update(); });
  $("modeLite").addEventListener("click", function () { state.mode = "lite"; syncInputs(); renderQuestions(); update(); });
  $("modeFull").addEventListener("click", function () { state.mode = "full"; syncInputs(); renderQuestions(); update(); });
  $("exportMd").addEventListener("click", exportMarkdown);
  $("exportJson").addEventListener("click", exportJson);
  $("importJson").addEventListener("click", function () { $("fileInput").click(); });
  $("fileInput").addEventListener("change", function (e) {
    if (e.target.files[0]) importJson(e.target.files[0]);
    e.target.value = "";
  });
  $("printBtn").addEventListener("click", function () { window.print(); });
  $("resetBtn").addEventListener("click", function () {
    if (!window.confirm("Clear all answers stored in this browser?")) return;
    state = blankState();
    syncInputs();
    renderQuestions();
    renderMosca();
    update();
  });

  $("sourcesNote").textContent = "Instrument " + DATA.instrument.version + " · crosswalk " + DATA.crosswalk.version;
  syncInputs();
  renderQuestions();
  renderMosca();
  update();
})();
