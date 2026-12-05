/*
 * PORI scoring for the browser. Mirrors src/pqc_assess/scoring.py exactly
 * (tests/test_web_parity.py runs both on the same input and compares).
 * Works as a browser global (window.PoriScoring) and as a CommonJS module.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.PoriScoring = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var ACTION_BIAS = {
    ACT_INV: 15, ACT_OWN: 10, ACT_CBM: 6, ACT_BUD: 5, ACT_TLS: 4,
    ACT_AGL: 0, ACT_CRT: 0, ACT_PRO: 0, ACT_TRN: 0, ACT_SIG: -3, ACT_CLI: -5
  };
  var IT_SERVICES = "IT Services & Outsourcing";

  function round(x, d) {
    var f = Math.pow(10, d);
    return Math.round((x + Number.EPSILON) * f) / f;
  }

  function itemsForMode(data, mode) {
    var out = {};
    var dims = data.instrument.dimensions;
    Object.keys(dims).forEach(function (code) {
      out[code] = dims[code].items.filter(function (it) { return mode === "full" || it.lite; });
    });
    return out;
  }

  function statusLabel(s) {
    if (s < 25) return "Critical Gap";
    if (s < 50) return "Exploratory";
    if (s < 75) return "Developing";
    return "Transition-Ready";
  }

  function tierFor(score, tiersCfg) {
    var tiers = tiersCfg.tiers.slice().sort(function (a, b) { return a.min_score - b.min_score; });
    var chosen = tiers[0];
    tiers.forEach(function (t) { if (score >= t.min_score) chosen = t; });
    return chosen;
  }

  function resolveTier(overall, vis, gov, tiersCfg) {
    var tier = tierFor(overall, tiersCfg);
    var floor = tiersCfg.floor_rules || {};
    var capId = floor.cap_tier_id || 2;
    var minVis = floor.min_vis != null ? floor.min_vis : 25;
    var minGov = floor.min_gov != null ? floor.min_gov : 25;
    var reasons = [];
    if (vis < minVis) reasons.push("Cryptographic Visibility Gap (<" + minVis + ")");
    if (gov < minGov) reasons.push("Governance Gap (<" + minGov + ")");
    if (!reasons.length || tier.id < capId) {
      return { tier: tier, name: tier.name, constrained: false, reason: null };
    }
    var reason = reasons.join("; ");
    if (tier.id > capId) {
      var capped = tiersCfg.tiers.filter(function (t) { return t.id === capId; })[0];
      return { tier: capped, name: capped.name + "* (capped from Tier " + tier.id + " by " + reason + ")", constrained: true, reason: reason };
    }
    return { tier: tier, name: tier.name + "* (Constrained by " + reason + ")", constrained: true, reason: reason };
  }

  function mosca(input) {
    var m = input.mosca;
    if (!m) return null;
    var margin = round(m.data_shelf_life_years + m.migration_years - m.crqc_horizon_years, 1);
    return {
      x: m.data_shelf_life_years, y: m.migration_years, z: m.crqc_horizon_years,
      margin: margin, exposed: margin > 0
    };
  }

  function buildActions(input, data, dimScores, itemsInMode, itemScores, naItems, moscaRes) {
    var byAction = {};
    Object.keys(itemsInMode).forEach(function (code) {
      itemsInMode[code].forEach(function (it) {
        if (naItems[it.id]) return;
        (byAction[it.action_id] = byAction[it.action_id] || []).push(it.id);
      });
    });
    var toe = input.toe || {};
    var clientPressure = toe.client_pressure != null ? toe.client_pressure : 4;
    var tms = toe.top_management_support != null ? toe.top_management_support : 4;
    var regPressure = toe.regulatory_pressure != null ? toe.regulatory_pressure : 4;
    var subsector = (input.context || {}).subsector || IT_SERVICES;
    var actions = data.crosswalk.actions;

    var rows = Object.keys(actions).map(function (id) {
      var meta = actions[id];
      var ids = byAction[id] || [];
      var reasons = [];
      var gap;
      if (ids.length) {
        gap = 100 * ids.reduce(function (a, i) { return a + (1 - (itemScores[i] || 0) / 4); }, 0) / ids.length;
        reasons.push(Math.round(gap) + "% gap across " + ids.join(", "));
      } else {
        gap = 100 - (dimScores[meta.dimension] || 0) - 10;
        reasons.push("inferred from " + meta.dimension);
      }
      var u = gap + (ACTION_BIAS[id] || 0);
      if (subsector === IT_SERVICES && (id === "ACT_CLI" || id === "ACT_CBM")) {
        u += id === "ACT_CLI" ? 18 : 8; reasons.push("IT services intermediary role");
      }
      if (clientPressure >= 5 && (id === "ACT_CLI" || id === "ACT_CBM")) {
        u += id === "ACT_CLI" ? 10 : 8; reasons.push("high client pressure");
      }
      if (tms < 3.5 && (id === "ACT_OWN" || id === "ACT_BUD")) {
        u += id === "ACT_OWN" ? 12 : 10; reasons.push("low top-management support");
      }
      if (regPressure >= 5 && (id === "ACT_PRO" || id === "ACT_SIG")) {
        u += 6; reasons.push("high regulatory pressure");
      }
      if (moscaRes && moscaRes.exposed && (id === "ACT_TLS" || id === "ACT_INV")) {
        u += Math.min(15, 5 + moscaRes.margin); reasons.push("Mosca exposure (" + moscaRes.margin + "y)");
      }
      return {
        id: id, title: meta.title, why: meta.why || "", crosswalk: meta.crosswalk || [],
        urgency: round(u, 1), reasons: reasons,
        drivers: ids.filter(function (i) { return (itemScores[i] || 0) <= 1; })
      };
    });

    var done = input.completed_actions || {};
    // Stable sort, descending urgency (matches Python's sorted(..., reverse=True)).
    function bySort(list) {
      return list.map(function (r, i) { return [r, i]; })
        .sort(function (a, b) { return (b[0].urgency - a[0].urgency) || (a[1] - b[1]); })
        .map(function (p) { return p[0]; });
    }
    var pending = bySort(rows.filter(function (r) { return !done[r.id]; }));
    var completed = bySort(rows.filter(function (r) { return !!done[r.id]; }));
    pending.forEach(function (r, rank) {
      r.completed = false;
      r.horizon = rank < 3 ? "Immediate (0-90 days)" : rank < 6 ? "Near-Term (3-6 months)" : "Medium-Term (6-12 months)";
    });
    completed.forEach(function (r) { r.completed = true; r.horizon = "Completed (Maintain)"; });
    return pending.concat(completed);
  }

  function regulatoryClock(todayIso, data) {
    var fw = data.crosswalk.frameworks || {};
    var today = Date.parse(todayIso + "T00:00:00Z");
    return (data.crosswalk.deadlines || []).map(function (d) {
      var days = Math.round((Date.parse(d.date + "T00:00:00Z") - today) / 86400000);
      var meta = fw[d.framework] || {};
      return {
        id: d.id, date: d.date, milestone: d.milestone, framework: meta.name || d.framework, url: meta.url || null,
        days: days,
        status: days < 0 ? "passed" : days <= 365 ? "imminent" : days <= 1095 ? "approaching" : "future"
      };
    }).sort(function (a, b) { return a.date < b.date ? -1 : a.date > b.date ? 1 : 0; });
  }

  function computeResult(input, data, todayIso) {
    var mode = input.mode === "full" ? "full" : "lite";
    var itemsInMode = itemsForMode(data, mode);
    var weights = data.weights.indicator_weights || {};
    var dimWeights = data.weights.dimension_weights;
    var evMult = data.weights.evidence_multipliers;
    var responses = input.responses || {};
    var dims = [], dimScores = {}, itemScores = {}, naItems = {}, missing = [];
    var evTotal = 0, evN = 0;

    Object.keys(itemsInMode).forEach(function (code) {
      var pairs = [];
      itemsInMode[code].forEach(function (it) {
        var r = responses[it.id];
        if (!r) missing.push(it.id);
        var isNa = !!(r && r.is_na);
        if (isNa) { naItems[it.id] = true; return; }
        var s = r && r.score != null ? r.score : 0;
        var ev = (r && r.evidence_level) || "E0";
        var w = weights[it.id] != null ? weights[it.id] : 1;
        pairs.push([s, w]);
        itemScores[it.id] = s;
        evTotal += evMult[ev] != null ? evMult[ev] : 0.25;
        evN += 1;
      });
      var wsum = pairs.reduce(function (a, p) { return a + p[1]; }, 0);
      var score = wsum > 0 ? round(100 * pairs.reduce(function (a, p) { return a + (p[1] / wsum) * (p[0] / 4); }, 0), 2) : 0;
      dimScores[code] = score;
      var meta = data.instrument.dimensions[code];
      dims.push({ code: code, name: meta.name, short: meta.short || code, score: score, status: statusLabel(score), active: pairs.length });
    });

    var dwSum = Object.keys(dimScores).reduce(function (a, c) { return a + dimWeights[c]; }, 0);
    var overall = round(Object.keys(dimScores).reduce(function (a, c) { return a + (dimWeights[c] / dwSum) * dimScores[c]; }, 0), 2);
    var tier = resolveTier(overall, dimScores.VIS, dimScores.GOV, data.tiers);
    var moscaRes = mosca(input);

    return {
      mode: mode,
      overall: overall,
      dims: dims,
      dimScores: dimScores,
      tier: tier,
      confidence: evN ? round((evTotal / evN) * 100, 1) : 0,
      missing: missing,
      mosca: moscaRes,
      actions: buildActions(input, data, dimScores, itemsInMode, itemScores, naItems, moscaRes),
      clock: regulatoryClock(todayIso || input.assessment_date, data)
    };
  }

  return { computeResult: computeResult, itemsForMode: itemsForMode, statusLabel: statusLabel };
});
