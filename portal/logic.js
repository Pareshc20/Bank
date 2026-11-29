/* Compliance posture portal — pure rules. Mirrors the bccm module's scoping, status and bucket rules. */
(function () {
  const REDACTION_MESSAGE = "This file contains unredacted account IDs or resource names. Export it again with --redacted.";
  const UNREDACTED = [/\b\d{12}\b/, /arn:aws[\w-]*:/, /s3:\/\//];
  const WINDOW_DAYS = { daily: 2, monthly: 31, quarterly: 92, annual: 366 };
  const BUCKET_ORDER = { high: 0, medium: 1, low: 2 };
  const SEVERITY_ORDER = { high: 0, medium: 1, low: 2 };
  const STATUS_ORDER = { fail: 0, error: 1, stale: 2, not_assessed: 3, incomplete: 4 };
  const BUCKET_LABEL = { high: "High risk", medium: "Medium risk", low: "Low risk" };
  const NEXT_ACTION = {
    fail: "Remediate failing resources",
    error: "Fix collection error",
    stale: "Refresh attestation",
    incomplete: "Add missing automated or manual evidence",
    not_assessed: "Collect evidence",
  };
  const CHECK_RESULTS = ["pass", "fail", "error"];
  const FULL_GAP = new Set(["fail", "error", "not_assessed", "stale"]);

  function clauseApplies(k, profile) {
    if (k.superseded) return false;
    if (!(k.bank_types.includes(profile.bank_type) || k.bank_types.includes("all"))) return false;
    return k.activities.length === 0 || k.activities.some((a) => (profile.activities || []).includes(a));
  }

  function effectiveDate(control, clauses) {
    if (control.effective_from) return control.effective_from;
    if (clauses.some((k) => !k.effective)) return null;
    return clauses.map((k) => k.effective).sort()[0] || null;
  }

  function scope(data, profile, asOf) {
    const byId = Object.fromEntries(data.clauses.map((k) => [k.id, k]));
    // Bank types without their own clauses yet are assessed against the SCB baseline, marked provisional.
    const hasOwn = data.clauses.some((k) => k.bank_types.includes(profile.bank_type));
    const provisional = !hasOwn && profile.bank_type !== "scb";
    if (provisional) profile = { ...profile, bank_type: "scb" };
    const current = [], upcoming = [], hidden = [];
    for (const c of data.controls) {
      const flagsOk = c.flags.length === 0 || c.flags.some((f) => (profile.flags || []).includes(f));
      const applicable = c.clauses.map((id) => byId[id]).filter((k) => k && clauseApplies(k, profile));
      if (!flagsOk || applicable.length === 0) { hidden.push(c.id); continue; }
      const eff = effectiveDate(c, applicable);
      const scoped = { ...c, applicable: applicable.map((k) => k.id), effective: eff };
      (eff === null || eff <= asOf ? current : upcoming).push(scoped);
    }
    return { current, upcoming, hidden, provisional };
  }

  function parseScan(text) {
    if (UNREDACTED.some((re) => re.test(text))) return { records: [], errors: [REDACTION_MESSAGE] };
    const records = [], errors = [];
    text.split(/\r?\n/).forEach((line, i) => {
      if (!line.trim()) return;
      let r;
      try { r = JSON.parse(line); } catch (e) { errors.push(`line ${i + 1}: not valid JSON`); return; }
      if (!r || typeof r !== "object" || Array.isArray(r)) { errors.push(`line ${i + 1}: not a record`); return; }
      for (const f of ["control_id", "result", "run_id", "checked_at"]) {
        if (!r[f]) { errors.push(`line ${i + 1}: missing ${f}`); return; }
      }
      records.push(r);
    });
    return errors.length ? { records: [], errors } : { records, errors };
  }

  // Run-level latest-wins per (control, cloud, account) for automated records: the newest run that
  // produced any record (including error, not_assessed, supporting) supersedes all older ones.
  function aggregate(records, scopedIds) {
    let ignored = 0;
    const latest = new Map();
    for (const r of records) {
      if (r.collector === "manual") continue;
      if (!scopedIds.has(r.control_id)) { if (CHECK_RESULTS.includes(r.result)) ignored++; continue; }
      const key = [r.control_id, r.cloud, r.account].join("|");
      const cur = latest.get(key);
      if (!cur || r.run_id > cur.run_id) latest.set(key, { run_id: r.run_id, recs: [r] });
      else if (r.run_id === cur.run_id) cur.recs.push(r);
    }
    // Every in-scope control with any automated record in its newest run(s) gets an entry, so a newer scan
    // whose newest run only says not_assessed/supporting is not skipped in favour of an older scan's result.
    const byControl = {};
    for (const { recs } of latest.values()) {
      for (const r of recs) {
        const c = (byControl[r.control_id] ||= { results: new Set(), failCount: 0, latest: "", latestAny: "" });
        if (r.checked_at > c.latestAny) c.latestAny = r.checked_at;
        if (!CHECK_RESULTS.includes(r.result)) continue;
        c.results.add(r.result);
        if (r.result === "fail") c.failCount++;
        if (r.checked_at > c.latest) c.latest = r.checked_at;
      }
    }
    for (const [id, c] of Object.entries(byControl)) {
      const result = c.results.size === 0 ? "not_assessed"
        : c.results.has("fail") ? "fail" : c.results.has("error") ? "error" : "pass";
      // latest: newest decisive result (drives staleness, as in bccm.status); else newest record of the run.
      byControl[id] = { result, failCount: c.failCount, latest: c.latest || c.latestAny };
    }
    return { byControl, ignored };
  }

  function ageDays(dateStr, now) {
    const [y, m, d] = dateStr.split("-").map(Number);
    const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    return Math.round((today - Date.UTC(y, m - 1, d)) / 864e5);
  }

  // True when the automated result is older than the control's frequency window (event: never).
  function automatedStale(control, scan, now) {
    const window = WINDOW_DAYS[control.frequency];
    return !!(scan && CHECK_RESULTS.includes(scan.result) && window !== undefined && scan.latest && ageDays(scan.latest.slice(0, 10), now) > window);
  }

  function status(control, scan, attestations, now) {
    const atts = attestations || [];
    const window = WINDOW_DAYS[control.frequency];
    const fresh = atts.some((a) => window === undefined || ageDays(a.attested_on, now) <= window);
    const stale = atts.length > 0 && !fresh;
    let s = scan && scan.result !== "not_assessed" ? scan.result : undefined;
    // Automated results older than the control's frequency window are stale.
    if (control.automation !== "manual" && automatedStale(control, scan, now)) s = "stale";
    if (control.automation === "automatable") return s || "not_assessed";
    if (control.automation === "manual") return fresh ? "attested" : stale ? "stale" : "not_assessed";
    if (s === "stale" || s === "fail" || s === "error") return s;
    if (s === "pass" && fresh) return "pass";
    if (s === "pass" || fresh) return "incomplete";
    return stale ? "stale" : "not_assessed";
  }

  function bucket(control, st, selfAnswer) {
    if (st === "pass" || st === "attested") return null;
    let full = FULL_GAP.has(st);
    if (st === "not_assessed" && selfAnswer) {
      if (selfAnswer === "in_place") return null;
      full = selfAnswer === "not_in_place";
    }
    if (control.severity === "high") return full ? "high" : "medium";
    return control.severity === "medium" ? "medium" : "low";
  }

  function posture(buckets) {
    for (const b of ["high", "medium", "low"]) if (buckets.includes(b)) return BUCKET_LABEL[b];
    return "No open gaps";
  }

  function rankGaps(rows) {
    return [...rows].sort((a, b) =>
      BUCKET_ORDER[a.bucket] - BUCKET_ORDER[b.bucket] ||
      SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity] ||
      (STATUS_ORDER[a.status] ?? 9) - (STATUS_ORDER[b.status] ?? 9) ||
      a.id.localeCompare(b.id));
  }

  function nextAction(row) {
    if (row.status === "not_assessed" && row.self) return "Provide evidence for self-declared answer";
    if (row.status === "stale" && row.staleAuto) return "Re-run collection";
    return NEXT_ACTION[row.status] || "";
  }

  const SELF_LABEL = { in_place: "In place", partly: "Partly in place", not_in_place: "Not in place" };
  function gapCsv(rows) {
    const q = (v) => { const s = String(v ?? ""); return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
    const head = ["Control", "Requirement", "Area", "Bucket", "Proposed severity", "Status", "Self-declared", "Failing resources", "Clauses", "Next action"];
    const lines = rows.map((r) => [r.id, r.title, r.area, BUCKET_LABEL[r.bucket] || "", r.severity, r.status.replace("_", " "),
      r.self ? SELF_LABEL[r.self] : "", r.failCount || 0, (r.clauses || []).join("; "), nextAction(r)].map(q).join(","));
    return [head.join(","), ...lines].join("\n") + "\n";
  }

  function sampleScan(scopedControls, now) {
    const runId = now.toISOString().replace(/[-:]/g, "").replace(/\.\d+Z$/, "Z");
    const checkedAt = now.toISOString().replace(/\.\d+Z$/, "Z");
    const accounts = ["acct-1a2b3c4d5e", "acct-9f8e7d6c5b"];
    const lines = [];
    const auto = scopedControls.filter((c) => c.automation !== "manual").sort((a, b) => a.id.localeCompare(b.id));
    auto.forEach((c, i) => {
      const base = { control_id: c.id, cloud: "aws", region: "ap-south-1", policy_id: c.id.toLowerCase() + "-sample",
        checked_at: checkedAt, run_id: runId, collector: "custodian/sample", note: "Sample data" };
      if (i % 4 === 0) {
        lines.push({ ...base, account: accounts[0], result: "fail", resource_id: `res-${(i * 7919).toString(16).padStart(10, "0").slice(0, 10)}` });
        lines.push({ ...base, account: accounts[1], result: "fail", resource_id: `res-${(i * 104729).toString(16).padStart(10, "0").slice(0, 10)}` });
      } else if (i % 7 === 0) {
        lines.push({ ...base, account: accounts[0], result: "error", resource_id: null, note: "Sample data: access denied in one region" });
      } else {
        for (const a of accounts) lines.push({ ...base, account: a, result: "pass", resource_id: null });
      }
    });
    return lines.map((l) => JSON.stringify(l)).join("\n") + "\n";
  }

  const api = { scope, parseScan, aggregate, status, bucket, posture, rankGaps, gapCsv, sampleScan, nextAction, automatedStale,
    REDACTION_MESSAGE, BUCKET_LABEL, SELF_LABEL };
  globalThis.Portal = api;
  if (typeof module !== "undefined") module.exports = api;
})();
