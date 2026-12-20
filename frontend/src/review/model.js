export const classes = { verified: "Verified", matching: "Matching Indicator", lead: "Unverified Lead" };
const status = { VERIFIED: "verified", MATCHING_INDICATOR: "matching", UNVERIFIED_LEAD: "lead" };
export const pretty = (key) =>
  (key || "")
    .toLowerCase()
    .replace(/_/g, " ")
    .replace(/^./, (t) => t.toUpperCase());
const kind = (value) =>
  ({
    username: "Username",
    ip: "IP",
    apk: "APK",
    phone_number: "Phone",
    ip_address: "IP",
    file_hash: "File hash",
    url: "URL",
    apk_artifact: "APK",
  })[value.toLowerCase()] || pretty(value);
const allowed = new Set(["SUCCESS", "STATIC_ARTIFACT"]);
const short = (value) => (value.length > 30 ? value.slice(0, 20) + "…" + value.slice(-6) : value);

// Each entry in requirements is one necessary group of alternative record IDs.
// Unknown or incomplete support cannot validate an edge. Exclusions never write to the API.
export function fromReview(raw) {
  const records = raw.records.map((r) => ({
    id: "E" + r.id,
    group: r.source_name.trim().toLowerCase(),
    source: r.source_name,
    ref: r.source_reference,
    at: r.collected_at_utc,
    hash: r.content_hash,
    query: { type: r.evidence_type, value: r.original_indicator },
    gap:
      !allowed.has(r.lookup_status) || ["FAILED_LOOKUP", "NEGATIVE_RESULT"].includes(r.record_category),
    status: r.lookup_status,
    kind: kind(r.evidence_type),
  }));
  const index = new Map(records.map((r) => [r.id, r]));
  const links = raw.links.map((l) => {
    const requirements = [l.source_evidence_ids, l.target_evidence_ids].map((ids) =>
      ids.map((id) => "E" + id),
    );
    function entity(value, group) {
      const type = index.get(group[0])?.kind || "Indicator";
      return { id: JSON.stringify([type, value]), title: short(value), value, kind: type };
    }
    return {
      id: "C" + l.id,
      correlationId: l.id,
      a: entity(l.source_indicator, requirements[0]),
      b: entity(l.target_indicator, requirements[1]),
      requirements,
      title: l.rule_name,
      level: status[l.effective_confidence_label] || "lead",
      reason: l.explanation,
      caveat: l.limitations,
      review: l.review_status,
      freshness: l.freshness_status,
      conflict: l.conflict_status,
      explanation: l.confidence_explanation,
    };
  });
  return { ...raw, links, records };
}

export function project(data, exclude = "") {
  const index = new Map(data.records.filter((r) => !r.gap).map((r) => [r.id, r]));
  const visible = [],
    impacted = [],
    unresolved = [],
    dismissed = [];
  for (const link of data.links) {
    if (link.review === "DISMISSED_FALSE_LINK") {
      dismissed.push(link);
      continue;
    }
    const groups = link.requirements.map((group) => group.map((id) => index.get(id)));
    if (!groups.length || groups.some((g) => !g.length || g.some((r) => !r))) {
      unresolved.push(link);
      continue;
    }
    const supports = [...new Set(groups.flat())];
    const remaining = supports.filter((r) => r.group !== exclude);
    if (remaining.length !== supports.length) {
      impacted.push({ ...link, lost: groups.some((g) => g.every((r) => r.group === exclude)) });
      continue; // even partial changes need reassessment; never carry a stale label
    }
    visible.push({ ...link, supports });
  }
  return { visible, impacted, unresolved, dismissed };
}

export function detect(input) {
  const s = input.trim();
  if (!s) return "";
  if (/^https?:\/\//i.test(s)) return "URL";
  if (/^\S+@[^@ ]+\.[^@ ]+$/.test(s)) return "Email";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split(".").every((v) => +v < 256)) return "IP";
  if (s.includes(":")) {
    try {
      if (new URL("http://[" + s + "]/").hostname.startsWith("[")) return "IP";
    } catch {
      /* text */
    }
  }
  if (/^[\da-f]{64}$/i.test(s)) return "SHA-256";
  if (/^\+?[\d ().-]+$/.test(s) && /^\d{7,15}$/.test(s.replace(/\D/g, ""))) return "Phone";
  if (/^@[\w.-]+$/.test(s)) return "Username";
  if (/^(org|com|net)\.[\w-]+\.[\w.-]+$/.test(s)) return "Package or host";
  if (/^[a-z\d.-]+\.[a-z]{2,}\.?$/i.test(s)) return "Domain";
  return "Text";
}
export function matches(value, query) {
  const text = String(value || ""),
    q = query.trim();
  if (!q) return true;
  if (detect(q) === "Phone")
    return (text.match(/\+?\d[\d ().-]{5,}\d/g) || []).some(
      (n) => n.replace(/\D/g, "") === q.replace(/\D/g, ""),
    );
  if (detect(q) === "URL") return text.includes(q);
  return text.toLowerCase().includes(q.toLowerCase().replace(/^@(?=.)/, ""));
}
export const hitRecord = (r, q) =>
  [
    r.id,
    r.source,
    r.ref,
    r.hash,
    ...Object.values(r.query),
    ...(r.body ? Object.values(r.body) : []),
  ].some((t) => matches(t, q));
export const hitLink = (l, q) =>
  [l.id, l.title, l.a.value, l.b.value, l.relation, l.reason].some((t) => matches(t, q)) ||
  l.supports.some((r) => [r.id, r.source, r.ref, r.hash].some((t) => matches(t, q))) ||
  Object.entries(l.fields || {}).some(([id, path]) =>
    matches(l.supports.find((r) => r.id === id)?.body?.[path.slice(1)], q),
  );

export async function verifySample(records) {
  const failed = [];
  for (const r of records) {
    const bytes = new TextEncoder().encode(JSON.stringify([r.ref, r.at, r.query, r.body]));
    const buf = await crypto.subtle.digest("SHA-256", bytes);
    const hex = Array.from(new Uint8Array(buf), (x) => x.toString(16).padStart(2, "0")).join("");
    if (hex !== r.hash) failed.push(r.id);
  }
  return failed.length
    ? "Changed records: " + failed.join(", ")
    : records.length + " records match the bundled SHA-256 baseline.";
}
export function reportFor(data, links, filters, projection, notes = {}) {
  const ids = new Set(links.flatMap((l) => l.supports.map((r) => r.id)));
  return {
    case_reference: data.ref,
    case_title: data.title,
    dataset: data.description,
    generated_utc: new Date().toISOString(),
    status: "Training draft",
    filters,
    excluded_findings: projection.impacted.map((l) => l.id),
    findings: links.map(({ supports, ...l }) => ({
      ...l,
      classification: classes[l.level],
      review_note: notes[l.id]?.trim() || null,
      evidence: supports.map((r) => r.id),
    })),
    evidence: data.records.filter((r) => ids.has(r.id)),
    gaps: data.records.filter((r) => r.gap && r.group !== filters.exclude),
  };
}
