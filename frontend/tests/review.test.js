import test from "node:test";
import assert from "node:assert/strict";
import { samples, examples } from "../src/review/sample.js";
import {
  detect,
  fromReview,
  hitLink,
  matches,
  project,
  reportFor,
  verifySample,
} from "../src/review/model.js";

const [sample, bern] = samples;
const all = project(sample);

test("all seven saved-data examples locate their intended relationships", () => {
  const tags = ["Phone", "Email", "Username", "Domain", "IP", "URL", "Package or host"];
  assert.equal(examples.length, 7);
  examples.forEach(([, value, id], i) => {
    assert.equal(detect(value), tags[i]);
    assert.ok(
      all.visible.some((l) => l.id === id && hitLink(l, value)),
      id,
    );
  });
  assert.equal(detect("2001:db8::4"), "IP");
  assert.equal(detect("a".repeat(64)), "SHA-256");
  assert.ok(matches("+12025550147", "+1 (202) 555-0147"));
  assert.equal(matches("https://host.example/A", "https://host.example/a"), false);
});
test("a shared host or account name never gets an identity verdict", () => {
  assert.deepEqual(
    ["verified", "matching", "lead"].map((k) => all.visible.filter((l) => l.level === k).length),
    [9, 2, 3],
  );
  for (const id of ["F11", "F14"]) assert.equal(all.visible.find((l) => l.id === id).level, "lead");
  const namesake = all.visible.find((l) => l.id === "F14");
  assert.notEqual(namesake.a.id, namesake.b.id);
});
test("exclude a source and its mirror together without changing the underlying case", () => {
  const before = structuredClone(sample);
  const result = project(sample, "profile");
  assert.deepEqual(
    result.impacted.map((l) => l.id),
    ["F06", "F07", "F14"],
  );
  assert.equal(result.visible.length, 11);
  assert.ok(result.visible.every((l) => l.supports.every((r) => r.group !== "profile")));
  assert.deepEqual(before, sample);
  assert.equal(project(sample).visible.length, 14);
});
test("independent groups and known mirrors are distinct", () => {
  assert.deepEqual(
    project(bern, "ror").visible.map((l) => l.id),
    ["B02"],
  );
  const link = all.visible.find((l) => l.id === "F07");
  assert.deepEqual(link.requirements, [["E01"], ["E02", "E03"]]);
  assert.equal(project(sample, "dns").impacted.length, 3);
});
test("partial support is flagged, and incomplete or dismissed links stay out of the map", () => {
  const base = structuredClone(sample);
  base.records.find((r) => r.id === "E03").group = "alternate";
  assert.equal(project(base, "alternate").impacted.find((l) => l.id === "F07").lost, false);
  base.records.find((r) => r.id === "E01").gap = true;
  base.links.find((l) => l.id === "F06").review = "DISMISSED_FALSE_LINK";
  base.links.find((l) => l.id === "F11").requirements.push(["missing"]);
  const result = project(base);
  assert.ok(result.unresolved.some((l) => l.id === "F11"));
  assert.ok(result.unresolved.some((l) => l.id === "F07"));
  assert.deepEqual(
    result.dismissed.map((l) => l.id),
    ["F06"],
  );
  assert.ok(result.visible.every((l) => !["F06", "F07", "F11"].includes(l.id)));
});
test("integrity check catches a changed field in a copy of a sample record", async () => {
  for (const sampleCase of samples)
    assert.match(await verifySample(sampleCase.records), /records match/);
  const changed = structuredClone(sample.records);
  changed[0].body = { value: "changed" };
  assert.match(await verifySample(changed), /Changed records: E01/);
});
test("filtered drafts retain referenced evidence, applicable notes and collection gaps only", () => {
  const result = project(sample, "profile");
  const report = reportFor(sample, result.visible.slice(0, 1), { exclude: "profile" }, result, {
    F01: "Source review",
    F07: "not exported",
  });
  assert.deepEqual(
    report.evidence.map((e) => e.id),
    ["E01"],
  );
  assert.equal(report.findings[0].review_note, "Source review");
  assert.equal(report.gaps.length, 1);
  assert.equal(report.findings[0].classification, "Verified");
  assert.equal(JSON.stringify(report).includes("not exported"), false);
  for (const e of report.evidence) assert.ok(e.hash && e.query && e.ref && e.at);
});
test("server-provided labels survive projection, and missing sources fail closed", () => {
  const raw = {
    records: [1, 2].map((id) => ({
      id,
      source_name: "DNS",
      evidence_type: "DOMAIN",
      original_indicator: id + ".example",
      lookup_status: "SUCCESS",
      record_category: "OBSERVATION",
    })),
    identifiers: [],
    links: [
      {
        id: 12,
        source_evidence_ids: [1],
        target_evidence_ids: [2],
        source_indicator: "1.example",
        target_indicator: "2.example",
        review_status: "PENDING_REVIEW",
        effective_confidence_label: "UNVERIFIED_LEAD",
      },
    ],
  };
  const result = project(fromReview(raw));
  assert.equal(result.visible[0].level, "lead");
  assert.equal(result.visible[0].correlationId, 12);
  assert.equal(project(fromReview(raw), "dns").visible.length, 0);
  raw.records[1].lookup_status = "TIMEOUT";
  assert.equal(project(fromReview(raw)).unresolved.length, 1);
});
