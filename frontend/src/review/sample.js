import nila from "./data/Case.json" with { type: "json" };
import bern from "./data/Website-comparison.json" with { type: "json" };
import { pretty } from "./model.js";

const names = {
  notice: "Grant notice",
  public_profile: "Public profile",
  profile_mirror: "Profile mirror",
  dns_record: "DNS record",
  catalogue: "App catalogue",
  lab_marker: "Training file",
  social_card: "Social profile",
  registration: "Registry request",
  ror: "ROR",
  wikidata: "Wikidata",
};
const families = {
  bulletin: "Grant notice",
  profile: "Profile and mirror",
  dns: "DNS records",
  catalogue: "App catalogue",
  lab: "Training file",
  social: "Social profile",
  ror: "ROR",
  wikidata: "Wikidata",
};
const titles = {
  F01: "Notice lists the application URL",
  F02: "Published phone number",
  F03: "Published contact email",
  F04: "Named liaison",
  F05: "Published app package",
  F06: "Website claimed by a profile",
  F07: "Shared application URL",
  F08: "Recorded IP address",
  F09: "Application host",
  F10: "Second host at the same IP",
  F11: "Two websites share one IP",
  F12: "Catalogue digest",
  F13: "File digest match",
  F14: "Reused account name",
  B01: "Website in ROR",
  B02: "Website in Wikidata",
  B03: "Matching website host",
};
const nodes = {
  desk: ["Nila Desk", "Organisation"],
  url: ["Grant application", "URL"],
  code: ["@nila-grants", "Code profile"],
  social: ["@nila-grants", "Social profile"],
  host: ["apply.nila.example", "Domain"],
  site: ["Profile website", "URL"],
  file: ["training.txt", "Test file"],
  hash: ["2be5a483…36f7b", "SHA-256"],
  person: ["Mira", "Person mentioned"],
  phone: ["+1 202 555 0147", "Phone"],
  ip: ["192.0.2.44", "IP"],
  package: ["org.example.nila", "APK package"],
};
export function sampleCase(d) {
  const demo = d.case_id === "TS-03";
  const records = [...d.sources, ...d.gaps].map((r) => ({
    id: r.id,
    group: r.family || r.source,
    groupName: families[r.family || r.source],
    source: names[r.source] || pretty(r.source),
    ref: r.source_url,
    at: r.collected_utc,
    hash: r.digest,
    query: r.parameters,
    body: r.body,
    gap: r.status !== "ok",
    status: r.status,
    kind: r.source_field || r.source,
  }));
  function entity(id) {
    const a = d.nodes[id],
      labels = demo && nodes[id];
    return {
      id,
      title: labels ? labels[0] : a.title,
      value: a.value,
      kind: labels ? labels[1] : pretty(a.kind),
    };
  }
  const links = d.findings.map((f) => {
    const fields = Object.keys(f.evidence),
      groups = new Map();
    for (const id of fields) {
      const group = records.find((r) => r.id === id).group;
      // Only the known profile mirror is equivalent. The two DNS answers are distinct requirements.
      const key = group === "profile" ? "profile" : id;
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(id);
    }
    return {
      id: f.id,
      title: titles[f.id],
      a: entity(f.a),
      b: entity(f.b),
      requirements: [...groups.values()],
      level: f.label.startsWith("V") ? "verified" : f.label.startsWith("M") ? "matching" : "lead",
      reason:
        f.id === "F07"
          ? "The notice and the profile publish the same grant URL. The archived profile is a copy, so it adds no independent support."
          : f.reason,
      fields: f.evidence,
      caveat:
        f.id === "F07"
          ? "The shared URL cannot establish who controls the account."
          : f.id === "F11"
            ? "Shared hosting alone cannot establish who owns either website."
            : "",
      relation: f.relation,
      review: "EXERCISE",
    };
  });
  return {
    ref: d.case_id,
    title: demo ? "Nila scholarship review" : "University of Bern",
    description: demo ? "Fictional training case" : "Transcribed public records",
    demo: true,
    examples: demo ? examples : null,
    defaultId: demo ? "F07" : "B03",
    links,
    records,
    identifiers: [],
  };
}
export const examples = [
  ["Phone", "+12025550147", "F02"],
  ["Email", "help@nila.example", "F03"],
  ["Username", "@nila-grants", "F14"],
  ["Domain", "apply.nila.example", "F08"],
  ["IP", "192.0.2.44", "F11"],
  ["URL", "https://apply.nila.example/grant", "F07"],
  ["APK package", "org.example.nila", "F12"],
];
export const samples = [sampleCase(nila), sampleCase(bern)];
