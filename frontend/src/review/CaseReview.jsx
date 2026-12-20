import { useMemo, useState, useRef } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronRight,
  FileDown,
  FileJson,
  FileText,
  GitCompare,
  Layers3,
  ShieldCheck,
  TriangleAlert,
  RotateCcw,
  Search,
  Waypoints,
  Clock3,
  Rows3,
  Filter,
  ShieldQuestion,
  Database,
  X,
  Clipboard,
  ArrowUpRight,
} from "lucide-react";
import { classes, detect, hitLink, hitRecord, matches, pretty, project, reportFor } from "./model";
import { LinkMap, EntityIcon } from "./LinkMap";
import "./review.css";

const levels = Object.keys(classes);
const explain = {
  verified: "A source directly supports the stated observation. Its scope is limited to that record.",
  matching:
    "Two records share an indicator. An investigator still needs to check what the overlap means.",
  lead: "The connection is tentative. Seek independent evidence before relying on it.",
};
const icons = { verified: ShieldCheck, matching: GitCompare, lead: ShieldQuestion };
const date = (t) => new Date(t).toISOString().slice(0, 19).replace("T", " ") + " UTC";
function Badge({ level }) {
  const Icon = icons[level];
  return (
    <span className={"cr-badge " + level}>
      <Icon size={14} />
      {classes[level]}
    </span>
  );
}
function Source({ record: r, field, open = false, bern }) {
  const [copied, set] = useState(false);
  const value = field && r.body?.[field.slice(1)];
  return (
    <details className="receipt" open={open || undefined}>
      <summary>
        <ChevronRight size={15} />
        <span className="cr-id">{r.id}</span> {r.source}
        {r.gap && <span className="lead"> {r.status}</span>}
      </summary>
      <dl>
        <dt>Source reference</dt>
        <dd>{r.ref}</dd>
        <dt>{bern ? "Transcribed" : "Collected"}</dt>
        <dd>{date(r.at)}</dd>
        <dt>Search parameters</dt>
        <dd>
          {Object.entries(r.query)
            .map(([k, v]) => k + " = " + v)
            .join(" / ")}
        </dd>
        {value != null && (
          <>
            <dt>Recorded {field.slice(1)}</dt>
            <dd>{String(value)}</dd>
          </>
        )}
        {r.body?.copied_from && (
          <>
            <dt>Copy of</dt>
            <dd>{r.body.copied_from}</dd>
          </>
        )}
        <dt>
          SHA-256{" "}
          <button
            aria-label="Copy SHA-256"
            title="Copy digest"
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(r.hash);
                set(true);
                setTimeout(() => set(false), 1400);
              } catch {
                set(false);
              }
            }}
          >
            {copied ? <Check size={14} /> : <Clipboard size={14} />}
          </button>
        </dt>
        <dd className="hash">{r.hash}</dd>
      </dl>
    </details>
  );
}
function Evidence({ focus: f, bern, selected, onReview, notes, recordNote }) {
  return (
    <aside
      className="case-inspector cr-card"
      ref={selected}
      tabIndex={-1}
      aria-label="Selected evidence"
    >
      {f ? (
        <div key={f.id}>
          <div className="inspector-top">
            <Badge level={f.level} />
            <span className="cr-id">{f.id}</span>
          </div>
          <h2>{f.title}</h2>
          <div className="entity-line">
            <EntityIcon kind={f.a.kind} size={16} />
            <span>{f.a.value}</span>
          </div>
          <div className="entity-line">
            <EntityIcon kind={f.b.kind} size={16} />
            <span>{f.b.value}</span>
          </div>
          <p>{f.reason}</p>
          {f.caveat && (
            <div className="caution">
              <TriangleAlert size={15} />
              <span>{f.caveat}</span>
            </div>
          )}
          {f.review !== "EXERCISE" && (
            <div className="cr-foot">
              {[f.review, f.freshness, f.conflict].filter(Boolean).map(pretty).join(" / ")}
              {f.explanation?.length > 0 && (
                <details>
                  <summary>Label rationale</summary>
                  {f.explanation.map((t, i) => (
                    <p key={i}>{t}</p>
                  ))}
                </details>
              )}
            </div>
          )}
          {onReview && (
            <button className="cr-button review-action" onClick={() => onReview(f)}>
              <GitCompare size={15} />
              Review this link
            </button>
          )}
          {recordNote && (
            <details className="note-box">
              <summary>{notes[f.id]?.trim() ? "Edit review note" : "Add a review note"}</summary>
              <textarea
                aria-label="Review note"
                maxLength={1000}
                placeholder="What would you verify next?"
                rows={3}
                value={notes[f.id] || ""}
                onChange={(e) => recordNote(f.id, e.target.value)}
              />
              <small>Kept in this tab until reload. Export this finding to keep your note.</small>
            </details>
          )}
          <div className="receipt-heading">
            Source records <span>{f.supports.length}</span>
          </div>
          {f.supports.map((r, i) => (
            <Source key={r.id} bern={bern} record={r} open={!i} field={f.fields?.[r.id]} />
          ))}
        </div>
      ) : (
        <div className="cr-empty">Select a supported link to see its sources.</div>
      )}
    </aside>
  );
}
function saveJSON(obj) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" }),
  );
  const a = document.createElement("a");
  a.href = url;
  a.download = obj.case_reference + "-review.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
function PrintReport({ report: r }) {
  return (
    <div className="print-case">
      <h1>TraceSutra / {r.case_reference}</h1>
      <h2>{r.case_title}</h2>
      <p>
        {r.dataset}. Unsigned training draft. {date(r.generated_utc)}
      </p>
      <p>
        Search: {r.filters.query || "All"} / Label: {classes[r.filters.level] || "All"} / Excluded source
        group: {r.filters.exclude || "None"}.
      </p>
      <p>
        {r.findings.length} visible findings. Findings set aside:{" "}
        {r.excluded_findings.join(", ") || "None"}.
      </p>
      {r.findings.map((f) => (
        <section key={f.id}>
          <b>
            {f.id} / {f.classification} / {f.title}
          </b>
          <p>
            {f.a.value} — {f.relation} — {f.b.value}
          </p>
          {f.review_note && (
            <p>
              <b>Reviewer note</b> · {f.review_note}
            </p>
          )}
          <p>
            {f.reason} {f.caveat}
          </p>
          <small>Sources: {f.evidence.join(", ")}</small>
        </section>
      ))}
      <h2>Sources and collection gaps</h2>
      {[...r.evidence, ...r.gaps].map((e) => (
        <section key={e.id}>
          <b>
            {e.id} / {e.source} / {e.status}
          </b>
          <p>
            {e.ref} / {date(e.at)}
            <br />
            Parameters: {JSON.stringify(e.query)}
            <br />
            Fields: {JSON.stringify(e.body)}
            <br />
            SHA-256: {e.hash}
          </p>
        </section>
      ))}
    </div>
  );
}

export function CaseReview({ data, verify, casePicker, linksTo, onReview, notes, recordNote }) {
  const [query, setQuery] = useState(""),
    [level, setLevel] = useState(""),
    [exclude, setExclude] = useState("");
  const [id, setId] = useState(data.defaultId),
    [tab, setTab] = useState(data.links.length ? "Map" : "Sources");
  const [checking, setChecking] = useState(false),
    [message, setMessage] = useState(""),
    [limit, setLimit] = useState(60);
  const inspector = useRef(null),
    panel = useRef(null),
    exports = useRef(null);
  const bern = data.ref === "BERN" && data.demo;
  const projection = useMemo(() => project(data, exclude), [data, exclude]);
  const { visible, impacted, unresolved, dismissed } = projection;
  const matching = useMemo(() => visible.filter((l) => hitLink(l, query)), [visible, query]);
  const links = level ? matching.filter((l) => l.level === level) : matching;
  const records = data.records.filter((r) => r.group !== exclude && hitRecord(r, query));
  const seeds = data.identifiers.filter((x) => matches(x.normalized_value, query));
  const groups = new Map(
    data.records.filter((r) => !r.gap).map((r) => [r.group, r.groupName || r.source]),
  );
  const focus = links.find((l) => l.id === id) || links[0],
    index = links.indexOf(focus);
  const report = data.demo ? reportFor(data, links, { query, level, exclude }, projection, notes) : null;
  function reset() {
    setLevel("");
    setExclude("");
    setQuery("");
    setId(data.defaultId);
    setLimit(60);
    setTab(data.links.length ? "Map" : "Sources");
  }
  function example(key) {
    const item = data.examples.find((item) => item[2] === key);
    if (!item) return;
    reset();
    setQuery(item[1]);
    setId(item[2]);
    setTab("Map");
  }
  function inspect(l) {
    setId(l.id);
    inspector.current?.focus({ preventScroll: true });
    if (
      inspector.current?.getBoundingClientRect().top >
      panel.current?.getBoundingClientRect().bottom - 2
    )
      inspector.current?.scrollIntoView({ block: "start", behavior: "smooth" });
  }
  function choose(l) {
    setId(l.id);
    setTab("Map");
    panel.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }
  async function check() {
    setChecking(true);
    setMessage("");
    try {
      setMessage(await verify());
    } catch (e) {
      setMessage("Verification unavailable. " + e.message);
    } finally {
      setChecking(false);
    }
  }
  const gaps = records.filter((r) => r.gap).length;
  const tabs = [
    ["Map", Waypoints],
    ["Findings", Rows3],
    ["Sources", Layers3],
    ["Timeline", Clock3],
  ];
  return (
    <div className={"case-review " + (data.demo ? "demo-case" : "saved-case")}>
      <div className="cr-head">
        <div>
          <div className="cr-kicker">
            {data.ref} <span>/</span> {data.description || "Saved investigation"}
          </div>
          <h1>{data.title}</h1>
        </div>
        <div className="cr-actions">
          {casePicker}
          <button className="cr-button" onClick={check} disabled={checking || !data.records.length}>
            <ShieldCheck size={17} />
            {checking ? "Checking…" : "Verify records"}
          </button>
          {data.demo ? (
            <button className="cr-button cr-primary" onClick={() => exports.current.showModal()}>
              <FileDown size={17} />
              Export review
            </button>
          ) : (
            <a className="cr-button cr-primary" href={linksTo("reports")}>
              <FileText size={16} />
              Case reports
            </a>
          )}
        </div>
      </div>
      {message && (
        <div role="status" className="cr-notice">
          <span>{message}</span>
          <button onClick={() => setMessage("")} aria-label="Dismiss verification">
            <X size={17} />
          </button>
        </div>
      )}
      {linksTo && (
        <nav className="case-quick">
          {[
            ["analyzer", "Add identifier"],
            ["osint", "Lookups"],
            ["evidence", "Evidence ledger"],
            ["correlations", "Review links"],
            ["graph", "Full graph"],
          ].map(([route, text]) => (
            <a href={linksTo(route)} key={route}>
              {text} <ArrowUpRight size={14} />
            </a>
          ))}
        </nav>
      )}
      <div className="cr-tool">
        <label className="cr-search">
          <Search size={18} />
          <input
            type="search"
            aria-label="Search saved records"
            placeholder="Search identifiers, links or sources"
            value={query}
            maxLength={250}
            onChange={(e) => {
              setQuery(e.target.value);
              setLimit(60);
            }}
          />
          {query && <span>{detect(query)}</span>}
        </label>
        {data.examples && (
          <select
            className="example-picker"
            aria-label="Try a sample identifier"
            value=""
            onChange={(e) => example(e.target.value)}
          >
            <option value="" disabled>
              Try an example
            </option>
            {data.examples.map(([kind, value, key]) => (
              <option value={key} key={key}>
                {kind}
              </option>
            ))}
          </select>
        )}
        <label className="cr-exclude">
          <Filter size={16} />
          Exclude
          <select
            aria-label="Exclude source group"
            value={exclude}
            onChange={(e) => setExclude(e.target.value)}
          >
            <option value="">No source</option>
            {[...groups].map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <button className="cr-button" onClick={reset}>
          <RotateCcw size={15} />
          Reset
        </button>
      </div>
      {exclude && (
        <div className="cr-notice" role="status">
          <span>
            <b>
              {visible.length} of {visible.length + impacted.length} links remain.
            </b>{" "}
            {impacted.length
              ? "Set aside " +
                impacted
                  .slice(0, 8)
                  .map((l) => l.id)
                  .join(", ") +
                (impacted.length > 8 ? "…" : "") +
                ". "
              : ""}
            Stored records are unchanged.{" "}
            {impacted.some((l) => !l.lost) ? "Links with partial support also need review." : ""}
          </span>
          <button onClick={() => setExclude("")}>Restore source</button>
        </div>
      )}
      {(unresolved.length > 0 || dismissed.length > 0) && (
        <div className="cr-notice">
          {unresolved.length} links lack complete evidence. {dismissed.length} dismissed links hidden.
        </div>
      )}
      <div className="review-body">
        <div className="review-left">
          <section className="cr-card" ref={panel}>
            <div className="cr-tabs">
              {tabs.map(([name, Icon]) => (
                <button
                  key={name}
                  aria-pressed={name === tab}
                  onClick={() => {
                    setTab(name);
                    setLimit(60);
                  }}
                >
                  <Icon size={16} />
                  {name}
                  {name === "Findings" ? <small>{links.length}</small> : null}
                </button>
              ))}
            </div>
            {["Map", "Findings"].includes(tab) && (
              <div className="cr-legend">
                {levels.map((k) => (
                  <button
                    title={"Filter by " + classes[k] + ". " + explain[k]}
                    className={k}
                    aria-pressed={level === k}
                    onClick={() => setLevel(level === k ? "" : k)}
                    key={k}
                  >
                    <i />
                    {classes[k]} <b>{matching.filter((l) => l.level === k).length}</b>
                  </button>
                ))}
              </div>
            )}
            {level && ["Map", "Findings"].includes(tab) && (
              <div className="label-tip">
                {explain[level]} <button onClick={() => setLevel("")}>Clear filter</button>
              </div>
            )}
            {tab === "Map" && focus && (
              <LinkMap focus={focus} links={links} select={(set) => setId(set.id)} inspect={inspect} />
            )}
            {tab === "Map" && focus && (
              <div className="map-bottom">
                <button
                  onClick={() => setId(links[(index + links.length - 1) % links.length].id)}
                  aria-label="Previous finding"
                >
                  <ArrowLeft size={18} />
                </button>
                <button className="map-current" onClick={() => inspect(focus)}>
                  <b>{focus.id}</b>
                  {focus.title}
                  <ChevronRight size={16} />
                </button>
                <button
                  onClick={() => setId(links[(index + 1) % links.length].id)}
                  aria-label="Next finding"
                >
                  <ArrowRight size={18} />
                </button>
              </div>
            )}
            {tab === "Findings" && (
              <div className="cr-list">
                {links.slice(0, limit).map((l) => (
                  <button key={l.id} className="cr-row" onClick={() => choose(l)}>
                    <span className="cr-id">{l.id}</span>
                    <span>
                      <b>{l.title}</b>
                      <small>
                        {l.a.title} / {l.b.title}
                      </small>
                    </span>
                    <Badge level={l.level} />
                    <ChevronRight size={16} />
                  </button>
                ))}
              </div>
            )}
            {!links.length && ["Map", "Findings"].includes(tab) && (
              <div className="cr-empty">
                <Waypoints size={38} />
                <h2>{data.links.length ? "No links in this view" : "No stored links yet"}</h2>
                <p>
                  {query || exclude || level
                    ? "Change the search or reset your filters."
                    : "Review saved records, then run correlation from the case tools."}
                </p>
                <button onClick={() => setTab("Sources")} className="cr-button">
                  View sources
                </button>
              </div>
            )}
            {tab === "Sources" && (
              <div className="cr-list cr-records">
                {seeds.length > 0 && (
                  <details>
                    <summary>Saved identifiers ({seeds.length})</summary>
                    {seeds.slice(0, limit).map((item) => (
                      <p key={item.id}>
                        {pretty(item.identifier_type)} / {item.normalized_value}
                      </p>
                    ))}
                  </details>
                )}
                {records.slice(0, limit).map((r) => (
                  <Source key={r.id} record={r} bern={bern} />
                ))}
              </div>
            )}
            {tab === "Timeline" && (
              <div className="cr-list">
                {records
                  .slice()
                  .sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
                  .slice(0, limit)
                  .map((r) => (
                    <div className="time-entry" key={r.id}>
                      <time>{date(r.at)}</time>
                      <Source record={r} bern={bern} />
                    </div>
                  ))}
              </div>
            )}
            {["Timeline", "Sources"].includes(tab) && !records.length && (
              <div className="cr-empty">
                {!data.records.length && linksTo ? (
                  <>
                    <h2>No records yet</h2>
                    <p>Add an identifier to this case or open its existing evidence ledger.</p>
                    <a className="cr-button cr-primary" href={linksTo("analyzer")}>
                      Add identifier
                    </a>
                  </>
                ) : (
                  "No matching source records."
                )}
              </div>
            )}
            {tab !== "Map" &&
              limit < (tab === "Findings" ? links.length : Math.max(records.length, seeds.length)) && (
                <button className="cr-button" onClick={() => setLimit(limit + 60)}>
                  Show more
                </button>
              )}
          </section>
          <div className="cr-foot">
            <Database size={15} />
            <span>
              {records.length} saved records{" "}
              {gaps > 0
                ? "including " + gaps + " unavailable or negative result" + (gaps === 1 ? "" : "s")
                : ""}
              .{" "}
              {data.demo
                ? bern
                  ? "Times reflect transcription."
                  : "The case uses fictional records and a text marker for the APK hash."
                : "Excluding a source hides dependent links without changing their labels."}
            </span>
          </div>
        </div>
        <Evidence
          focus={focus}
          selected={inspector}
          bern={bern}
          onReview={onReview}
          notes={notes}
          recordNote={recordNote}
        />
      </div>
      {data.demo && (
        <>
          <dialog className="cr-card export-dialog" ref={exports}>
            <div className="inspector-top">
              <h2>Export review</h2>
              <button aria-label="Close" onClick={() => exports.current.close()}>
                <X size={20} />
              </button>
            </div>
            <p>
              Training draft with {links.length} findings,{" "}
              {report.findings.filter((f) => f.review_note).length} review notes,{" "}
              {report.evidence.length} supporting records and {report.gaps.length} collection gaps. The
              current search, trust filter and source exclusion apply.
            </p>
            <button
              disabled={!links.length}
              onClick={() => {
                exports.current.close();
                saveJSON(report);
              }}
              className="cr-button"
            >
              <FileJson size={18} />
              Download JSON
            </button>
            <button
              disabled={!links.length}
              onClick={() => {
                exports.current.close();
                window.print();
              }}
              className="cr-button cr-primary"
            >
              <FileText size={18} />
              Print or save PDF
            </button>
          </dialog>
          <PrintReport report={report} />
        </>
      )}
    </div>
  );
}
