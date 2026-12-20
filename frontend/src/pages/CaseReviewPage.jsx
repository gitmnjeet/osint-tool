import { useEffect, useState, useRef } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { CaseReview } from "../review/CaseReview";
import { fromReview, pretty } from "../review/model";
import { apiRequest } from "../services/api";
import { listInvestigations } from "../services/investigationService";
import { verifyEvidenceIntegrity } from "../services/evidenceService";
import { useAuth } from "../context/AuthContext";
import { getCorrelationDetail, reviewCorrelationRelationship } from "../services/correlationService";
import { CorrelationDetailDrawer } from "../components/CorrelationDetailDrawer";
import { LoadingState } from "../components/LoadingState";

function Notice({ children, retry, id }) {
  return (
    <section className="space-y-5 rounded-2xl border border-slate-700 bg-slate-900/60 p-7">
      <h1 className="text-2xl font-semibold">Case review</h1>
      <p role="status" className="text-slate-300">
        {children}
      </p>
      <div className="flex flex-wrap gap-5 text-sm font-medium text-violet-300">
        {retry && (
          <button className="cursor-pointer underline" onClick={retry}>
            Retry
          </button>
        )}
        {id && <Link to={"/evidence?investigationId=" + id}>Evidence ledger</Link>}
        <Link to="/investigations">Open investigations</Link>
        <a href="/TraceSutra-Demo.html" target="_blank" rel="noreferrer">
          Explore a sample case ↗
        </a>
      </div>
    </section>
  );
}

function SavedCase({ id, picker, selectedCase }) {
  const { user } = useAuth();
  const membership = selectedCase.members?.find((m) => m.user_id === user?.id);
  const canReview =
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      selectedCase.created_by === user?.id ||
      ["OWNER", "EDITOR"].includes(membership?.permission));
  const [drawer, setDrawer] = useState(null),
    [notice, setNotice] = useState("");
  const request = useRef(0);
  function close() {
    request.current++;
    setDrawer(null);
  }
  async function open(link) {
    const version = ++request.current;
    setNotice("");
    setDrawer({ loading: true });
    try {
      const detail = await getCorrelationDetail(id, link.correlationId);
      if (version === request.current) setDrawer({ detail });
    } catch (e) {
      if (version === request.current) {
        setDrawer(null);
        setNotice(e.message);
      }
    }
  }
  async function save(linkId, payload) {
    // Only the existing, permission-checked decision endpoint can change review state.
    await reviewCorrelationRelationship(id, linkId, payload);
    close();
    setNotice("Decision saved in the case history.");
    setData(null);
    retry((n) => n + 1);
  }
  const [data, setData] = useState(null),
    [error, setError] = useState(""),
    [attempt, retry] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setError("");
    apiRequest("/investigations/" + id + "/review", { signal: controller.signal, cache: "no-store" })
      .then((raw) => {
        if (!controller.signal.aborted) setData(fromReview(raw));
      })
      .catch((e) => {
        if (!controller.signal.aborted) setError(e.message);
      });
    return () => controller.abort();
  }, [id, attempt]);
  if (error)
    return (
      <Notice retry={() => retry((n) => n + 1)} id={id}>
        {error}
      </Notice>
    );
  if (!data) return <LoadingState message="Reading the saved evidence…" rows={4} />;
  async function verify() {
    const result = await verifyEvidenceIntegrity(id);
    return (
      "Full ledger · " +
      pretty(result.verification_status) +
      " · " +
      result.total_records_checked +
      " checked. " +
      (result.verification_summary || "")
    );
  }
  return (
    <>
      {notice && (
        <div
          role="status"
          className="mb-3 flex items-center justify-between rounded-xl border border-violet-400/35 bg-violet-500/10 p-3 text-sm"
        >
          {notice}
          <button className="cursor-pointer text-violet-300" onClick={() => setNotice("")}>
            Dismiss
          </button>
        </div>
      )}
      <CaseReview
        onReview={open}
        data={data}
        verify={verify}
        casePicker={picker}
        linksTo={(page) => "/" + page + "?investigationId=" + id}
      />
      <CorrelationDetailDrawer
        detail={drawer?.detail}
        loading={drawer?.loading}
        canReview={canReview}
        onClose={close}
        onSaveReview={save}
      />
    </>
  );
}

export function CaseReviewPage() {
  const [params, setParams] = useSearchParams();
  const id = params.get("investigationId");
  const [cases, setCases] = useState(null),
    [error, setError] = useState(""),
    [attempt, retry] = useState(0);
  useEffect(() => {
    let active = true;
    setError("");
    listInvestigations()
      .then(({ items }) => {
        if (active) setCases(items);
      })
      .catch((e) => {
        if (active) setError(e.message);
      });
    return () => {
      active = false;
    };
  }, [attempt]);
  useEffect(() => {
    if (!id && cases?.length) setParams({ investigationId: String(cases[0].id) }, { replace: true });
  }, [id, cases, setParams]);
  if (error) return <Notice retry={() => retry((n) => n + 1)}>{error}</Notice>;
  if (!cases || (!id && cases.length > 0)) return <LoadingState message="Opening workspace…" rows={3} />;
  if (!cases.length)
    return <Notice>Create an investigation to review its evidence, or explore the offline demo.</Notice>;
  const selectedCase = cases.find((item) => String(item.id) === id);
  if (!selectedCase) return <Notice>This case is unavailable in your workspace.</Notice>;
  const picker = (
    <select
      className="case-picker"
      aria-label="Select case"
      value={id}
      onChange={(e) => setParams({ investigationId: e.target.value })}
    >
      {cases.map((c) => (
        <option key={c.id} value={c.id}>
          {c.case_reference} / {c.case_title}
        </option>
      ))}
    </select>
  );
  return <SavedCase key={id} id={id} picker={picker} selectedCase={selectedCase} />;
}
