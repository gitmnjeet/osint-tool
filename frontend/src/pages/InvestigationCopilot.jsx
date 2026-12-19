import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Sparkles,
  Send,
  ShieldAlert,
  FileText,
  AlertTriangle,
  Database,
  GitCompare,
  Smartphone,
  Loader2,
  AlertCircle,
  Bot,
  Info,
} from "lucide-react";

import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { listInvestigations } from "../services/investigationService";
import {
  getCopilotHistory,
  requestCopilotSummary,
  sendCopilotMessage,
} from "../services/copilotService";

const QUICK_PROMPTS = [
  "Summarize the current investigation.",
  "Explain why two indicators are connected.",
  "Explain the confidence category of relationships.",
  "Identify possible false-link warnings.",
  "Identify conflicting evidence, false-link warnings, and missing corroboration.",
  "Summarize APK permission findings.",
  "Explain the current Evidence Ledger integrity status.",
  "Identify missing evidence or incomplete analysis.",
];

function citationDestination(cit, investigationId) {
  if (cit.record_type === "EVIDENCE") return `/evidence?investigationId=${investigationId}`;
  if (cit.record_type === "CORRELATION" || cit.record_type === "WARNING") {
    return `/correlations?investigationId=${investigationId}`;
  }
  if (cit.record_type === "GRAPH") return `/graph?investigationId=${investigationId}`;
  if (cit.record_type === "TIMELINE") return `/timeline?investigationId=${investigationId}`;
  if (cit.record_type === "QUALITY") return `/quality?investigationId=${investigationId}`;
  if (cit.record_type === "APK") return `/apk-analysis?investigationId=${investigationId}`;
  return `/investigations/${investigationId}`;
}

function CitationIcon({ type }) {
  if (type === "EVIDENCE") return <Database className="h-3 w-3 text-[#22C55E]" />;
  if (type === "CORRELATION") return <GitCompare className="h-3 w-3 text-[#A855F7]" />;
  if (type === "WARNING") return <AlertTriangle className="h-3 w-3 text-[#F5B942]" />;
  if (type === "APK") return <Smartphone className="h-3 w-3 text-[#D946EF]" />;
  return <FileText className="h-3 w-3" />;
}

export function InvestigationCopilot({ embeddedInvestigationId = null }) {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId =
    embeddedInvestigationId || searchParams.get("investigationId") || "";

  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(
    String(initialCaseId || "")
  );
  const [bootLoading, setBootLoading] = useState(!embeddedInvestigationId);

  const [messages, setMessages] = useState([]);
  const [providerStatus, setProviderStatus] = useState(null);
  const [loadingHistory, setLoadingHistory] = useState(false);

  const [question, setQuestion] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (embeddedInvestigationId) {
      setSelectedInvestigationId(String(embeddedInvestigationId));
      return;
    }
    let cancelled = false;
    const loadCases = async () => {
      setBootLoading(true);
      try {
        const res = await listInvestigations({ includeArchived: true });
        if (!cancelled) {
          const items = res.items || [];
          setInvestigations(items);
          if (!initialCaseId && items.length > 0) {
            setSelectedInvestigationId(String(items[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) setError(err?.message || "Failed to load investigations.");
      } finally {
        if (!cancelled) setBootLoading(false);
      }
    };
    loadCases();
    return () => {
      cancelled = true;
    };
  }, [embeddedInvestigationId, initialCaseId]);

  const loadHistory = useCallback(async () => {
    if (!selectedInvestigationId) {
      setMessages([]);
      setProviderStatus(null);
      return;
    }
    setLoadingHistory(true);
    setError("");
    try {
      const res = await getCopilotHistory(selectedInvestigationId);
      setMessages(res.items || []);
      setProviderStatus(res.provider_status || null);
    } catch (err) {
      setError(err?.message || "Failed to load Copilot history.");
    } finally {
      setLoadingHistory(false);
    }
  }, [selectedInvestigationId]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleInvestigationChange = (nextId) => {
    setSelectedInvestigationId(nextId);
    setError("");
    if (!embeddedInvestigationId) {
      if (nextId) setSearchParams({ investigationId: nextId });
      else setSearchParams({});
    }
  };

  const handleAsk = async (promptText) => {
    const clean = (promptText || "").trim();
    if (!selectedInvestigationId || clean.length < 2 || sending) return;
    setSending(true);
    setError("");
    try {
      await sendCopilotMessage(selectedInvestigationId, clean);
      setQuestion("");
      await loadHistory();
    } catch (err) {
      setError(err?.message || "Copilot could not process this prompt.");
    } finally {
      setSending(false);
    }
  };

  const handleDraftSummary = async () => {
    if (!selectedInvestigationId || sending) return;
    setSending(true);
    setError("");
    try {
      await requestCopilotSummary(selectedInvestigationId);
      await loadHistory();
    } catch (err) {
      setError(err?.message || "Failed to draft evidence-based summary.");
    } finally {
      setSending(false);
    }
  };

  if (bootLoading) {
    return <LoadingState message="Loading Explainable AI Copilot..." />;
  }

  return (
    <div className="space-y-5">
      {!embeddedInvestigationId && (
        <PageHeader
          title="AI Copilot"
          subtitle="Evidence-grounded investigation assistant citing persisted Evidence IDs, Correlations, and APK records."
          badge="AI-Assisted"
          actions={
            <div className="flex flex-wrap items-center gap-2.5">
              <select
                aria-label="Select investigation for Copilot"
                value={selectedInvestigationId}
                onChange={(e) => handleInvestigationChange(e.target.value)}
                className="min-h-[40px] min-w-[220px] rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs text-[#F5F3F7] outline-none focus:border-[#8B5CF6]"
              >
                {investigations.length === 0 && (
                  <option value="">No authorized cases</option>
                )}
                {investigations.map((inv) => (
                  <option key={inv.id} value={String(inv.id)}>
                    {inv.case_reference} — {inv.case_title}
                  </option>
                ))}
              </select>

              <button
                type="button"
                disabled={!selectedInvestigationId || sending}
                onClick={handleDraftSummary}
                className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-white disabled:opacity-50"
              >
                <Sparkles className="h-4 w-4" />
                <span>Draft Summary</span>
              </button>
            </div>
          }
        />
      )}

      {/* AI-Assisted & No-Provider-Configured State Banner */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/35 bg-[#241D2B]/65 px-4 py-3 text-xs text-[#96919F]">
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
          <p className="leading-relaxed">
            <strong className="text-[#F5F3F7]">AI-Assisted Evidence Guardrail:</strong>{" "}
            Responses rely strictly on scoped records in the selected case, cite
            verifiable Evidence & Correlation IDs, and never invent connections,
            private identities, or accusations.
          </p>
        </div>

        <div className="flex items-start gap-3 rounded-2xl border border-[#303039] bg-[#17151B]/90 px-4 py-3 text-xs">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#D946EF]" />
          <div>
            <div className="font-semibold text-[#F5F3F7]">
              {providerStatus?.provider_configured
                ? `External Provider Connected (${providerStatus.model_label})`
                : "No External AI Provider Configured — Rule-Based Explanation Mode Active"}
            </div>
            <p className="mt-0.5 text-[11px] text-[#96919F]">
              {providerStatus?.provider_configured
                ? "Backend provider keys remain strictly server-side; all citations are verified before display."
                : "TraceSutra operates independently without paid AI APIs using deterministic evidence-cited synthesis."}
            </p>
          </div>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2.5 rounded-2xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]">
          <AlertCircle className="h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}

      {/* Quick Prompts */}
      <div className="ts-glass-card rounded-2xl p-4 space-y-2.5">
        <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
          Suggested Analytical Questions
        </div>
        <div className="flex flex-wrap gap-2">
          {QUICK_PROMPTS.map((q) => (
            <button
              key={q}
              type="button"
              disabled={!selectedInvestigationId || sending}
              onClick={() => handleAsk(q)}
              className="rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3 py-1.5 text-xs text-[#F5F3F7] transition hover:border-[#8B5CF6] disabled:opacity-50"
            >
              {q}
            </button>
          ))}
        </div>
      </div>

      {/* Chat Conversation Feed */}
      <div className="ts-glass-card flex flex-col rounded-2xl overflow-hidden">
        <div className="max-h-[460px] min-h-[260px] space-y-4 overflow-y-auto p-5">
          {!selectedInvestigationId ? (
            <EmptyState
              icon={Bot}
              title="No Investigation Selected"
              description="Select an authorized investigation to ask evidence-grounded Copilot questions."
            />
          ) : loadingHistory ? (
            <LoadingState message="Loading case Copilot history..." />
          ) : messages.length === 0 ? (
            <EmptyState
              icon={Sparkles}
              title="Start an Evidence-Grounded Analysis"
              description="Ask a question below or click Draft Summary to synthesize verified Evidence Ledger, Correlation, and APK records."
            />
          ) : (
            messages.map((msg) => (
              <div
                key={msg.id}
                className={`rounded-2xl border p-4 text-xs ${
                  msg.role === "USER"
                    ? "ml-auto max-w-2xl border-[#8B5CF6]/45 bg-[#8B5CF6]/15 text-[#F5F3F7]"
                    : "border-[#303039] bg-[#08070C]/75 text-[#F5F3F7]"
                }`}
              >
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-[#C4B5FD]">
                      {msg.role === "USER" ? "Investigator Prompt" : "TraceSutra Copilot"}
                    </span>
                    {msg.ai_assisted_label && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-[#D946EF]/45 bg-[#D946EF]/15 px-2 py-0.5 text-[10px] font-semibold text-[#F5D0FE]">
                        <Sparkles className="h-3 w-3" />
                        AI-Assisted ({msg.mode})
                      </span>
                    )}
                  </div>
                  <span className="text-[10px] text-[#96919F]">
                    {new Date(msg.created_at).toISOString().replace("T", " ").slice(0, 19)} UTC
                  </span>
                </div>

                <div className="whitespace-pre-wrap leading-relaxed text-[#F5F3F7]">
                  {msg.content}
                </div>

                {msg.citations?.length > 0 && (
                  <div className="mt-3 border-t border-[#303039]/80 pt-2.5">
                    <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-[10px] font-semibold uppercase tracking-wider text-[#96919F]">
                        Verified Source Citations ({msg.citations.length})
                      </span>
                      {msg.citations.some((c) => c.record_type === "WARNING") && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2 py-0.5 text-[10px] font-semibold text-[#F5B942]">
                          <AlertTriangle className="h-3 w-3" />
                          Conflicting / False-Link Signal Cited
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {msg.citations.map((cit, idx) => (
                        <Link
                          key={`${cit.record_type}-${cit.record_id}-${idx}`}
                          to={citationDestination(cit, selectedInvestigationId)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#303039] bg-[#241D2B]/80 px-2.5 py-1 text-[11px] font-medium text-[#F5F3F7] hover:border-[#8B5CF6]"
                        >
                          <CitationIcon type={cit.record_type} />
                          <span className="font-mono text-[10px] text-[#96919F]">
                            [{cit.record_type}]
                          </span>
                          <span>{cit.label}</span>
                        </Link>
                      ))}
                    </div>
                  </div>
                )}

                {msg.uncertainty_notes?.length > 0 && (
                  <div className="mt-2.5 rounded-xl border border-[#F59E0B]/30 bg-[#17151B]/90 px-3 py-2 text-[11px] text-[#96919F] space-y-1">
                    <div className="text-[10px] font-semibold uppercase tracking-wider text-[#F5B942]">
                      Uncertainty &amp; Conflicting Evidence Notes
                    </div>
                    {msg.uncertainty_notes.map((u, idx) => (
                      <div key={idx}>{u}</div>
                    ))}
                  </div>
                )}
              </div>
            ))
          )}
        </div>

        {/* Input Form */}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleAsk(question);
          }}
          className="flex flex-col gap-2.5 border-t border-[#303039] bg-[#241D2B]/45 p-4 sm:flex-row"
        >
          <input
            type="text"
            value={question}
            disabled={!selectedInvestigationId || sending}
            onChange={(e) => setQuestion(e.target.value)}
            maxLength={2000}
            placeholder="Ask about evidence hashes, correlation confidence, false-link warnings, or APK permissions..."
            className="min-h-[42px] flex-1 rounded-xl border border-[#303039] bg-[#08070C]/85 px-3.5 text-xs text-[#F5F3F7] placeholder-[#96919F] outline-none focus:border-[#8B5CF6] disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={!selectedInvestigationId || question.trim().length < 2 || sending}
            className="ts-btn-primary inline-flex min-h-[42px] items-center justify-center gap-2 rounded-xl px-5 py-2 text-xs font-semibold text-white disabled:opacity-50"
          >
            {sending ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <Send className="h-4 w-4" />
            )}
            <span>{sending ? "Analyzing..." : "Ask Copilot"}</span>
          </button>
        </form>
      </div>
    </div>
  );
}
