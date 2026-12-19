import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  GitCompare,
  Play,
  AlertTriangle,
  CheckCircle2,
  Search,
  Eye,
  Loader2,
  AlertCircle,
  Info,
  ShieldAlert,
  Award,
  Share2,
  RefreshCw,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { ConfidenceBadge } from "../components/ConfidenceBadge";
import { CorrelationDetailDrawer } from "../components/CorrelationDetailDrawer";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import {
  getCorrelationDetail,
  getSourceReliabilityPolicy,
  listCorrelationWarnings,
  listInvestigationCorrelations,
  reEvaluateInvestigationConfidence,
  reviewCorrelationRelationship,
  runInvestigationCorrelation,
} from "../services/correlationService";

const REVIEW_LABELS = {
  PENDING_REVIEW: "Pending Review",
  CONFIRMED: "Confirmed",
  DISMISSED_FALSE_LINK: "Dismissed (False Link)",
  NEEDS_CORROBORATION: "Needs Corroboration",
};

export function CorrelationWorkspacePage() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";

  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(initialCaseId);
  const [bootLoading, setBootLoading] = useState(true);

  const [relationships, setRelationships] = useState([]);
  const [warnings, setWarnings] = useState([]);
  const [policyInfo, setPolicyInfo] = useState(null);
  const [summary, setSummary] = useState({
    total_relationships: 0,
    high_confidence: 0,
    medium_confidence: 0,
    low_confidence: 0,
    insufficient_data: 0,
    verified_count: 0,
    matching_indicator_count: 0,
    unverified_lead_count: 0,
    conflict_count: 0,
    stale_count: 0,
    total_warnings: 0,
  });
  const [latestRun, setLatestRun] = useState(null);
  const [totalCount, setTotalCount] = useState(0);
  const [page, setPage] = useState(1);

  const [confidenceLabelFilter, setConfidenceLabelFilter] = useState("ALL");
  const [ruleFilter, setRuleFilter] = useState("ALL");
  const [reviewFilter, setReviewFilter] = useState("ALL");
  const [search, setSearch] = useState("");

  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [reEvaluating, setReEvaluating] = useState(false);
  const [drawerDetail, setDrawerDetail] = useState(null);
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [error, setError] = useState("");
  const [feedback, setFeedback] = useState("");

  const selectedInvestigation = investigations.find(
    (inv) => String(inv.id) === String(selectedInvestigationId)
  );
  const myMembership = selectedInvestigation?.members?.find(
    (m) => m.user_id === user?.id
  );
  const canEditCase =
    Boolean(selectedInvestigation) &&
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      selectedInvestigation?.created_by === user?.id ||
      myMembership?.permission === "OWNER" ||
      myMembership?.permission === "EDITOR");

  useEffect(() => {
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
        if (!cancelled) {
          setError(err.message || "Unable to load investigations.");
        }
      } finally {
        if (!cancelled) setBootLoading(false);
      }
    };
    loadCases();
    return () => {
      cancelled = true;
    };
  }, [initialCaseId]);

  const loadCorrelations = useCallback(async () => {
    if (!selectedInvestigationId) {
      setRelationships([]);
      setWarnings([]);
      setPolicyInfo(null);
      return;
    }
    setLoading(true);
    setError("");
    try {
      const [corrRes, warnRes, polRes] = await Promise.all([
        listInvestigationCorrelations(selectedInvestigationId, {
          page,
          pageSize: 15,
          confidenceLabel: confidenceLabelFilter,
          ruleId: ruleFilter,
          reviewStatus: reviewFilter,
          search,
        }),
        listCorrelationWarnings(selectedInvestigationId),
        getSourceReliabilityPolicy(selectedInvestigationId),
      ]);
      setRelationships(corrRes.items || []);
      setTotalCount(corrRes.total || 0);
      setSummary(
        corrRes.summary || {
          total_relationships: 0,
          high_confidence: 0,
          medium_confidence: 0,
          low_confidence: 0,
          insufficient_data: 0,
          verified_count: 0,
          matching_indicator_count: 0,
          unverified_lead_count: 0,
          conflict_count: 0,
          stale_count: 0,
          total_warnings: 0,
        }
      );
      setLatestRun(corrRes.latest_run || null);
      setWarnings(warnRes.items || []);
      setPolicyInfo(polRes || null);
    } catch (err) {
      setError(err.message || "Unable to load correlations.");
    } finally {
      setLoading(false);
    }
  }, [
    selectedInvestigationId,
    page,
    confidenceLabelFilter,
    ruleFilter,
    reviewFilter,
    search,
  ]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadCorrelations();
    }, 150);
    return () => clearTimeout(timer);
  }, [loadCorrelations]);

  const handleInvestigationChange = (newId) => {
    setSelectedInvestigationId(newId);
    setPage(1);
    setFeedback("");
    setError("");
    if (newId) {
      setSearchParams({ investigationId: newId });
    } else {
      setSearchParams({});
    }
  };

  const handleRunCorrelation = async () => {
    if (!selectedInvestigationId) return;
    setRunning(true);
    setError("");
    setFeedback("");
    try {
      const runRes = await runInvestigationCorrelation(selectedInvestigationId);
      setFeedback(runRes.summary);
      await loadCorrelations();
    } catch (err) {
      setError(err.message || "Correlation analysis could not run.");
    } finally {
      setRunning(false);
    }
  };

  const handleReEvaluate = async () => {
    if (!selectedInvestigationId) return;
    setReEvaluating(true);
    setError("");
    setFeedback("");
    try {
      const runRes = await reEvaluateInvestigationConfidence(selectedInvestigationId);
      setFeedback(`Re-evaluated confidence & conflicts: ${runRes.summary}`);
      await loadCorrelations();
    } catch (err) {
      setError(err.message || "Confidence re-evaluation could not run.");
    } finally {
      setReEvaluating(false);
    }
  };

  const handleOpenDetail = async (correlationId) => {
    if (!selectedInvestigationId) return;
    setDrawerLoading(true);
    setDrawerDetail(null);
    try {
      const detail = await getCorrelationDetail(selectedInvestigationId, correlationId);
      setDrawerDetail(detail);
    } catch (err) {
      setError(err.message || "Unable to load correlation detail.");
    } finally {
      setDrawerLoading(false);
    }
  };

  const handleSaveReview = async (correlationId, payload) => {
    await reviewCorrelationRelationship(selectedInvestigationId, correlationId, payload);
    const refreshed = await getCorrelationDetail(selectedInvestigationId, correlationId);
    setDrawerDetail(refreshed);
    await loadCorrelations();
  };

  const columns = [
    {
      key: "rule_name",
      label: "Rule",
      render: (row) => (
        <div className="space-y-0.5">
          <div className="text-xs font-semibold text-[#F5F3F7]">{row.rule_name}</div>
          <div className="font-mono text-[10px] text-[#96919F]">{row.rule_id}</div>
        </div>
      ),
    },
    {
      key: "indicators",
      label: "Connected Indicators",
      render: (row) => (
        <div className="font-mono text-xs text-[#C4B5FD] max-w-[240px] truncate">
          {row.source_indicator} ↔ {row.target_indicator}
        </div>
      ),
    },
    {
      key: "effective_confidence_label",
      label: "Classification",
      render: (row) => (
        <div className="space-y-1">
          <ConfidenceBadge
            confidence={row.effective_confidence_label || row.confidence_label}
          />
          {row.confidence_label &&
            row.effective_confidence_label &&
            row.confidence_label !== row.effective_confidence_label && (
              <div className="text-[10px] text-[#96919F]">
                Calculated: {row.confidence_label}
              </div>
            )}
        </div>
      ),
    },
    {
      key: "reliability_freshness",
      label: "Corroboration & Freshness",
      render: (row) => (
        <div className="space-y-0.5 text-[11px]">
          <div className="text-[#F5F3F7]">
            {row.corroboration_count ?? 0} underlying provider(s)
          </div>
          <div
            className={
              row.freshness_status === "STALE"
                ? "text-[#F5B942] font-semibold"
                : "text-[#96919F]"
            }
          >
            {row.freshness_status} · {row.conflict_status}
          </div>
        </div>
      ),
    },
    {
      key: "review_status",
      label: "Review Governance",
      render: (row) => (
        <span className="rounded-lg border border-[#303039] bg-[#241D2B]/70 px-2.5 py-1 text-[11px] font-medium text-[#F5F3F7]">
          {REVIEW_LABELS[row.review_status] || row.review_status}
        </span>
      ),
    },
    {
      key: "action",
      label: "Explainability",
      render: (row) => (
        <button
          type="button"
          onClick={() => handleOpenDetail(row.id)}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:bg-[#8B5CF6]/25 cursor-pointer"
        >
          <Eye className="h-3.5 w-3.5 text-[#A855F7]" />
          <span>Inspect</span>
        </button>
      ),
    },
  ];

  if (bootLoading) {
    return <LoadingState message="Loading correlation & confidence workspace..." rows={4} />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Correlation & Intelligence"
        subtitle="Explainable Evidence Confidence Engine (Verified, Matching Indicator, Unverified Lead), Source Reliability, Freshness, and Conflict Governance."
        badge="Confidence Engine"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {selectedInvestigationId && (
              <Link
                to={`/graph?investigationId=${selectedInvestigationId}`}
                className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]/50"
              >
                <Share2 className="h-4 w-4 text-[#D946EF]" />
                <span>Open Graph</span>
              </Link>
            )}
            {selectedInvestigationId && (
              <Link
                to={`/quality?investigationId=${selectedInvestigationId}`}
                className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]/50"
              >
                <Award className="h-4 w-4 text-[#A855F7]" />
                <span>Quality (IQS)</span>
              </Link>
            )}
            {canEditCase && (
              <button
                type="button"
                disabled={!selectedInvestigationId || reEvaluating}
                onClick={handleReEvaluate}
                className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25 disabled:opacity-50 cursor-pointer"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${reEvaluating ? "animate-spin" : ""}`} />
                <span>{reEvaluating ? "Re-Evaluating..." : "Re-Evaluate"}</span>
              </button>
            )}
            {canEditCase ? (
              <button
                type="button"
                disabled={!selectedInvestigationId || running}
                onClick={handleRunCorrelation}
                className="ts-btn-primary inline-flex min-h-[42px] items-center gap-2 rounded-xl px-4 py-2.5 text-xs font-semibold text-[#F5F3F7] disabled:opacity-50 cursor-pointer"
              >
                {running ? (
                  <>
                    <Loader2 className="h-4 w-4 animate-spin" />
                    <span>Running Correlation...</span>
                  </>
                ) : (
                  <>
                    <Play className="h-4 w-4" />
                    <span>Run Correlation</span>
                  </>
                )}
              </button>
            ) : null}
          </div>
        }
      />

      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/30 bg-[#241D2B]/55 px-4 py-3 text-xs text-[#96919F]">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
          <p>
            <strong className="text-[#F5F3F7]">Explainable Confidence Policy:</strong>{" "}
            <strong className="text-[#22C55E]">Verified</strong> requires primary/positive
            evidence plus documented analyst confirmation (never proving identity or guilt).{" "}
            <strong className="text-[#C4B5FD]">Matching Indicator</strong> requires at
            least 2 fresh, non-conflicting underlying providers.
          </p>
        </div>

        <div className="flex items-start gap-3 rounded-2xl border border-[#303039] bg-[#17151B]/90 px-4 py-3 text-xs text-[#96919F]">
          <Award className="mt-0.5 h-4 w-4 shrink-0 text-[#D946EF]" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <strong className="text-[#F5F3F7]">
                Active Source Reliability &amp; Freshness Engine
              </strong>
              <span className="rounded-full border border-[#22C55E]/40 bg-[#22C55E]/10 px-2 py-0.5 text-[10px] font-semibold text-[#22C55E]">
                Live Engine
              </span>
            </div>
            <p className="mt-0.5 text-[11px] leading-relaxed">
              {policyInfo?.observed_sources?.length
                ? `Observed ${policyInfo.observed_sources.length} source(s) in this case; duplicate modules from one underlying provider count as one corroborating source.`
                : "Configurable freshness thresholds by evidence type and underlying-provider deduplication are active."}
            </p>
          </div>
        </div>
      </div>

      {/* Filters & Investigation Selector */}
      <div className="ts-glass-card grid grid-cols-1 gap-3 rounded-2xl p-4 lg:grid-cols-12">
        <div className="lg:col-span-3">
          <select
            aria-label="Select Investigation"
            value={selectedInvestigationId}
            onChange={(e) => handleInvestigationChange(e.target.value)}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="">Select an investigation...</option>
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.case_reference} — {inv.case_title}
              </option>
            ))}
          </select>
        </div>

        <div className="relative lg:col-span-3">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
          <input
            type="search"
            aria-label="Search correlations"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search indicator or rule..."
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 pl-9 pr-4 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none"
          />
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by confidence classification"
            value={confidenceLabelFilter}
            onChange={(e) => {
              setConfidenceLabelFilter(e.target.value);
              setPage(1);
            }}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Classifications</option>
            <option value="VERIFIED">VERIFIED</option>
            <option value="MATCHING_INDICATOR">MATCHING INDICATOR</option>
            <option value="UNVERIFIED_LEAD">UNVERIFIED LEAD</option>
          </select>
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by rule"
            value={ruleFilter}
            onChange={(e) => {
              setRuleFilter(e.target.value);
              setPage(1);
            }}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Rules</option>
            <option value="RULE_SHARED_IP">Shared IP</option>
            <option value="RULE_DNS_MATCH">DNS Match</option>
            <option value="RULE_CERT_OVERLAP">Certificate Overlap</option>
            <option value="RULE_URL_DOMAIN_LINK">URL ↔ Domain</option>
            <option value="RULE_FILE_HASH_MATCH">File Hash Match</option>
          </select>
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by review status"
            value={reviewFilter}
            onChange={(e) => {
              setReviewFilter(e.target.value);
              setPage(1);
            }}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Review States</option>
            <option value="PENDING_REVIEW">Pending Review</option>
            <option value="CONFIRMED">Confirmed</option>
            <option value="NEEDS_CORROBORATION">Needs Corroboration</option>
            <option value="DISMISSED_FALSE_LINK">Dismissed</option>
          </select>
        </div>
      </div>

      {feedback && (
        <div
          role="status"
          className="flex items-center gap-2 rounded-xl border border-[#22C55E]/35 bg-[#22C55E]/10 px-4 py-3 text-xs text-[#22C55E]"
        >
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{feedback}</span>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}

      {/* Summary Statistics */}
      {selectedInvestigationId && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <StatCard
            title="Total Relationships"
            value={String(summary.total_relationships)}
            caption={latestRun ? `Last run #${latestRun.id}` : "No correlation run yet"}
            accent="purple"
            icon={GitCompare}
            isDemo={false}
          />
          <StatCard
            title="Verified"
            value={String(summary.verified_count)}
            caption="Confirmed with written rationale"
            accent="green"
            icon={CheckCircle2}
            isDemo={false}
          />
          <StatCard
            title="Matching Indicator"
            value={String(summary.matching_indicator_count)}
            caption="2+ independent fresh providers"
            accent="purple"
            icon={GitCompare}
            isDemo={false}
          />
          <StatCard
            title="Unverified Lead"
            value={String(summary.unverified_lead_count)}
            caption={`${summary.stale_count} stale · single/noisy`}
            accent="pink"
            icon={AlertTriangle}
            isDemo={false}
          />
          <StatCard
            title="Conflicts & Warnings"
            value={String(summary.total_warnings)}
            caption={`${summary.conflict_count} relationship conflict(s)`}
            accent="magenta"
            icon={ShieldAlert}
            isDemo={false}
          />
        </div>
      )}

      {!selectedInvestigationId ? (
        <EmptyState
          icon={GitCompare}
          badge="Select Investigation"
          title="No investigation selected"
          description="Select an authorized investigation above to run explainable confidence & correlation analysis."
        />
      ) : loading ? (
        <LoadingState message="Loading correlation relationships and confidence evaluations..." rows={4} />
      ) : (
        <>
          <DataTable
            title="Correlation Relationships"
            subtitle={`Technical overlaps & confidence evaluations for ${
              selectedInvestigation?.case_reference || `Case #${selectedInvestigationId}`
            }`}
            badge={`${totalCount} Shown`}
            columns={columns}
            data={relationships}
            rowKey="id"
            emptyState={
              <EmptyState
                icon={GitCompare}
                badge="No Relationships"
                title="No correlation relationships found"
                description={
                  canEditCase
                    ? "Preserve at least 2 technical evidence records in the Evidence Ledger, then click 'Run Correlation' above."
                    : "No correlation results have been generated for this investigation yet."
                }
              />
            }
          />

          {/* Potential False-Link & Conflict Warnings */}
          <section className="ts-glass-card rounded-2xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <AlertTriangle className="h-5 w-5 text-[#F5B942]" />
                <h3 className="text-base font-semibold text-[#F5F3F7]">
                  Conflicts, Freshness &amp; False-Link Warnings ({warnings.length})
                </h3>
              </div>
              <span className="text-xs text-[#96919F]">
                Warnings block automatic promotion and preserve auditability
              </span>
            </div>

            {warnings.length === 0 ? (
              <p className="text-xs text-[#96919F]">
                No conflicts or false-link warnings flagged for the current correlation state.
              </p>
            ) : (
              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                {warnings.map((w) => (
                  <div
                    key={w.id}
                    className="rounded-xl border border-[#F59E0B]/35 bg-[#241D2B]/45 p-4 space-y-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-[#F5B942]">
                        {w.warning_type}
                      </span>
                      <span className="rounded-full border border-[#F59E0B]/45 bg-[#F59E0B]/15 px-2.5 py-0.5 text-[10px] font-semibold text-[#F5B942]">
                        {w.severity} SEVERITY
                      </span>
                    </div>
                    <p className="text-[#F5F3F7] leading-relaxed">{w.reason}</p>
                    <p className="text-[#96919F]">
                      <strong className="text-[#F5F3F7]">Recommended Review:</strong>{" "}
                      {w.recommended_review}
                    </p>
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                      <div className="flex flex-wrap gap-1.5">
                        {(w.affected_evidence_ids || []).map((eid) => (
                          <span
                            key={eid}
                            className="rounded border border-[#303039] bg-[#17151B] px-2 py-0.5 font-mono text-[10px] text-[#C4B5FD]"
                          >
                            EV-{String(eid).padStart(4, "0")}
                          </span>
                        ))}
                      </div>
                      {w.relationship_id && (
                        <button
                          type="button"
                          onClick={() => handleOpenDetail(w.relationship_id)}
                          className="text-[11px] font-medium text-[#A855F7] hover:text-[#D946EF] cursor-pointer"
                        >
                          Inspect Relationship →
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}

      <CorrelationDetailDrawer
        detail={drawerDetail}
        loading={drawerLoading}
        canReview={canEditCase}
        onClose={() => {
          setDrawerDetail(null);
          setDrawerLoading(false);
        }}
        onSaveReview={handleSaveReview}
      />
    </div>
  );
}
