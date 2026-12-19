import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  Network,
  FolderSearch,
  Layers,
  GitCompare,
  AlertTriangle,
  Search,
  Download,
  Eye,
  Info,
  AlertCircle,
  RefreshCw,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { DataTable } from "../components/DataTable";
import { ConfidenceBadge } from "../components/ConfidenceBadge";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { CrossCaseDetailDrawer } from "../components/CrossCaseDetailDrawer";
import { CrossCaseGraphPanel } from "../components/CrossCaseGraphPanel";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import {
  downloadCrossCaseJson,
  getCrossCaseGraph,
  getCrossCaseIndicatorDetail,
  listCrossCaseIndicators,
} from "../services/crossCaseService";

export function CrossCaseIntelligencePage() {
  const { user } = useAuth();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "ALL";

  const [investigations, setInvestigations] = useState([]);
  const [filters, setFilters] = useState({
    investigationId: initialCaseId,
    indicatorType: "ALL",
    confidenceLabel: "ALL",
    reviewStatus: "ALL",
    dateFrom: "",
    dateTo: "",
    search: "",
  });
  const [page, setPage] = useState(1);

  const [listData, setListData] = useState(null);
  const [graphData, setGraphData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState("");

  const [detailState, setDetailState] = useState({
    data: null,
    loading: false,
    error: "",
  });

  useEffect(() => {
    let cancelled = false;
    listInvestigations({ includeArchived: true })
      .then((res) => {
        if (!cancelled) setInvestigations(res.items || []);
      })
      .catch(() => {
        // handled by primary fetch
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const loadCrossCaseData = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [indRes, graphRes] = await Promise.all([
        listCrossCaseIndicators({ ...filters, page, pageSize: 15 }),
        getCrossCaseGraph(filters),
      ]);
      setListData(indRes);
      setGraphData(graphRes);
    } catch (err) {
      setError(err?.message || "Unable to load cross-case intelligence.");
    } finally {
      setLoading(false);
    }
  }, [filters, page]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadCrossCaseData();
    }, 150);
    return () => clearTimeout(timer);
  }, [loadCrossCaseData]);

  const handleOpenDetail = useCallback(async (indicatorType, normalizedValue) => {
    setDetailState({ data: null, loading: true, error: "" });
    try {
      const detail = await getCrossCaseIndicatorDetail(indicatorType, normalizedValue);
      setDetailState({ data: detail, loading: false, error: "" });
    } catch (err) {
      setDetailState({
        data: null,
        loading: false,
        error: err?.message || "Unable to load indicator detail.",
      });
    }
  }, []);

  const handleFilterChange = (key, value) => {
    setPage(1);
    setFilters((prev) => ({ ...prev, [key]: value }));
    if (key === "investigationId") {
      if (value && value !== "ALL") {
        setSearchParams({ investigationId: value });
      } else {
        setSearchParams({});
      }
    }
  };

  const handleExport = async () => {
    setExporting(true);
    setError("");
    try {
      await downloadCrossCaseJson(filters);
    } catch (err) {
      setError(err?.message || "Cross-case JSON export failed.");
    } finally {
      setExporting(false);
    }
  };

  const summary = listData?.summary || {
    accessible_investigations_count: investigations.length,
    shared_indicators_count: 0,
    cross_case_relationships_count: 0,
    needs_review_count: 0,
  };
  const items = listData?.items || [];
  const total = listData?.total || 0;

  const columns = [
    {
      key: "normalized_value",
      label: "Indicator",
      render: (row) => (
        <div className="space-y-0.5 max-w-[220px]">
          <div className="font-mono text-xs font-semibold text-[#F5F3F7] truncate">
            {row.normalized_value}
          </div>
          {row.has_false_link_warning && (
            <span className="inline-flex items-center gap-1 text-[10px] font-medium text-[#F5B942]">
              <AlertTriangle className="h-3 w-3" />
              Shared Infra / Non-Attribution Lead
            </span>
          )}
        </div>
      ),
    },
    {
      key: "indicator_type",
      label: "Type",
      render: (row) => (
        <span className="rounded border border-[#303039] bg-[#241D2B]/70 px-2 py-0.5 font-mono text-[11px] text-[#C4B5FD]">
          {row.indicator_type}
        </span>
      ),
    },
    {
      key: "investigation_count",
      label: "Cases",
      render: (row) => (
        <span className="font-mono text-xs font-bold text-[#F5F3F7]">
          {row.investigation_count}
        </span>
      ),
    },
    {
      key: "confidence_label",
      label: "Confidence",
      render: (row) => <ConfidenceBadge confidence={row.confidence_label} />,
    },
    {
      key: "supporting_evidence_count",
      label: "Evidence",
      render: (row) => (
        <span className="text-xs text-[#96919F]">
          {row.supporting_evidence_count} ev ({row.independent_provider_count} src)
        </span>
      ),
    },
    {
      key: "first_seen_utc",
      label: "First Seen",
      render: (row) => (
        <span className="font-mono text-[11px] text-[#96919F]">
          {new Date(row.first_seen_utc).toISOString().slice(0, 10)}
        </span>
      ),
    },
    {
      key: "last_seen_utc",
      label: "Last Seen",
      render: (row) => (
        <span className="font-mono text-[11px] text-[#96919F]">
          {new Date(row.last_seen_utc).toISOString().slice(0, 10)}
        </span>
      ),
    },
    {
      key: "review_status",
      label: "Review Status",
      render: (row) => (
        <span className="rounded border border-[#303039] bg-[#17151B] px-2 py-0.5 text-[11px] font-medium text-[#F5F3F7]">
          {row.review_status}
        </span>
      ),
    },
    {
      key: "action",
      label: "Action",
      render: (row) => (
        <button
          type="button"
          onClick={() => handleOpenDetail(row.indicator_type, row.normalized_value)}
          className="inline-flex items-center gap-1 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-1 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25 cursor-pointer"
        >
          <Eye className="h-3.5 w-3.5 text-[#A855F7]" />
          <span>Inspect</span>
        </button>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Cross-Case Intelligence"
        subtitle="Detect normalized technical indicator overlaps across investigations authorized for your account."
        badge="RBAC-Scoped Engine"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={loadCrossCaseData}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]/50 cursor-pointer"
            >
              <RefreshCw className="h-3.5 w-3.5 text-[#A855F7]" />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              disabled={exporting}
              onClick={handleExport}
              className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25 disabled:opacity-50 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5 text-[#A855F7]" />
              <span>{exporting ? "Exporting..." : "Export JSON"}</span>
            </button>
          </div>
        }
      />

      <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/35 bg-[#241D2B]/65 px-4 py-3 text-xs text-[#96919F]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
        <p>
          Scoped strictly to investigations accessible to{" "}
          <strong className="text-[#F5F3F7]">
            {user?.full_name || "Current User"} ({user?.role || "INVESTIGATOR"})
          </strong>
          . Shared technical indicators do not prove common ownership, personal identity, or malicious intent.
        </p>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard
          title="Accessible Cases"
          value={String(summary.accessible_investigations_count)}
          caption="Permitted investigations in scope"
          accent="purple"
          icon={FolderSearch}
          isDemo={false}
        />
        <StatCard
          title="Shared Indicators"
          value={String(summary.shared_indicators_count)}
          caption="Normalized values across >= 2 cases"
          accent="magenta"
          icon={Layers}
          isDemo={false}
        />
        <StatCard
          title="Cross-Case Links"
          value={String(summary.cross_case_relationships_count)}
          caption="Investigation-indicator connections"
          accent="pink"
          icon={GitCompare}
          isDemo={false}
        />
        <StatCard
          title="Needs Review"
          value={String(summary.needs_review_count)}
          caption="Pending or uncorroborated overlaps"
          accent="green"
          icon={AlertTriangle}
          isDemo={false}
        />
      </div>

      {/* Filters */}
      <div className="ts-glass-card grid grid-cols-1 gap-3 rounded-2xl p-4 sm:grid-cols-2 lg:grid-cols-12">
        <div className="relative lg:col-span-3">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
          <input
            type="search"
            aria-label="Search shared indicators"
            value={filters.search}
            onChange={(e) => handleFilterChange("search", e.target.value)}
            placeholder="Search indicator or case ref..."
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 pl-9 pr-3 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none"
          />
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by indicator type"
            value={filters.indicatorType}
            onChange={(e) => handleFilterChange("indicatorType", e.target.value)}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Indicator Types</option>
            <option value="DOMAIN">DOMAIN</option>
            <option value="IP_ADDRESS">IP_ADDRESS</option>
            <option value="URL">URL</option>
            <option value="FILE_HASH">FILE_HASH</option>
            <option value="EMAIL">EMAIL</option>
            <option value="USERNAME">USERNAME</option>
          </select>
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by confidence label"
            value={filters.confidenceLabel}
            onChange={(e) => handleFilterChange("confidenceLabel", e.target.value)}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Confidence</option>
            <option value="VERIFIED">VERIFIED</option>
            <option value="MATCHING_INDICATOR">MATCHING INDICATOR</option>
            <option value="UNVERIFIED_LEAD">UNVERIFIED LEAD</option>
          </select>
        </div>

        <div className="lg:col-span-2">
          <select
            aria-label="Filter by investigation"
            value={filters.investigationId}
            onChange={(e) => handleFilterChange("investigationId", e.target.value)}
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Permitted Cases</option>
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.case_reference}
              </option>
            ))}
          </select>
        </div>

        <div className="lg:col-span-3 flex flex-wrap gap-2">
          <select
            aria-label="Filter by review status"
            value={filters.reviewStatus}
            onChange={(e) => handleFilterChange("reviewStatus", e.target.value)}
            className="h-10 flex-1 min-w-[130px] rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Reviews</option>
            <option value="PENDING_REVIEW">PENDING_REVIEW</option>
            <option value="CONFIRMED">CONFIRMED</option>
            <option value="DISMISSED_FALSE_LINK">DISMISSED_FALSE_LINK</option>
            <option value="NEEDS_CORROBORATION">NEEDS_CORROBORATION</option>
          </select>
        </div>

        <div className="sm:col-span-2 lg:col-span-12 flex flex-wrap items-center gap-3 pt-1 text-xs text-[#96919F]">
          <label className="inline-flex items-center gap-2">
            <span>From:</span>
            <input
              type="date"
              aria-label="Filter from date"
              value={filters.dateFrom}
              onChange={(e) => handleFilterChange("dateFrom", e.target.value)}
              className="h-8 rounded-lg border border-[#303039] bg-[#08070C]/80 px-2.5 text-xs text-[#F5F3F7]"
            />
          </label>
          <label className="inline-flex items-center gap-2">
            <span>To:</span>
            <input
              type="date"
              aria-label="Filter to date"
              value={filters.dateTo}
              onChange={(e) => handleFilterChange("dateTo", e.target.value)}
              className="h-8 rounded-lg border border-[#303039] bg-[#08070C]/80 px-2.5 text-xs text-[#F5F3F7]"
            />
          </label>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-center justify-between gap-3 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
        >
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0 text-[#EC4899]" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={loadCrossCaseData}
            className="rounded-lg border border-[#EC4899]/40 px-2.5 py-1 text-[11px] font-semibold hover:bg-[#EC4899]/20 cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {loading ? (
        <LoadingState message="Evaluating cross-case technical indicator overlaps..." rows={4} />
      ) : (
        <>
          <DataTable
            title="Shared Technical Indicators"
            subtitle="Deduplicated normalized indicators appearing in 2 or more authorized investigations"
            badge={`${total} Match${total === 1 ? "" : "es"}`}
            columns={columns}
            data={items}
            rowKey="match_key"
            emptyState={
              <EmptyState
                icon={Network}
                badge="No Overlaps"
                title="No shared technical indicators found in accessible cases"
                description="Add normalized identifiers or preserve passive OSINT evidence across two or more authorized investigations to discover cross-case overlaps."
                action={
                  <Link
                    to="/investigations"
                    className="ts-btn-primary rounded-xl px-4 py-2 text-xs font-semibold text-[#F5F3F7]"
                  >
                    Open Investigations
                  </Link>
                }
              />
            }
          />

          {total > 15 && (
            <div className="flex items-center justify-between text-xs text-[#96919F]">
              <span>
                Page {page} of {Math.ceil(total / 15)}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded-lg border border-[#303039] bg-[#241D2B] px-3 py-1.5 text-[#F5F3F7] disabled:opacity-50 cursor-pointer"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= Math.ceil(total / 15)}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded-lg border border-[#303039] bg-[#241D2B] px-3 py-1.5 text-[#F5F3F7] disabled:opacity-50 cursor-pointer"
                >
                  Next
                </button>
              </div>
            </div>
          )}

          {/* Cross-Case Relationship Visualization */}
          <section className="ts-glass-card rounded-2xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-base font-semibold text-[#F5F3F7]">
                  Cross-Case Relationship Visualization
                </h3>
                <p className="text-xs text-[#96919F]">
                  Authorized cases connected via shared technical indicators. Solid lines indicate direct evidence or identifiers; dashed lines indicate derived telemetry or flagged shared-infrastructure leads.
                </p>
              </div>
              <span className="rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2.5 py-0.5 text-[10px] font-semibold text-[#C4B5FD]">
                {graphData?.nodes?.length || 0} Nodes • {graphData?.edges?.length || 0} Links
              </span>
            </div>

            {!graphData || (graphData.nodes || []).length === 0 ? (
              <div className="rounded-xl border border-dashed border-[#303039] bg-[#08070C]/50 p-6 text-center text-xs text-[#96919F]">
                No cross-case indicator links match the active filters.
              </div>
            ) : (
              <CrossCaseGraphPanel
                graphData={graphData}
                onSelectIndicator={handleOpenDetail}
                onSelectInvestigation={(invId) => {
                  if (invId) navigate(`/investigations/${invId}`);
                }}
              />
            )}
          </section>
        </>
      )}

      <CrossCaseDetailDrawer
        detail={detailState.data}
        loading={detailState.loading}
        error={detailState.error}
        onClose={() => setDetailState({ data: null, loading: false, error: "" })}
      />
    </div>
  );
}
