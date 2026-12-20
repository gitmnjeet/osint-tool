import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  FolderSearch,
  Activity,
  CheckCircle2,
  Database,
  ScanSearch,
  GitCompare,
  Plus,
  Eye,
  RefreshCw,
  AlertCircle,
  Clock,
  Lock,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from "recharts";
import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { ChartCard } from "../components/ChartCard";
import { DataTable } from "../components/DataTable";
import { StatusBadge } from "../components/StatusBadge";
import { TrustLegend } from "../components/TrustLegend";
import { LoadingState } from "../components/LoadingState";
import { EmptyState } from "../components/EmptyState";
import { InvestigationFormModal } from "../components/InvestigationFormModal";
import { useAuth } from "../context/AuthContext";
import { getDashboardOverview } from "../services/dashboardService";
import { createInvestigation } from "../services/investigationService";

function GlassTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;

  return (
    <div className="rounded-xl border border-[#303039] bg-[#17151B]/95 px-3 py-2 text-xs shadow-xl backdrop-blur-md">
      {label && (
        <div className="mb-1 font-semibold text-[#F5F3F7]">{label}</div>
      )}
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-[#96919F]">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: entry.color || "#8B5CF6" }}
              />
              {entry.name}
            </span>
            <span className="font-semibold text-[#F5F3F7]">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

function formatUtcShort(iso) {
  if (!iso) return "—";
  return new Date(iso).toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

export function OverviewPage() {
  const { user } = useAuth();
  const navigate = useNavigate();

  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [createModalOpen, setCreateModalOpen] = useState(false);

  const canCreate = user?.role === "ADMIN" || user?.role === "INVESTIGATOR";

  const loadOverview = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const data = await getDashboardOverview({ days: 7 });
      setOverview(data);
    } catch (err) {
      setError(err?.message || "Unable to load live investigation overview.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  const handleCreateInvestigation = async (payload) => {
    const created = await createInvestigation(payload);
    navigate(`/investigations/${created.id}`);
  };

  if (loading && !overview) {
    return <LoadingState message="Loading live investigation overview..." rows={4} />;
  }

  const summary = overview?.summary || {
    total_investigations: 0,
    active_investigations: 0,
    in_review_investigations: 0,
    completed_investigations: 0,
    archived_investigations: 0,
    total_evidence_records: 0,
    total_identifiers_analyzed: 0,
    total_correlations: 0,
    total_reports: 0,
  };
  const activitySeries = overview?.activity_series || [];
  const confidenceDistribution = overview?.confidence_distribution || [];
  const confidenceLabelDistribution = overview?.confidence_label_distribution || [];
  const recentInvestigations = overview?.recent_investigations || [];
  const recentActivity = overview?.recent_activity || [];
  const hasCorrelations = confidenceDistribution.some((item) => item.value > 0);
  const totalConfidenceLabels = confidenceLabelDistribution.reduce(
    (sum, item) => sum + (item.value || 0),
    0
  );

  if (!error && !loading && !summary.total_investigations) {
    return <div className="mx-auto max-w-4xl space-y-7 py-5 sm:py-10">
      <div className="rounded-3xl border border-violet-400/25 bg-gradient-to-br from-violet-500/15 to-slate-950/50 p-7 sm:p-12">
        <FolderSearch className="mb-7 text-violet-300" size={36}/>
        <p className="text-xs font-semibold tracking-widest text-violet-300">TRACESUTRA</p>
        <h1 className="mt-2 text-3xl font-semibold tracking-tight sm:text-4xl">{canCreate?"Start your first investigation":"Your case workspace"}</h1>
        <p className="mt-4 max-w-xl text-slate-300">{canCreate?"Open a case for authorized work, or try the sample investigation to see how a shared website can lead to a misleading conclusion.":"No cases are available for your account. Explore the sample while you wait for access."}</p>
        <div className="mt-7 flex flex-wrap gap-3">
          {canCreate&&<button onClick={()=>setCreateModalOpen(true)} className="ts-btn-primary flex cursor-pointer items-center gap-2 rounded-xl px-4 py-3 text-sm font-semibold"><Plus size={17}/>New Investigation</button>}
          <a href="/TraceSutra-Demo.html" target="_blank" rel="noreferrer" className="rounded-xl border border-slate-600 px-4 py-3 text-sm font-semibold hover:border-violet-300">Explore a sample case ↗</a>
        </div>
      </div>
      <ol className="grid gap-6 sm:grid-cols-3">
        {[[ScanSearch,"Add an identifier","Confirm the type and save the starting value in your case."],[GitCompare,"Check each link","Open its sources and see which links depend on one record."],[Database,"Verify and report","Check record integrity and keep uncertain leads separate in the report."]].map(([Icon,title,body])=><li key={title}>
          <Icon className="mb-3 text-violet-300"/><h2 className="font-semibold">{title}</h2><p className="mt-1 text-sm text-slate-400">{body}</p>
        </li>)}
      </ol>
      <InvestigationFormModal open={createModalOpen} mode="create" onClose={()=>setCreateModalOpen(false)} onSubmit={handleCreateInvestigation}/>
    </div>;
  }

  const columns = [
    {
      key: "case_reference",
      label: "Case Reference",
      render: (row) => (
        <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
          {row.case_reference}
        </span>
      ),
    },
    {
      key: "case_title",
      label: "Investigation Name",
      render: (row) => (
        <span className="font-medium text-[#F5F3F7]">{row.case_title}</span>
      ),
    },
    {
      key: "metrics",
      label: "Artifacts",
      render: (row) => (
        <div className="flex flex-wrap gap-1.5 text-[11px] text-[#96919F]">
          <span className="rounded border border-[#303039] bg-[#241D2B]/70 px-2 py-0.5">
            {row.evidence_count} ev
          </span>
          <span className="rounded border border-[#303039] bg-[#241D2B]/70 px-2 py-0.5">
            {row.identifier_count} id
          </span>
          <span className="rounded border border-[#303039] bg-[#241D2B]/70 px-2 py-0.5">
            {row.correlation_count} corr
          </span>
        </div>
      ),
    },
    {
      key: "status",
      label: "Status",
      render: (row) => <StatusBadge status={row.status} />,
    },
    {
      key: "updated_at",
      label: "Last Updated",
      render: (row) => (
        <span className="font-mono text-[11px] text-[#96919F]">
          {formatUtcShort(row.updated_at)}
        </span>
      ),
    },
    {
      key: "action",
      label: "Action",
      render: (row) => (
        <Link
          to={`/investigations/${row.id}`}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#303039] bg-[#241D2B]/70 px-3 py-1.5 text-xs font-medium text-[#F5F3F7] transition-colors hover:border-[#8B5CF6]/50 hover:text-[#C4B5FD]"
        >
          <Eye className="h-3.5 w-3.5" />
          <span>Inspect</span>
        </Link>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      {/* Welcome Section */}
      <PageHeader
        title="Investigation Overview"
        subtitle="Real-time, permission-scoped investigation metrics, evidence ledger counts, and recent activity."
        badge={user?.role === "ADMIN" ? "Live · Global Scope" : "Live · Case-Scoped"}
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            <Link to="/review" className="rounded-xl border border-violet-400/40 px-4 py-3 text-sm font-medium text-violet-200">Case review</Link>
            <button
              type="button"
              onClick={loadOverview}
              disabled={loading}
              className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]/50 disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span>Refresh</span>
            </button>
            {canCreate ? (
              <button
                type="button"
                onClick={() => setCreateModalOpen(true)}
                className="ts-btn-primary inline-flex min-h-[42px] items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold text-[#F5F3F7] cursor-pointer"
              >
                <Plus className="h-4 w-4" />
                <span>New Investigation</span>
              </button>
            ) : (
              <span className="inline-flex min-h-[42px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#241D2B]/60 px-3 py-2 text-xs font-medium text-[#96919F]">
                <Lock className="h-3.5 w-3.5" />
                <span>Read-only Viewer</span>
              </span>
            )}
          </div>
        }
      />

      {error && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
        >
          <div className="flex items-center gap-2.5">
            <AlertCircle className="h-4 w-4 shrink-0 text-[#EC4899]" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={loadOverview}
            className="rounded-lg border border-[#EC4899]/40 px-3 py-1 text-xs font-semibold text-[#F5F3F7] hover:bg-[#EC4899]/20 cursor-pointer"
          >
            Retry
          </button>
        </div>
      )}

      {/* Database-Backed KPI Cards (6 required metrics) */}
      <section aria-label="Investigation summary statistics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <StatCard
            title="Total Investigations"
            value={String(summary.total_investigations)}
            caption={`${summary.in_review_investigations} in review · ${summary.archived_investigations} archived`}
            accent="purple"
            icon={FolderSearch}
            isDemo={false}
          />
          <StatCard
            title="Active Investigations"
            value={String(summary.active_investigations)}
            caption="Currently active authorized cases"
            accent="magenta"
            icon={Activity}
            isDemo={false}
          />
          <StatCard
            title="Completed Investigations"
            value={String(summary.completed_investigations)}
            caption={`${summary.total_reports} compiled report(s)`}
            accent="green"
            icon={CheckCircle2}
            isDemo={false}
          />
          <StatCard
            title="Total Evidence Records"
            value={String(summary.total_evidence_records)}
            caption="SHA-256 hash-chained records"
            accent="purple"
            icon={Database}
            isDemo={false}
          />
          <StatCard
            title="Total Identifiers Analyzed"
            value={String(summary.total_identifiers_analyzed)}
            caption="Validated indicators saved to cases"
            accent="pink"
            icon={ScanSearch}
            isDemo={false}
          />
          <StatCard
            title="Total Correlations"
            value={String(summary.total_correlations)}
            caption="Persisted technical indicator links"
            accent="green"
            icon={GitCompare}
            isDemo={false}
          />
        </div>
      </section>

      {/* Live Analytics Charts */}
      <section
        aria-label="Investigation analytics charts"
        className="grid grid-cols-1 gap-5 lg:grid-cols-2 xl:grid-cols-3"
      >
        {/* 7-Day Investigation & Correlation Activity */}
        <ChartCard
          title="Recent Investigation Activity"
          subtitle="7-day UTC opened cases vs. correlation links"
          badge="Live UTC"
        >
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0}>
              <AreaChart
                data={activitySeries}
                margin={{ top: 8, right: 8, left: -24, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="tsPurpleFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#8B5CF6" stopOpacity={0.4} />
                    <stop offset="95%" stopColor="#8B5CF6" stopOpacity={0} />
                  </linearGradient>
                  <linearGradient id="tsPinkFill" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EC4899" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#EC4899" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#303039" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="label"
                  stroke="#96919F"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  stroke="#96919F"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip content={<GlassTooltip />} />
                <Area
                  type="monotone"
                  dataKey="correlations_found"
                  name="Correlations"
                  stroke="#EC4899"
                  strokeWidth={2}
                  fill="url(#tsPinkFill)"
                />
                <Area
                  type="monotone"
                  dataKey="investigations_opened"
                  name="Cases Opened"
                  stroke="#8B5CF6"
                  strokeWidth={2}
                  fill="url(#tsPurpleFill)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        {/* 7-Day Evidence Collection Timeline */}
        <ChartCard
          title="Evidence Collection Timeline"
          subtitle="Daily hash-chained records preserved (UTC)"
          badge="Live DB"
        >
          <div className="h-60 w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0}>
              <BarChart
                data={activitySeries}
                margin={{ top: 8, right: 8, left: -24, bottom: 0 }}
              >
                <defs>
                  <linearGradient id="tsBarGradient" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor="#D946EF" stopOpacity={0.95} />
                    <stop offset="100%" stopColor="#8B5CF6" stopOpacity={0.75} />
                  </linearGradient>
                </defs>
                <CartesianGrid stroke="#303039" strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="label"
                  stroke="#96919F"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  allowDecimals={false}
                  stroke="#96919F"
                  fontSize={11}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip
                  cursor={{ fill: "rgba(139, 92, 246, 0.08)" }}
                  content={<GlassTooltip />}
                />
                <Bar
                  dataKey="evidence_added"
                  name="Evidence Added"
                  fill="url(#tsBarGradient)"
                  radius={[8, 8, 0, 0]}
                  maxBarSize={36}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </ChartCard>

        {/* Correlation Confidence Distribution */}
        <ChartCard
          title="Correlation Support Distribution"
          subtitle="Breakdown across persisted correlations"
          badge="Live DB"
          className="lg:col-span-2 xl:col-span-1"
        >
          {hasCorrelations ? (
            <div className="flex min-h-60 flex-col items-center justify-between sm:flex-row xl:flex-col xl:justify-center gap-3">
              <div className="h-44 w-full sm:w-1/2 xl:w-full">
                <ResponsiveContainer width="100%" height="100%" minWidth={0}>
                  <PieChart>
                    <Pie
                      data={confidenceDistribution.filter((d) => d.value > 0)}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={44}
                      outerRadius={68}
                      paddingAngle={4}
                      stroke="none"
                    >
                      {confidenceDistribution
                        .filter((d) => d.value > 0)
                        .map((entry) => (
                          <Cell key={entry.key} fill={entry.color} />
                        ))}
                    </Pie>
                    <Tooltip content={<GlassTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
              </div>

              <div className="w-full sm:w-1/2 xl:w-full space-y-1.5 text-xs">
                {confidenceDistribution.map((item) => (
                  <div
                    key={item.key}
                    className="flex items-center justify-between rounded-lg bg-[#241D2B]/50 px-3 py-1.5"
                  >
                    <span className="flex items-center gap-2 text-[#F5F3F7]">
                      <span
                        className="h-2.5 w-2.5 rounded-full shrink-0"
                        style={{ backgroundColor: item.color }}
                      />
                      {item.name}
                    </span>
                    <span className="font-mono font-semibold text-[#96919F]">
                      {item.value}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="flex min-h-60 flex-col items-center justify-center rounded-xl border border-dashed border-[#303039] bg-[#08070C]/40 p-5 text-center text-xs text-[#96919F]">
              <GitCompare className="mb-2 h-6 w-6 text-[#A855F7]" />
              <p className="font-medium text-[#F5F3F7]">No correlations recorded yet</p>
              <p className="mt-1">
                Preserve evidence in a case and run correlation analysis to populate support tiers.
              </p>
            </div>
          )}
        </ChartCard>
      </section>

      {/* Compact Live Confidence Classification Summary */}
      <section className="ts-glass-card rounded-2xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-[#F5F3F7]">
              Evidence Confidence Classifications
            </h3>
            <p className="text-xs text-[#96919F]">
              Effective relationship classifications across authorized investigations ({totalConfidenceLabels} total)
            </p>
          </div>
          <Link
            to="/correlations"
            className="text-xs font-medium text-[#A855F7] hover:text-[#D946EF] transition-colors"
          >
            Inspect confidence reasons →
          </Link>
        </div>

        {totalConfidenceLabels === 0 ? (
          <div className="rounded-xl border border-dashed border-[#303039] bg-[#08070C]/40 px-4 py-3 text-xs text-[#96919F]">
            No correlation relationships evaluated yet. Run correlation analysis on preserved evidence to compute explainable confidence labels.
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            {confidenceLabelDistribution.map((item) => (
              <div
                key={item.key}
                className="flex items-center justify-between rounded-xl border border-[#303039] bg-[#241D2B]/45 px-4 py-3"
              >
                <span className="flex items-center gap-2.5 text-xs font-semibold text-[#F5F3F7]">
                  <span
                    className="h-2.5 w-2.5 rounded-full shrink-0"
                    style={{ backgroundColor: item.color }}
                  />
                  {item.name}
                </span>
                <span className="font-mono text-base font-bold text-[#F5F3F7]">
                  {item.value}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Classification Reference Guide */}
      <TrustLegend />

      {/* Recent Investigations & Recent Investigation Activity */}
      <div className="grid grid-cols-1 gap-6 xl:grid-cols-12">
        <div className="xl:col-span-7">
          <DataTable
            title="Recent Investigations"
            subtitle="Most recently updated cases accessible to your account"
            badge={`${recentInvestigations.length} Shown`}
            headerAction={
              <Link
                to="/investigations"
                className="text-xs font-medium text-[#A855F7] hover:text-[#D946EF] transition-colors"
              >
                View all cases →
              </Link>
            }
            columns={columns}
            data={recentInvestigations}
            rowKey="id"
            emptyState={
              <EmptyState
                icon={FolderSearch}
                badge="No Cases"
                title="No investigations found"
                description={
                  canCreate
                    ? "Create your first investigation above to start analyzing identifiers and collecting OSINT evidence."
                    : "You have not been assigned to any investigations yet."
                }
              />
            }
          />
        </div>

        <section className="ts-glass-card rounded-2xl p-5 space-y-4 xl:col-span-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-[#A855F7]" />
              <h3 className="text-sm font-semibold text-[#F5F3F7]">
                Recent Investigation Activity
              </h3>
            </div>
            <span className="rounded-full border border-[#303039] bg-[#241D2B] px-2.5 py-0.5 text-[11px] font-medium text-[#96919F]">
              {recentActivity.length} Events
            </span>
          </div>

          {recentActivity.length === 0 ? (
            <EmptyState
              icon={Activity}
              badge="No Activity"
              title="No recorded activity yet"
              description="Database-backed case creation, evidence preservation, correlation runs, APK scans, and reports will appear here."
            />
          ) : (
            <div className="space-y-2.5">
              {recentActivity.map((act, idx) => (
                <Link
                  key={`${act.event_type}-${act.investigation_id}-${idx}`}
                  to={`/investigations/${act.investigation_id}`}
                  className="block rounded-xl border border-[#303039] bg-[#08070C]/60 p-3 text-xs transition hover:border-[#8B5CF6]/50"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-mono text-[10px] font-semibold text-[#C4B5FD]">
                      {act.case_reference} · {act.event_type}
                    </span>
                    <span className="font-mono text-[10px] text-[#96919F]">
                      {formatUtcShort(act.timestamp_utc)}
                    </span>
                  </div>
                  <p className="mt-1 text-[#F5F3F7] leading-snug">{act.title}</p>
                </Link>
              ))}
            </div>
          )}
        </section>
      </div>

      <InvestigationFormModal
        open={createModalOpen}
        mode="create"
        onClose={() => setCreateModalOpen(false)}
        onSubmit={handleCreateInvestigation}
      />
    </div>
  );
}
