import { useCallback, useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Activity,
  AlertCircle,
  ArrowDownUp,
  ArrowUpRight,
  Clock,
  Database,
  FileText,
  FolderSearch,
  GitCompare,
  Globe,
  RefreshCw,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { StatCard } from "../components/StatCard";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { ConfidenceBadge } from "../components/ConfidenceBadge";
import { TimelineEventDrawer } from "../components/TimelineEventDrawer";
import { listInvestigations } from "../services/investigationService";
import {
  getInvestigationTimeline,
  getTimelineEventDetail,
} from "../services/timelineService";

const CATEGORY_TABS = [
  { id: "ALL", label: "All Events" },
  { id: "INVESTIGATION", label: "Investigation" },
  { id: "EVIDENCE", label: "Evidence" },
  { id: "OSINT", label: "OSINT" },
  { id: "CORRELATION", label: "Correlations" },
  { id: "ANALYST_ACTIVITY", label: "Analyst Activity" },
];

const CATEGORY_META = {
  INVESTIGATION: {
    label: "Investigation",
    icon: FolderSearch,
    dotClass: "border-[#8B5CF6] bg-[#8B5CF6]/20 text-[#C4B5FD]",
    pillClass: "border-[#8B5CF6]/40 bg-[#8B5CF6]/15 text-[#C4B5FD]",
  },
  EVIDENCE: {
    label: "Evidence",
    icon: ShieldCheck,
    dotClass: "border-[#22C55E] bg-[#22C55E]/20 text-[#86EFAC]",
    pillClass: "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#86EFAC]",
  },
  OSINT: {
    label: "OSINT",
    icon: Globe,
    dotClass: "border-[#A855F7] bg-[#A855F7]/20 text-[#E9D5FF]",
    pillClass: "border-[#A855F7]/40 bg-[#A855F7]/15 text-[#E9D5FF]",
  },
  CORRELATION: {
    label: "Correlation",
    icon: GitCompare,
    dotClass: "border-[#D946EF] bg-[#D946EF]/20 text-[#F5D0FE]",
    pillClass: "border-[#D946EF]/40 bg-[#D946EF]/15 text-[#F5D0FE]",
  },
  ANALYST_ACTIVITY: {
    label: "Analyst Activity",
    icon: Activity,
    dotClass: "border-[#EC4899] bg-[#EC4899]/20 text-[#FBCFE8]",
    pillClass: "border-[#EC4899]/40 bg-[#EC4899]/15 text-[#FBCFE8]",
  },
};

function formatUtc(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

function formatDateOnly(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toISOString().slice(0, 10);
}

const DEFAULT_FILTERS = {
  category: "ALL",
  eventType: "ALL",
  actorId: "ALL",
  startDate: "",
  endDate: "",
  sortOrder: "desc",
  page: 1,
  pageSize: 20,
};

export function InvestigationTimelinePage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";

  const [investigations, setInvestigations] = useState([]);
  const [selectedId, setSelectedId] = useState(initialCaseId);
  const [loadingCases, setLoadingCases] = useState(true);
  const [casesError, setCasesError] = useState("");

  const [filters, setFilters] = useState(DEFAULT_FILTERS);
  const [timelineData, setTimelineData] = useState(null);
  const [loadingTimeline, setLoadingTimeline] = useState(false);
  const [timelineError, setTimelineError] = useState("");

  const [drawerDetail, setDrawerDetail] = useState(null);
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [drawerError, setDrawerError] = useState("");

  useEffect(() => {
    let cancelled = false;
    const loadCases = async () => {
      setLoadingCases(true);
      setCasesError("");
      try {
        const res = await listInvestigations({ includeArchived: true });
        if (!cancelled) {
          const items = res.items || [];
          setInvestigations(items);
          if (!initialCaseId && items.length > 0) {
            setSelectedId(String(items[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) setCasesError(err?.message || "Unable to load investigations.");
      } finally {
        if (!cancelled) setLoadingCases(false);
      }
    };
    loadCases();
    return () => {
      cancelled = true;
    };
  }, [initialCaseId]);

  const fetchTimeline = useCallback(async () => {
    if (!selectedId) {
      setTimelineData(null);
      return;
    }
    setLoadingTimeline(true);
    setTimelineError("");
    try {
      const res = await getInvestigationTimeline(selectedId, filters);
      setTimelineData(res);
    } catch (err) {
      setTimelineData(null);
      setTimelineError(
        err?.message || "Unable to load timeline for this investigation."
      );
    } finally {
      setLoadingTimeline(false);
    }
  }, [selectedId, filters]);

  useEffect(() => {
    fetchTimeline();
  }, [fetchTimeline]);

  const handleSelectCase = (nextId) => {
    setSelectedId(nextId);
    setFilters(DEFAULT_FILTERS);
    setDrawerDetail(null);
    setDrawerError("");
    if (nextId) setSearchParams({ investigationId: nextId });
    else setSearchParams({});
  };

  const handleFilterChange = (key, value) => {
    setFilters((prev) => ({
      ...prev,
      [key]: value,
      page: key === "page" ? value : 1,
    }));
  };

  const handleResetFilters = () => {
    setFilters(DEFAULT_FILTERS);
  };

  const openEventDrawer = async (eventId) => {
    if (!selectedId) return;
    setDrawerDetail(null);
    setDrawerError("");
    setDrawerLoading(true);
    try {
      const detail = await getTimelineEventDetail(selectedId, eventId);
      setDrawerDetail(detail);
    } catch (err) {
      setDrawerError(err?.message || "Unable to load timeline event details.");
    } finally {
      setDrawerLoading(false);
    }
  };

  const closeDrawer = () => {
    setDrawerDetail(null);
    setDrawerError("");
    setDrawerLoading(false);
  };

  if (loadingCases) {
    return <LoadingState message="Loading investigation timeline workspace..." rows={4} />;
  }

  const summary = timelineData?.summary;
  const invMeta = timelineData?.investigation || investigations.find((c) => String(c.id) === String(selectedId));
  const events = timelineData?.items || [];
  const totalMatches = timelineData?.total || 0;
  const totalPages = Math.max(1, Math.ceil(totalMatches / filters.pageSize));
  const hasActiveFilters =
    filters.category !== "ALL" ||
    filters.eventType !== "ALL" ||
    filters.actorId !== "ALL" ||
    Boolean(filters.startDate) ||
    Boolean(filters.endDate);

  const dateRangeLabel =
    summary?.first_event_at_utc && summary?.latest_event_at_utc
      ? `${formatDateOnly(summary.first_event_at_utc)} -> ${formatDateOnly(summary.latest_event_at_utc)}`
      : "No events recorded";

  return (
    <div className="space-y-6">
      <PageHeader
        title="Investigation Timeline"
        subtitle="Chronological UTC reconstruction of case lifecycle, Evidence Ledger preservation, passive OSINT lookups, correlations, and analyst actions."
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            {investigations.length > 0 && (
              <select
                aria-label="Select investigation for timeline"
                value={selectedId}
                onChange={(e) => handleSelectCase(e.target.value)}
                className="rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                {investigations.map((inv) => (
                  <option key={inv.id} value={String(inv.id)}>
                    {inv.case_reference} · {inv.case_title}
                  </option>
                ))}
              </select>
            )}
            <button
              type="button"
              onClick={fetchTimeline}
              disabled={loadingTimeline || !selectedId}
              className="inline-flex items-center gap-1.5 rounded-xl border border-[#303039] bg-[#17151B] px-3 py-2 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingTimeline ? "animate-spin" : ""}`} />
              Refresh
            </button>
          </div>
        }
      />

      {casesError && (
        <div className="rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 p-4 text-sm text-[#F5F3F7] flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-[#EC4899] shrink-0" />
          <span>{casesError}</span>
        </div>
      )}

      {!casesError && investigations.length === 0 ? (
        <EmptyState
          icon={FolderSearch}
          title="No Authorized Investigations Found"
          description="Create or join an investigation to reconstruct its chronological UTC timeline."
          action={
            <Link
              to="/investigations"
              className="rounded-xl bg-gradient-to-r from-[#8B5CF6] to-[#D946EF] px-4 py-2 text-xs font-semibold text-white"
            >
              Go to Investigations
            </Link>
          }
        />
      ) : (
        <>
          {invMeta && (
            <div className="rounded-2xl border border-[#303039] bg-[#17151B]/90 px-5 py-4 flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
                    {invMeta.case_reference}
                  </span>
                  <span className="rounded-full border border-[#303039] bg-[#241D2B] px-2.5 py-0.5 text-[11px] font-medium text-[#F5F3F7]">
                    {invMeta.status}
                  </span>
                </div>
                <h2 className="mt-1 text-base font-semibold text-[#F5F3F7] truncate">
                  {invMeta.case_title}
                </h2>
              </div>

              <div className="flex flex-wrap items-center gap-6 text-xs">
                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[#96919F]">
                    Recorded Events
                  </div>
                  <div className="mt-0.5 font-mono font-semibold text-[#F5F3F7]">
                    {summary?.total_events ?? 0}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[#96919F]">
                    UTC Date Range
                  </div>
                  <div className="mt-0.5 font-mono text-[#F5F3F7]">{dateRangeLabel}</div>
                </div>
                <div>
                  <div className="text-[11px] uppercase tracking-wider text-[#96919F]">
                    Case Last Updated
                  </div>
                  <div className="mt-0.5 font-mono text-[#96919F]">
                    {formatUtc(invMeta.updated_at)}
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Summary KPI Cards */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <StatCard
              title="Total Events"
              value={summary?.total_events ?? 0}
              caption={`${summary?.events_by_category?.INVESTIGATION ?? 0} case lifecycle events`}
              icon={Clock}
              accent="purple"
              isDemo={false}
            />
            <StatCard
              title="Evidence Events"
              value={summary?.events_by_category?.EVIDENCE ?? 0}
              caption="Ledger, verify & checkpoints"
              icon={ShieldCheck}
              accent="green"
              isDemo={false}
            />
            <StatCard
              title="OSINT Events"
              value={summary?.events_by_category?.OSINT ?? 0}
              caption="Lookups, failures & raw captures"
              icon={Globe}
              accent="purple"
              isDemo={false}
            />
            <StatCard
              title="Correlation & Review"
              value={summary?.events_by_category?.CORRELATION ?? 0}
              caption="Runs, links & analyst decisions"
              icon={GitCompare}
              accent="magenta"
              isDemo={false}
            />
            <StatCard
              title="Analyst Activity"
              value={summary?.events_by_category?.ANALYST_ACTIVITY ?? 0}
              caption="Reports, exports & APK analysis"
              icon={FileText}
              accent="pink"
              isDemo={false}
            />
          </div>

          {/* Filters & Sort Controls */}
          <div className="rounded-2xl border border-[#303039] bg-[#17151B]/90 p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-2">
                {CATEGORY_TABS.map((tab) => {
                  const active = filters.category === tab.id;
                  const count =
                    tab.id === "ALL"
                      ? summary?.total_events ?? 0
                      : summary?.events_by_category?.[tab.id] ?? 0;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      onClick={() => handleFilterChange("category", tab.id)}
                      className={`inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs font-medium transition ${
                        active
                          ? "border-[#8B5CF6] bg-[#8B5CF6]/20 text-[#F5F3F7] shadow-sm shadow-[#8B5CF6]/20"
                          : "border-[#303039] bg-[#08070C]/60 text-[#96919F] hover:text-[#F5F3F7]"
                      }`}
                    >
                      <span>{tab.label}</span>
                      <span className="rounded-full bg-[#241D2B] px-1.5 py-0.2 font-mono text-[10px] text-[#C4B5FD]">
                        {count}
                      </span>
                    </button>
                  );
                })}
              </div>

              <button
                type="button"
                onClick={() =>
                  handleFilterChange(
                    "sortOrder",
                    filters.sortOrder === "desc" ? "asc" : "desc"
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-xl border border-[#303039] bg-[#241D2B] px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/60"
              >
                <ArrowDownUp className="h-3.5 w-3.5 text-[#A855F7]" />
                {filters.sortOrder === "desc" ? "Newest First" : "Oldest First"}
              </button>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
              <select
                aria-label="Filter by event type"
                value={filters.eventType}
                onChange={(e) => handleFilterChange("eventType", e.target.value)}
                className="rounded-xl border border-[#303039] bg-[#08070C] px-3 py-2 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                <option value="ALL">All Event Types</option>
                {(summary?.available_event_types || []).map((et) => (
                  <option key={et} value={et}>
                    {et}
                  </option>
                ))}
              </select>

              <select
                aria-label="Filter by actor"
                value={filters.actorId}
                onChange={(e) => handleFilterChange("actorId", e.target.value)}
                className="rounded-xl border border-[#303039] bg-[#08070C] px-3 py-2 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                <option value="ALL">All Actors</option>
                {(summary?.available_actors || []).map((act) => (
                  <option key={act.user_id} value={String(act.user_id)}>
                    {act.display_name}
                  </option>
                ))}
              </select>

              <input
                type="date"
                aria-label="Start date UTC"
                value={filters.startDate}
                onChange={(e) => handleFilterChange("startDate", e.target.value)}
                className="rounded-xl border border-[#303039] bg-[#08070C] px-3 py-2 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              />

              <input
                type="date"
                aria-label="End date UTC"
                value={filters.endDate}
                onChange={(e) => handleFilterChange("endDate", e.target.value)}
                className="rounded-xl border border-[#303039] bg-[#08070C] px-3 py-2 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              />

              <button
                type="button"
                onClick={handleResetFilters}
                disabled={!hasActiveFilters && filters.sortOrder === "desc"}
                className="rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3 py-2 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 disabled:opacity-40"
              >
                Reset Filters
              </button>
            </div>
          </div>

          {/* Timeline Stream */}
          {timelineError ? (
            <div className="rounded-2xl border border-[#EC4899]/40 bg-[#EC4899]/10 p-5 text-sm text-[#F5F3F7] flex items-center gap-3">
              <AlertCircle className="h-5 w-5 text-[#EC4899] shrink-0" />
              <div>
                <div className="font-semibold">Unable to Access Timeline</div>
                <div className="mt-0.5 text-xs text-[#F5F3F7]/85">{timelineError}</div>
              </div>
            </div>
          ) : loadingTimeline && !timelineData ? (
            <LoadingState message="Reconstructing chronological investigation timeline..." rows={5} />
          ) : events.length === 0 ? (
            <EmptyState
              icon={Clock}
              title="No Matching Timeline Events"
              description={
                hasActiveFilters
                  ? "No persisted database events match the active timeline filters."
                  : "No timeline events have been recorded for this investigation yet."
              }
              action={
                hasActiveFilters ? (
                  <button
                    type="button"
                    onClick={handleResetFilters}
                    className="rounded-xl border border-[#8B5CF6]/50 bg-[#8B5CF6]/20 px-4 py-2 text-xs font-semibold text-[#F5F3F7]"
                  >
                    Clear Filters
                  </button>
                ) : null
              }
            />
          ) : (
            <div className="rounded-2xl border border-[#303039] bg-[#17151B]/90 p-5">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2 text-xs text-[#96919F]">
                <span>
                  Showing <strong className="text-[#F5F3F7]">{events.length}</strong> of{" "}
                  <strong className="text-[#F5F3F7]">{totalMatches}</strong> matching event(s)
                </span>
                <span>
                  Page {filters.page} of {totalPages}
                </span>
              </div>

              <ol className="relative ml-4 border-l border-[#303039] space-y-5">
                {events.map((ev) => {
                  const meta = CATEGORY_META[ev.category] || CATEGORY_META.INVESTIGATION;
                  const Icon = meta.icon || Database;
                  return (
                    <li key={ev.event_id} className="relative pl-7">
                      <span
                        className={`absolute -left-[15px] top-1 flex h-7 w-7 items-center justify-center rounded-full border ${meta.dotClass}`}
                      >
                        <Icon className="h-3.5 w-3.5" />
                      </span>

                      <div className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-4 transition hover:border-[#8B5CF6]/45">
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div className="min-w-0 space-y-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`rounded border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${meta.pillClass}`}
                              >
                                {meta.label}
                              </span>
                              <span className="font-mono text-[11px] text-[#96919F]">
                                {formatUtc(ev.timestamp_utc)}
                              </span>
                              {ev.status && (
                                <span className="rounded border border-[#303039] bg-[#241D2B] px-2 py-0.5 font-mono text-[10px] text-[#F5F3F7]">
                                  {ev.status}
                                </span>
                              )}
                              {ev.confidence_label && (
                                <ConfidenceBadge confidence={ev.confidence_label} />
                              )}
                            </div>

                            <h3 className="text-sm font-semibold text-[#F5F3F7]">
                              {ev.title}
                            </h3>
                            <p className="text-xs leading-relaxed text-[#96919F]">
                              {ev.description}
                            </p>
                          </div>

                          <div className="flex flex-wrap items-center gap-2 shrink-0">
                            {ev.navigation?.available && ev.navigation?.route && (
                              <Link
                                to={ev.navigation.route}
                                className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1.5 text-[11px] font-medium text-[#C4B5FD] hover:border-[#8B5CF6]/50"
                              >
                                <span>{ev.navigation.label}</span>
                                <ArrowUpRight className="h-3 w-3" />
                              </Link>
                            )}
                            <button
                              type="button"
                              onClick={() => openEventDrawer(ev.event_id)}
                              className="rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-1.5 text-[11px] font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25"
                            >
                              Inspect Event
                            </button>
                          </div>
                        </div>

                        <div className="mt-3 flex flex-wrap items-center gap-4 border-t border-[#303039]/60 pt-2.5 text-[11px] text-[#96919F]">
                          <span className="inline-flex items-center gap-1">
                            <UserCheck className="h-3 w-3 text-[#A855F7]" />
                            {ev.actor_name || "System"}
                          </span>
                          {ev.reference_label && (
                            <span className="font-mono text-[#C4B5FD]">
                              Ref: {ev.reference_label}
                            </span>
                          )}
                          <span className="font-mono">
                            {ev.source_table} #{ev.original_record_id}
                          </span>
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ol>

              {/* Pagination */}
              {totalPages > 1 && (
                <div className="mt-5 flex items-center justify-between border-t border-[#303039] pt-4 text-xs">
                  <button
                    type="button"
                    disabled={filters.page <= 1 || loadingTimeline}
                    onClick={() => handleFilterChange("page", filters.page - 1)}
                    className="rounded-xl border border-[#303039] bg-[#241D2B] px-3 py-1.5 font-medium text-[#F5F3F7] disabled:opacity-40"
                  >
                    Previous
                  </button>
                  <span className="font-mono text-[#96919F]">
                    Page {filters.page} / {totalPages}
                  </span>
                  <button
                    type="button"
                    disabled={filters.page >= totalPages || loadingTimeline}
                    onClick={() => handleFilterChange("page", filters.page + 1)}
                    className="rounded-xl border border-[#303039] bg-[#241D2B] px-3 py-1.5 font-medium text-[#F5F3F7] disabled:opacity-40"
                  >
                    Next
                  </button>
                </div>
              )}
            </div>
          )}
        </>
      )}

      <TimelineEventDrawer
        detail={drawerDetail}
        loading={drawerLoading}
        error={drawerError}
        onClose={closeDrawer}
      />
    </div>
  );
}
