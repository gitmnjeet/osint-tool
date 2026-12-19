import { Search, SlidersHorizontal, RotateCcw, AlertTriangle } from "lucide-react";
import { EDGE_TYPE_OPTIONS, NODE_TYPE_META } from "./graphConstants";

export function GraphFilterSidebar({
  filters,
  onChangeFilter,
  onResetFilters,
  summary,
  showWarnings,
  onToggleWarnings,
}) {
  const selectClasses =
    "w-full rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 py-2 text-xs text-[#F5F3F7] outline-none transition focus:border-[#8B5CF6]";

  return (
    <aside className="ts-glass-card flex flex-col gap-4 rounded-2xl p-4">
      <div className="flex items-center justify-between gap-2 border-b border-[#303039] pb-3">
        <div className="flex items-center gap-2">
          <SlidersHorizontal className="h-4 w-4 text-[#A855F7]" />
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#F5F3F7]">
            Graph Filters
          </h2>
        </div>

        <button
          type="button"
          onClick={onResetFilters}
          className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#241D2B]/70 px-2 py-1 text-[11px] font-medium text-[#96919F] transition hover:border-[#8B5CF6]/50 hover:text-[#F5F3F7]"
        >
          <RotateCcw className="h-3 w-3" />
          <span>Reset</span>
        </button>
      </div>

      {/* Node Search */}
      <div>
        <label className="mb-1.5 block text-[11px] font-medium text-[#96919F]">
          Search Nodes & Relationships
        </label>
        <div className="relative">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#96919F]" />
          <input
            type="text"
            value={filters.search}
            onChange={(e) => onChangeFilter("search", e.target.value)}
            placeholder="Domain, IP, URL, hash..."
            className="w-full rounded-xl border border-[#303039] bg-[#08070C]/80 py-2 pl-8 pr-3 text-xs text-[#F5F3F7] placeholder-[#96919F]/70 outline-none focus:border-[#8B5CF6]"
          />
        </div>
      </div>

      {/* Confidence Filter */}
      <div>
        <label className="mb-1.5 block text-[11px] font-medium text-[#96919F]">
          Confidence Support Level
        </label>
        <select
          value={filters.confidence}
          onChange={(e) => onChangeFilter("confidence", e.target.value)}
          className={selectClasses}
        >
          <option value="ALL">All Confidence Levels</option>
          <option value="HIGH">HIGH Support</option>
          <option value="MEDIUM">MEDIUM Support</option>
          <option value="LOW">LOW Support</option>
          <option value="INSUFFICIENT_DATA">INSUFFICIENT DATA</option>
        </select>
      </div>

      {/* Relationship Type Filter */}
      <div>
        <label className="mb-1.5 block text-[11px] font-medium text-[#96919F]">
          Relationship Type
        </label>
        <select
          value={filters.edgeType}
          onChange={(e) => onChangeFilter("edgeType", e.target.value)}
          className={selectClasses}
        >
          <option value="ALL">All Relationship Types</option>
          {EDGE_TYPE_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {/* Indicator Type Filter */}
      <div>
        <label className="mb-1.5 block text-[11px] font-medium text-[#96919F]">
          Indicator / Node Type
        </label>
        <select
          value={filters.indicatorType}
          onChange={(e) => onChangeFilter("indicatorType", e.target.value)}
          className={selectClasses}
        >
          <option value="ALL">All Indicator Types</option>
          {Object.entries(NODE_TYPE_META).map(([key, meta]) => (
            <option key={key} value={key}>
              {meta.label}
            </option>
          ))}
        </select>
      </div>

      {/* Analyst Review Status */}
      <div>
        <label className="mb-1.5 block text-[11px] font-medium text-[#96919F]">
          Analyst Review Status
        </label>
        <select
          value={filters.reviewStatus}
          onChange={(e) => onChangeFilter("reviewStatus", e.target.value)}
          className={selectClasses}
        >
          <option value="ALL">All Review States</option>
          <option value="PENDING_REVIEW">Pending Review</option>
          <option value="CONFIRMED">Confirmed</option>
          <option value="NEEDS_CORROBORATION">Needs Corroboration</option>
          <option value="DISMISSED_FALSE_LINK">Dismissed (False Link)</option>
        </select>
      </div>

      {/* Warning Severity Filter */}
      <div>
        <label className="mb-1.5 block text-[11px] font-medium text-[#96919F]">
          Warning Severity
        </label>
        <select
          value={filters.warningSeverity}
          onChange={(e) => onChangeFilter("warningSeverity", e.target.value)}
          className={selectClasses}
        >
          <option value="ALL">All Relationships</option>
          <option value="ANY_WARNING">With Warnings Only</option>
          <option value="HIGH">HIGH Severity Warning</option>
          <option value="MEDIUM">MEDIUM Severity Warning</option>
          <option value="LOW">LOW Severity Warning</option>
          <option value="NO_WARNING">No Warnings</option>
        </select>
      </div>

      {/* Toggle Warning Indicators (Always ON by default) */}
      <div className="rounded-xl border border-[#303039] bg-[#241D2B]/55 p-3">
        <label className="flex cursor-pointer items-center justify-between gap-2 text-xs">
          <span className="flex items-center gap-1.5 font-medium text-[#F5F3F7]">
            <AlertTriangle className="h-3.5 w-3.5 text-[#F5B942]" />
            <span>Show Warning Indicators</span>
          </span>
          <input
            type="checkbox"
            checked={showWarnings}
            onChange={(e) => onToggleWarnings(e.target.checked)}
            className="h-4 w-4 rounded border-[#303039] bg-[#08070C] accent-[#8B5CF6]"
          />
        </label>
        <p className="mt-1.5 text-[11px] leading-relaxed text-[#96919F]">
          Filtering updates the view only; original evidence records and hashes remain intact.
        </p>
      </div>

      {/* Visible Snapshot Metrics */}
      {summary && (
        <div className="grid grid-cols-2 gap-2 border-t border-[#303039] pt-3 text-center text-[11px]">
          <div className="rounded-lg bg-[#241D2B]/60 p-2">
            <div className="text-sm font-bold text-[#F5F3F7]">
              {summary.filtered_nodes}/{summary.total_nodes}
            </div>
            <div className="text-[#96919F]">Visible Nodes</div>
          </div>
          <div className="rounded-lg bg-[#241D2B]/60 p-2">
            <div className="text-sm font-bold text-[#F5F3F7]">
              {summary.filtered_edges}/{summary.total_edges}
            </div>
            <div className="text-[#96919F]">Visible Edges</div>
          </div>
        </div>
      )}
    </aside>
  );
}
