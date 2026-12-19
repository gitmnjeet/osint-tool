import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  FolderSearch,
  Plus,
  Search,
  Eye,
  AlertCircle,
  Lock,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { StatusBadge } from "../components/StatusBadge";
import { InvestigationFormModal } from "../components/InvestigationFormModal";
import { useAuth } from "../context/AuthContext";
import {
  createInvestigation,
  listInvestigations,
} from "../services/investigationService";

function formatDate(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

export function InvestigationsPage() {
  const { user } = useAuth();
  const canCreate = user?.role === "ADMIN" || user?.role === "INVESTIGATOR";

  const [investigations, setInvestigations] = useState([]);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [modalOpen, setModalOpen] = useState(false);

  const loadCases = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const response = await listInvestigations({
        search,
        status: statusFilter,
        includeArchived: true,
      });
      setInvestigations(response.items || []);
    } catch (err) {
      setError(err.message || "Unable to load investigations.");
    } finally {
      setLoading(false);
    }
  }, [search, statusFilter]);

  useEffect(() => {
    const timer = setTimeout(() => {
      loadCases();
    }, 180);
    return () => clearTimeout(timer);
  }, [loadCases]);

  const handleCreateCase = async (payload) => {
    await createInvestigation(payload);
    await loadCases();
  };

  const columns = [
    {
      key: "case_reference",
      label: "Case Ref",
      render: (row) => (
        <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
          {row.case_reference}
        </span>
      ),
    },
    {
      key: "case_title",
      label: "Investigation Title",
      render: (row) => (
        <div className="min-w-[180px] max-w-xs">
          <Link
            to={`/investigations/${row.id}`}
            className="font-medium text-[#F5F3F7] hover:text-[#A855F7] transition-colors truncate block"
          >
            {row.case_title}
          </Link>
          <p className="text-[11px] text-[#96919F] truncate">
            {row.investigation_purpose}
          </p>
        </div>
      ),
    },
    {
      key: "status",
      label: "Status",
      render: (row) => <StatusBadge status={row.status} />,
    },
    {
      key: "creator",
      label: "Created By",
      render: (row) => (
        <span className="text-xs text-[#96919F]">
          {row.creator?.full_name || `User #${row.created_by}`}
        </span>
      ),
    },
    {
      key: "updated_at",
      label: "Updated",
      render: (row) => (
        <span className="text-xs text-[#96919F]">{formatDate(row.updated_at)}</span>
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
          <span>Open</span>
        </Link>
      ),
    },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Investigations"
        subtitle="Manage authorized case workspaces, access scope, and investigation lifecycles."
        badge={`${investigations.length} Cases`}
        actions={
          canCreate ? (
            <button
              type="button"
              onClick={() => setModalOpen(true)}
              className="ts-btn-primary inline-flex min-h-[42px] items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold text-[#F5F3F7] cursor-pointer"
            >
              <Plus className="h-4 w-4" />
              <span>New Investigation</span>
            </button>
          ) : (
            <div className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-[#303039] bg-[#241D2B]/60 px-3.5 py-2 text-xs text-[#96919F]">
              <Lock className="h-3.5 w-3.5 text-[#F5B942]" />
              <span>Read-only Viewer Access</span>
            </div>
          )
        }
      />

      {/* Search & Status Filter */}
      <div className="ts-glass-card flex flex-col gap-3 rounded-2xl p-4 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
          <input
            type="search"
            aria-label="Search investigations"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search by title, case reference, or description..."
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/70 pl-9 pr-4 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Filter by investigation status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="h-10 rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3.5 text-xs font-medium text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
          >
            <option value="ALL">All Statuses</option>
            <option value="ACTIVE">Active</option>
            <option value="IN_REVIEW">In Review</option>
            <option value="COMPLETED">Completed</option>
            <option value="ARCHIVED">Archived</option>
          </select>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-2xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}

      {loading ? (
        <LoadingState message="Loading permitted investigations..." rows={4} />
      ) : (
        <DataTable
          title="Case Directory"
          subtitle="Investigations authorized for your account"
          columns={columns}
          data={investigations}
          rowKey="id"
          emptyState={
            <EmptyState
              icon={FolderSearch}
              badge={search || statusFilter !== "ALL" ? "No Matches" : "Empty State"}
              title={
                search || statusFilter !== "ALL"
                  ? "No investigations match your filters"
                  : "No investigations available yet"
              }
              description={
                search || statusFilter !== "ALL"
                  ? "Adjust your search terms or status filter to view permitted cases."
                  : canCreate
                  ? "Create your first investigation with a documented authorized-use purpose."
                  : "You currently have no assigned cases. An administrator or case owner can grant you case access."
              }
              action={
                canCreate && !search && statusFilter === "ALL" ? (
                  <button
                    type="button"
                    onClick={() => setModalOpen(true)}
                    className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-[#F5F3F7] cursor-pointer"
                  >
                    <Plus className="h-4 w-4" />
                    <span>Create Investigation</span>
                  </button>
                ) : null
              }
            />
          }
        />
      )}

      <InvestigationFormModal
        open={modalOpen}
        mode="create"
        onClose={() => setModalOpen(false)}
        onSubmit={handleCreateCase}
      />
    </div>
  );
}
