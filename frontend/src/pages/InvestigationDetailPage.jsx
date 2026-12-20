import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Edit3,
  Archive,
  User as UserIcon,
  Calendar,
  Shield,
  Users,
  UserPlus,
  Trash2,
  AlertCircle,
  CheckCircle2,
  Loader2,
  ScanSearch,
  Radar,
  FileText,
  Sparkles,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { LoadingState } from "../components/LoadingState";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { InvestigationFormModal } from "../components/InvestigationFormModal";
import { AddMemberModal } from "../components/AddMemberModal";
import { InvestigationCopilot } from "./InvestigationCopilot";
import { useAuth } from "../context/AuthContext";
import {
  addInvestigationMember,
  archiveInvestigation,
  getInvestigation,
  removeInvestigationMember,
  updateInvestigation,
} from "../services/investigationService";
import {
  listInvestigationIdentifiers,
  removeInvestigationIdentifier,
} from "../services/identifierService";

function formatTimestamp(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleString();
}

export function InvestigationDetailPage() {
  const { id } = useParams();
  const { user } = useAuth();
  const navigate = useNavigate();

  const [investigation, setInvestigation] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [editOpen, setEditOpen] = useState(false);
  const [addMemberOpen, setAddMemberOpen] = useState(false);
  const [memberActionUserId, setMemberActionUserId] = useState(null);
  const [archiveConfirmOpen, setArchiveConfirmOpen] = useState(false);
  const [archiving, setArchiving] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [caseIdentifiers, setCaseIdentifiers] = useState([]);

  const loadDetail = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      const [data, identifiersRes] = await Promise.all([
        getInvestigation(id),
        listInvestigationIdentifiers(id),
      ]);
      setInvestigation(data);
      setCaseIdentifiers(identifiersRes.items || []);
    } catch (err) {
      setError(err.message || "Unable to load investigation details.");
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  const myMembership = investigation?.members?.find((m) => m.user_id === user?.id);
  const isAdmin = user?.role === "ADMIN";
  const isOwner =
    investigation?.created_by === user?.id || myMembership?.permission === "OWNER";
  const canManageMembers = user?.role !== "VIEWER" && (isAdmin || isOwner);
  const canEdit =
    user?.role !== "VIEWER" &&
    (isAdmin || isOwner || myMembership?.permission === "EDITOR");
  const canArchive =
    user?.role !== "VIEWER" &&
    (isAdmin || isOwner) &&
    investigation?.status !== "ARCHIVED";

  const handleUpdate = async (payload) => {
    setError("");
    const updated = await updateInvestigation(id, payload);
    setInvestigation(updated);
    setFeedback("Investigation details updated.");
  };

  const handleArchive = async () => {
    setArchiving(true);
    setError("");
    setFeedback("");
    try {
      const updated = await archiveInvestigation(id);
      setInvestigation(updated);
      setArchiveConfirmOpen(false);
      setFeedback("Investigation archived.");
    } catch (err) {
      setError(err.message || "Unable to archive investigation.");
    } finally {
      setArchiving(false);
    }
  };

  const handleAssignMember = async (payload) => {
    setError("");
    setFeedback("");
    const updated = await addInvestigationMember(id, payload);
    setInvestigation(updated);
    setFeedback("Case member assigned successfully.");
  };

  const handleUpdateMemberPermission = async (memberUserId, newPermission) => {
    setMemberActionUserId(memberUserId);
    setError("");
    setFeedback("");
    try {
      const updated = await addInvestigationMember(id, {
        user_id: memberUserId,
        permission: newPermission,
      });
      setInvestigation(updated);
      setFeedback("Member permission updated.");
    } catch (err) {
      setError(err.message || "Unable to update member permission.");
    } finally {
      setMemberActionUserId(null);
    }
  };

  const handleRemoveMember = async (memberUserId) => {
    setMemberActionUserId(memberUserId);
    setError("");
    setFeedback("");
    try {
      const updated = await removeInvestigationMember(id, memberUserId);
      setInvestigation(updated);
      setFeedback("Member removed from investigation.");
    } catch (err) {
      setError(err.message || "Unable to remove member.");
    } finally {
      setMemberActionUserId(null);
    }
  };

  const handleRemoveIdentifier = async (identifierId) => {
    setError("");
    setFeedback("");
    try {
      await removeInvestigationIdentifier(id, identifierId);
      setCaseIdentifiers((prev) => prev.filter((item) => item.id !== identifierId));
      setFeedback("Identifier removed from investigation.");
    } catch (err) {
      setError(err.message || "Unable to remove identifier.");
    }
  };

  if (loading) {
    return <LoadingState message="Loading investigation details..." rows={4} />;
  }

  if (error && !investigation) {
    return (
      <div className="space-y-4">
        <Link
          to="/investigations"
          className="inline-flex items-center gap-2 text-xs font-medium text-[#A855F7] hover:text-[#D946EF]"
        >
          <ArrowLeft className="h-4 w-4" />
          <span>Back to Investigations</span>
        </Link>

        <div className="ts-glass-card rounded-2xl p-6 text-center space-y-3">
          <AlertCircle className="mx-auto h-8 w-8 text-[#EC4899]" />
          <h2 className="text-lg font-semibold text-[#F5F3F7]">
            Unable to Access Case
          </h2>
          <p className="text-sm text-[#96919F]">{error}</p>
          <button
            type="button"
            onClick={() => navigate("/investigations")}
            className="mt-2 rounded-xl border border-[#303039] bg-[#241D2B] px-4 py-2 text-xs font-medium text-[#F5F3F7] cursor-pointer"
          >
            Return to Investigations
          </button>
        </div>
      </div>
    );
  }

  const members = investigation.members || [];

  return (
    <div className="space-y-6">
      <div>
        <Link
          to="/investigations"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#A855F7] hover:text-[#D946EF]"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          <span>Back to Investigations</span>
        </Link>
      </div>

      <PageHeader
        title={investigation.case_title}
        subtitle={`Case Reference: ${investigation.case_reference}`}
        badge={investigation.status}
        actions={
          <div className="flex flex-wrap items-center gap-2.5">
            <Link to={`/review?investigationId=${investigation.id}`} className="ts-btn-primary inline-flex min-h-10 items-center gap-2 rounded-xl px-4 text-sm font-semibold">
              Case review
            </Link>
            <Link
              to={`/reports?investigationId=${investigation.id}`}
              className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-[#303039] bg-[#17151B] px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]"
            >
              <FileText className="h-3.5 w-3.5 text-[#A855F7]" />
              <span>Reports</span>
            </Link>
            {canEdit && (
              <button
                type="button"
                onClick={() => setEditOpen(true)}
                className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-4 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25 cursor-pointer"
              >
                <Edit3 className="h-3.5 w-3.5 text-[#A855F7]" />
                <span>Edit Case</span>
              </button>
            )}
            {canArchive && (
              <button
                type="button"
                onClick={() => setArchiveConfirmOpen(true)}
                className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/12 px-4 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#EC4899]/20 cursor-pointer"
              >
                <Archive className="h-3.5 w-3.5 text-[#EC4899]" />
                <span>Archive Case</span>
              </button>
            )}
          </div>
        }
      />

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
          className="flex items-center gap-2 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
        >
          <AlertCircle className="h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}

      {/* Metadata Strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="ts-glass-card rounded-2xl p-4">
          <div className="text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
            Status
          </div>
          <div className="mt-2">
            <StatusBadge status={investigation.status} />
          </div>
        </div>

        <div className="ts-glass-card rounded-2xl p-4">
          <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
            <UserIcon className="h-3.5 w-3.5 text-[#A855F7]" />
            Case Creator
          </div>
          <div className="mt-1.5 text-sm font-semibold text-[#F5F3F7]">
            {investigation.creator?.full_name}
          </div>
          <div className="text-xs text-[#96919F] truncate">
            {investigation.creator?.email}
          </div>
        </div>

        <div className="ts-glass-card rounded-2xl p-4">
          <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
            <Calendar className="h-3.5 w-3.5 text-[#A855F7]" />
            Created At
          </div>
          <div className="mt-1.5 text-xs text-[#F5F3F7]">
            {formatTimestamp(investigation.created_at)}
          </div>
        </div>

        <div className="ts-glass-card rounded-2xl p-4">
          <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
            <Calendar className="h-3.5 w-3.5 text-[#D946EF]" />
            Last Updated
          </div>
          <div className="mt-1.5 text-xs text-[#F5F3F7]">
            {formatTimestamp(investigation.updated_at)}
          </div>
        </div>
      </div>

      {/* Case Purpose & Description + Members */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="ts-glass-card rounded-2xl p-6 space-y-5 lg:col-span-2">
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wider text-[#A855F7]">
              <Shield className="h-4 w-4" />
              Authorized-Use Purpose
            </div>
            <p className="mt-2 rounded-xl border border-[#303039] bg-[#241D2B]/45 p-4 text-sm leading-relaxed text-[#F5F3F7]">
              {investigation.investigation_purpose}
            </p>
          </div>

          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-[#96919F]">
              Case Description
            </h3>
            <p className="mt-2 whitespace-pre-wrap text-sm leading-relaxed text-[#F5F3F7]">
              {investigation.case_description}
            </p>
          </div>
        </div>

        {/* Permitted Members */}
        <div className="ts-glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Users className="h-4 w-4 text-[#A855F7]" />
              <h3 className="text-sm font-semibold text-[#F5F3F7]">
                Case Access ({members.length})
              </h3>
            </div>
            {canManageMembers && (
              <button
                type="button"
                onClick={() => setAddMemberOpen(true)}
                className="inline-flex min-h-[34px] items-center gap-1.5 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-1.5 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25 cursor-pointer"
              >
                <UserPlus className="h-3.5 w-3.5 text-[#A855F7]" />
                <span>Add Member</span>
              </button>
            )}
          </div>

          {members.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[#303039] bg-[#241D2B]/35 p-4 text-center text-xs text-[#96919F]">
              No members assigned to this case.
            </div>
          ) : (
            <div className="space-y-2.5">
              {members.map((member) => {
                const isCreator = member.user_id === investigation.created_by;
                const isBusy = memberActionUserId === member.user_id;
                const targetIsViewerAccount = member.user?.role === "VIEWER";

                return (
                  <div
                    key={member.id}
                    className="flex flex-col gap-2 rounded-xl border border-[#303039] bg-[#241D2B]/45 px-3 py-2.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-[#F5F3F7] truncate">
                          {member.user?.full_name}
                        </div>
                        <div className="text-[11px] text-[#96919F] truncate">
                          {member.user?.email}
                        </div>
                      </div>

                      {!canManageMembers || isCreator ? (
                        <span className="shrink-0 rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2.5 py-0.5 text-[10px] font-semibold text-[#C4B5FD]">
                          {member.permission}
                        </span>
                      ) : (
                        <div className="flex items-center gap-1.5 shrink-0">
                          <select
                            aria-label={`Permission for ${member.user?.email}`}
                            value={member.permission}
                            disabled={isBusy || targetIsViewerAccount}
                            onChange={(e) =>
                              handleUpdateMemberPermission(member.user_id, e.target.value)
                            }
                            className="h-7 rounded-lg border border-[#303039] bg-[#08070C] px-2 text-[11px] font-medium text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none disabled:opacity-60"
                          >
                            <option value="VIEWER">VIEWER</option>
                            <option value="EDITOR">EDITOR</option>
                          </select>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleRemoveMember(member.user_id)}
                            aria-label={`Remove ${member.user?.full_name}`}
                            title="Remove member"
                            className="flex h-7 w-7 items-center justify-center rounded-lg border border-[#EC4899]/35 bg-[#EC4899]/10 text-[#EC4899] hover:bg-[#EC4899]/20 disabled:opacity-50 cursor-pointer"
                          >
                            {isBusy ? (
                              <Loader2 className="h-3.5 w-3.5 animate-spin" />
                            ) : (
                              <Trash2 className="h-3.5 w-3.5" />
                            )}
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Associated Identifiers */}
      <DataTable
        title="Associated Identifiers"
        subtitle="Validated and normalized indicators linked to this case"
        badge={`${caseIdentifiers.length} Linked`}
        headerAction={
          <div className="flex flex-wrap items-center gap-2">
            <Link
              to={`/analyzer?investigationId=${investigation.id}`}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-1.5 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25"
            >
              <ScanSearch className="h-3.5 w-3.5 text-[#A855F7]" />
              <span>Analyze Identifiers</span>
            </Link>
            <Link
              to={`/osint?investigationId=${investigation.id}`}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[#D946EF]/40 bg-[#D946EF]/15 px-3 py-1.5 text-xs font-semibold text-[#F5F3F7] hover:bg-[#D946EF]/25"
            >
              <Radar className="h-3.5 w-3.5 text-[#D946EF]" />
              <span>OSINT Lookup</span>
            </Link>
          </div>
        }
        columns={[
          {
            key: "identifier_type",
            label: "Type",
            render: (row) => (
              <span className="rounded-lg border border-[#8B5CF6]/35 bg-[#8B5CF6]/12 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#C4B5FD]">
                {row.identifier_type}
              </span>
            ),
          },
          {
            key: "normalized_value",
            label: "Normalized Value",
            render: (row) => (
              <span className="font-mono text-xs text-[#F5F3F7]">
                {row.normalized_value}
              </span>
            ),
          },
          {
            key: "classification",
            label: "Classification",
            render: (row) => (
              <span className="text-xs text-[#96919F]">{row.classification}</span>
            ),
          },
          {
            key: "validation_status",
            label: "Validation",
            render: (row) => (
              <span className="font-mono text-xs text-[#22C55E]">
                {row.validation_status}
              </span>
            ),
          },
          {
            key: "action",
            label: "Action",
            render: (row) =>
              canEdit ? (
                <button
                  type="button"
                  onClick={() => handleRemoveIdentifier(row.id)}
                  className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#EC4899]/35 bg-[#EC4899]/10 text-[#EC4899] hover:bg-[#EC4899]/20 cursor-pointer"
                  aria-label="Remove identifier"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                </button>
              ) : (
                <span className="text-xs text-[#96919F]">Read-only</span>
              ),
          },
        ]}
        data={caseIdentifiers}
        rowKey="id"
        emptyState={
          <EmptyState
            icon={ScanSearch}
            badge="No Identifiers"
            title="No validated identifiers linked yet"
            description="Open the Identifier Analyzer to detect, validate, normalize, and associate target indicators with this investigation."
            action={
              <Link
                to={`/analyzer?investigationId=${investigation.id}`}
                className="ts-btn-primary inline-flex min-h-[38px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-[#F5F3F7]"
              >
                <ScanSearch className="h-3.5 w-3.5" />
                <span>Open Identifier Analyzer</span>
              </Link>
            }
          />
        }
      />

      <InvestigationFormModal
        open={editOpen}
        mode="edit"
        initialData={investigation}
        onClose={() => setEditOpen(false)}
        onSubmit={handleUpdate}
      />

      <AddMemberModal
        open={addMemberOpen}
        investigationId={investigation.id}
        onClose={() => setAddMemberOpen(false)}
        onAssign={handleAssignMember}
      />

      {/* Explainable AI Copilot Panel Inside Investigation Workspace */}
      <div className="space-y-3 pt-2">
        <div className="flex items-center gap-2 text-sm font-bold text-[#F5F3F7]">
          <Sparkles className="h-4 w-4 text-[#D946EF]" />
          <span>Explainable AI Copilot</span>
        </div>
        <InvestigationCopilot embeddedInvestigationId={investigation.id} />
      </div>

      {archiveConfirmOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
        >
          <div
            className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
            onClick={() => setArchiveConfirmOpen(false)}
          />
          <div className="ts-glass-card relative z-10 w-full max-w-md rounded-2xl p-6 shadow-2xl">
            <h3 className="text-lg font-bold text-[#F5F3F7]">
              Archive Investigation?
            </h3>
            <p className="mt-2 text-sm text-[#96919F]">
              Archiving preserves the case record and audit history while marking{" "}
              <span className="font-mono text-[#F5F3F7]">
                {investigation.case_reference}
              </span>{" "}
              as <strong className="text-[#F5F3F7]">ARCHIVED</strong>.
            </p>
            <div className="mt-6 flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setArchiveConfirmOpen(false)}
                className="min-h-[40px] rounded-xl border border-[#303039] bg-[#241D2B] px-4 py-2 text-xs font-medium text-[#F5F3F7] cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={archiving}
                onClick={handleArchive}
                className="inline-flex min-h-[40px] items-center gap-2 rounded-xl border border-[#EC4899]/50 bg-[#EC4899]/20 px-4 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#EC4899]/30 disabled:opacity-60 cursor-pointer"
              >
                {archiving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
                <span>Confirm Archive</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
