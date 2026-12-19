import { useEffect, useState } from "react";
import { X, UserPlus, Loader2, AlertCircle, Users } from "lucide-react";
import { listAvailableUsersForInvestigation } from "../services/investigationService";

export function AddMemberModal({
  open,
  investigationId,
  onClose,
  onAssign,
}) {
  const [availableUsers, setAvailableUsers] = useState([]);
  const [loadingUsers, setLoadingUsers] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [selectedUserId, setSelectedUserId] = useState("");
  const [permission, setPermission] = useState("VIEWER");
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");

  useEffect(() => {
    if (!open || !investigationId) return;
    let cancelled = false;

    const load = async () => {
      setLoadingUsers(true);
      setLoadError("");
      setSubmitError("");
      setSelectedUserId("");
      setPermission("VIEWER");

      try {
        const users = await listAvailableUsersForInvestigation(investigationId);
        if (!cancelled) {
          setAvailableUsers(users || []);
          if (users?.length > 0) {
            setSelectedUserId(String(users[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) {
          setLoadError(err.message || "Unable to load available users.");
        }
      } finally {
        if (!cancelled) {
          setLoadingUsers(false);
        }
      }
    };

    load();
    return () => {
      cancelled = true;
    };
  }, [open, investigationId]);

  if (!open) return null;

  const selectedUser = availableUsers.find(
    (u) => String(u.id) === String(selectedUserId)
  );
  const isViewerAccount = selectedUser?.role === "VIEWER";

  const handleUserChange = (newId) => {
    setSelectedUserId(newId);
    const matched = availableUsers.find((u) => String(u.id) === String(newId));
    if (matched?.role === "VIEWER") {
      setPermission("VIEWER");
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitError("");

    if (!selectedUserId) {
      setSubmitError("Please select a user to assign.");
      return;
    }

    setSubmitting(true);
    try {
      await onAssign({
        user_id: Number(selectedUserId),
        permission: isViewerAccount ? "VIEWER" : permission,
      });
      onClose();
    } catch (err) {
      setSubmitError(err.message || "Unable to assign member.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="add-member-modal-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
        onClick={onClose}
      />

      <div className="ts-glass-card relative z-10 w-full max-w-md rounded-2xl p-6 shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] pb-4">
          <div>
            <span className="rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2.5 py-0.5 text-[11px] font-medium text-[#C4B5FD]">
              Case Access Control
            </span>
            <h2
              id="add-member-modal-title"
              className="mt-2 text-lg font-bold text-[#F5F3F7]"
            >
              Add Investigation Member
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close add member modal"
            className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="mt-5">
          {loadingUsers ? (
            <div className="flex items-center justify-center gap-2.5 py-8 text-xs text-[#96919F]">
              <Loader2 className="h-4 w-4 animate-spin text-[#8B5CF6]" />
              <span>Loading available users...</span>
            </div>
          ) : loadError ? (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-3.5 py-3 text-xs text-[#F5F3F7]"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
              <span>{loadError}</span>
            </div>
          ) : availableUsers.length === 0 ? (
            <div className="rounded-xl border border-dashed border-[#303039] bg-[#241D2B]/40 px-4 py-8 text-center">
              <Users className="mx-auto h-7 w-7 text-[#96919F]" />
              <p className="mt-2 text-sm font-medium text-[#F5F3F7]">
                No unassigned users available
              </p>
              <p className="mt-1 text-xs text-[#96919F]">
                All active workspace accounts already have access to this case.
              </p>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="space-y-4">
              {submitError && (
                <div
                  role="alert"
                  className="flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-3.5 py-3 text-xs text-[#F5F3F7]"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
                  <span>{submitError}</span>
                </div>
              )}

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-[#96919F]">
                  Select User
                </span>
                <select
                  aria-label="Select user to assign"
                  value={selectedUserId}
                  onChange={(e) => handleUserChange(e.target.value)}
                  className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3 text-sm text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
                >
                  {availableUsers.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.full_name} ({u.email}) — {u.role}
                    </option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1.5">
                <span className="text-xs font-medium text-[#96919F]">
                  Case Permission
                </span>
                <select
                  aria-label="Select case permission"
                  value={isViewerAccount ? "VIEWER" : permission}
                  disabled={isViewerAccount}
                  onChange={(e) => setPermission(e.target.value)}
                  className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3 text-sm text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none disabled:opacity-65"
                >
                  <option value="VIEWER">VIEWER (Read-only)</option>
                  <option value="EDITOR">EDITOR (Can update case)</option>
                </select>
                {isViewerAccount && (
                  <p className="text-[11px] text-[#96919F]">
                    System VIEWER accounts can only receive VIEWER case access.
                  </p>
                )}
              </label>

              <div className="flex justify-end gap-2.5 border-t border-[#303039] pt-4">
                <button
                  type="button"
                  onClick={onClose}
                  className="min-h-[40px] rounded-xl border border-[#303039] bg-[#241D2B] px-4 py-2 text-xs font-medium text-[#F5F3F7] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className="ts-btn-primary inline-flex min-h-[40px] items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold text-[#F5F3F7] disabled:opacity-60 cursor-pointer"
                >
                  {submitting ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <UserPlus className="h-3.5 w-3.5" />
                  )}
                  <span>Assign Member</span>
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
