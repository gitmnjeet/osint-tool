import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  User,
  Shield,
  LogOut,
  Mail,
  Calendar,
  Activity,
  Users,
  ScrollText,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { DataTable } from "../components/DataTable";
import { LoadingState } from "../components/LoadingState";
import { useAuth } from "../context/AuthContext";
import {
  listAuditLogs,
  listUsers,
  updateUserRole,
  updateUserStatus,
} from "../services/adminService";

function formatTimestamp(iso) {
  if (!iso) return "—";
  return new Date(iso).toLocaleString();
}

export function ProfilePage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const [users, setUsers] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [adminLoading, setAdminLoading] = useState(false);
  const [adminError, setAdminError] = useState("");

  const isAdmin = user?.role === "ADMIN";

  useEffect(() => {
    if (!isAdmin) return;
    let cancelled = false;
    const loadAdminData = async () => {
      setAdminLoading(true);
      setAdminError("");
      try {
        const [usersData, auditData] = await Promise.all([
          listUsers(),
          listAuditLogs(25),
        ]);
        if (!cancelled) {
          setUsers(usersData);
          setAuditLogs(auditData.items || []);
        }
      } catch (err) {
        if (!cancelled) {
          setAdminError(err.message || "Unable to load administration data.");
        }
      } finally {
        if (!cancelled) {
          setAdminLoading(false);
        }
      }
    };
    loadAdminData();
    return () => {
      cancelled = true;
    };
  }, [isAdmin]);

  const handleLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  const handleRoleChange = async (targetUserId, newRole) => {
    setAdminError("");
    try {
      const updated = await updateUserRole(targetUserId, newRole);
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
    } catch (err) {
      setAdminError(err.message || "Failed to update user role.");
    }
  };

  const handleStatusToggle = async (targetUser) => {
    setAdminError("");
    try {
      const updated = await updateUserStatus(targetUser.id, !targetUser.is_active);
      setUsers((prev) => prev.map((u) => (u.id === updated.id ? updated : u)));
    } catch (err) {
      setAdminError(err.message || "Failed to update account status.");
    }
  };

  const userColumns = [
    { key: "full_name", label: "Name" },
    {
      key: "email",
      label: "Email",
      render: (row) => <span className="text-xs text-[#96919F]">{row.email}</span>,
    },
    {
      key: "role",
      label: "Role",
      render: (row) => (
        <select
          aria-label={`Role for ${row.email}`}
          value={row.role}
          disabled={row.id === user.id}
          onChange={(e) => handleRoleChange(row.id, e.target.value)}
          className="h-9 rounded-lg border border-[#303039] bg-[#08070C] px-2.5 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none disabled:opacity-60"
        >
          <option value="ADMIN">ADMIN</option>
          <option value="INVESTIGATOR">INVESTIGATOR</option>
          <option value="VIEWER">VIEWER</option>
        </select>
      ),
    },
    {
      key: "is_active",
      label: "Status",
      render: (row) => (
        <button
          type="button"
          disabled={row.id === user.id}
          onClick={() => handleStatusToggle(row)}
          className={`rounded-full border px-2.5 py-1 text-xs font-medium cursor-pointer disabled:cursor-not-allowed disabled:opacity-60 ${
            row.is_active
              ? "border-[#22C55E]/40 bg-[#22C55E]/15 text-[#22C55E]"
              : "border-[#EC4899]/40 bg-[#EC4899]/15 text-[#EC4899]"
          }`}
        >
          {row.is_active ? "Active" : "Disabled"}
        </button>
      ),
    },
  ];

  const auditColumns = [
    {
      key: "action",
      label: "Action",
      render: (row) => (
        <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
          {row.action}
        </span>
      ),
    },
    {
      key: "actor",
      label: "Actor",
      render: (row) => (
        <span className="text-xs text-[#96919F]">
          {row.actor?.email || (row.user_id ? `User #${row.user_id}` : "Anonymous")}
        </span>
      ),
    },
    {
      key: "resource_type",
      label: "Resource",
      render: (row) => (
        <span className="text-xs text-[#F5F3F7]">
          {row.resource_type}
          {row.resource_id ? ` #${row.resource_id}` : ""}
        </span>
      ),
    },
    {
      key: "timestamp",
      label: "Timestamp",
      render: (row) => (
        <span className="text-xs text-[#96919F]">{formatTimestamp(row.timestamp)}</span>
      ),
    },
  ];

  const initials = (user?.full_name || "IN")
    .split(" ")
    .map((part) => part[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  return (
    <div className="space-y-6">
      <PageHeader
        title="User Profile"
        subtitle="Verified session details, assigned system role, and account metadata."
        badge={user?.role}
        actions={
          <button
            type="button"
            onClick={handleLogout}
            className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/12 px-4 py-2 text-sm font-medium text-[#F5F3F7] hover:bg-[#EC4899]/20 cursor-pointer"
          >
            <LogOut className="h-4 w-4 text-[#EC4899]" />
            <span>Sign Out</span>
          </button>
        }
      />

      <section className="ts-glass-card rounded-2xl p-6">
        <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-4">
            <div className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-br from-[#8B5CF6] to-[#EC4899] text-xl font-bold text-[#F5F3F7] shadow-[0_0_24px_-6px_rgba(139,92,246,0.65)]">
              {initials}
            </div>
            <div className="min-w-0">
              <h2 className="text-lg font-bold text-[#F5F3F7] truncate">
                {user?.full_name}
              </h2>
              <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-[#96919F]">
                <span className="inline-flex items-center gap-1">
                  <Mail className="h-3.5 w-3.5 text-[#A855F7]" />
                  {user?.email}
                </span>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-1 text-xs font-semibold text-[#C4B5FD]">
              <Shield className="h-3.5 w-3.5" />
              {user?.role}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#22C55E]/40 bg-[#22C55E]/15 px-3 py-1 text-xs font-medium text-[#22C55E]">
              <Activity className="h-3.5 w-3.5" />
              {user?.is_active ? "Active Session" : "Inactive"}
            </span>
          </div>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-4 border-t border-[#303039] pt-5 sm:grid-cols-3">
          <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
              <User className="h-3.5 w-3.5 text-[#A855F7]" />
              Account ID
            </div>
            <div className="mt-1 font-mono text-sm font-semibold text-[#F5F3F7]">
              USR-{String(user?.id || 0).padStart(4, "0")}
            </div>
          </div>

          <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
              <Calendar className="h-3.5 w-3.5 text-[#A855F7]" />
              Account Created
            </div>
            <div className="mt-1 text-xs text-[#F5F3F7]">
              {formatTimestamp(user?.created_at)}
            </div>
          </div>

          <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-3.5">
            <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
              <Calendar className="h-3.5 w-3.5 text-[#A855F7]" />
              Session Security
            </div>
            <div className="mt-1 text-xs text-[#F5F3F7]">
              HttpOnly JWT Cookie
            </div>
          </div>
        </div>
      </section>

      {isAdmin && (
        <div className="space-y-6">
          {adminError && (
            <div className="rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]">
              {adminError}
            </div>
          )}

          {adminLoading ? (
            <LoadingState message="Loading administration controls..." rows={3} />
          ) : (
            <>
              <DataTable
                title="User Role Management"
                subtitle="Administrator-only access control for registered accounts"
                badge={`${users.length} Users`}
                headerAction={<Users className="h-4 w-4 text-[#A855F7]" />}
                columns={userColumns}
                data={users}
                rowKey="id"
              />

              <DataTable
                title="Recent Security & Case Audit Logs"
                subtitle="Latest backend audit events across authentication and investigations"
                badge={`${auditLogs.length} Events`}
                headerAction={<ScrollText className="h-4 w-4 text-[#D946EF]" />}
                columns={auditColumns}
                data={auditLogs}
                rowKey="id"
              />
            </>
          )}
        </div>
      )}
    </div>
  );
}
