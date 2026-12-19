import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Menu,
  Search,
  Bell,
  ChevronDown,
  User,
  Settings,
  ShieldAlert,
  LogOut,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

export function TopNavbar({ pageTitle, breadcrumbs = [], onOpenMobileMenu }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const toggleNotifications = () => {
    setNotificationsOpen((prev) => !prev);
    setProfileOpen(false);
  };

  const toggleProfile = () => {
    setProfileOpen((prev) => !prev);
    setNotificationsOpen(false);
  };

  const handleLogout = async () => {
    setProfileOpen(false);
    await logout();
    navigate("/login", { replace: true });
  };

  const initials = (user?.full_name || "IN")
    .split(" ")
    .map((part) => part[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();

  return (
    <header className="sticky top-0 z-30 flex h-16 shrink-0 items-center justify-between gap-3 border-b border-[#303039] bg-[#08070C]/85 px-4 backdrop-blur-md sm:px-6">
      {/* Left: Mobile menu button + breadcrumb/title */}
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#303039] bg-[#17151B] text-[#F5F3F7] hover:border-[#8B5CF6]/50 lg:hidden cursor-pointer"
        >
          <Menu className="h-5 w-5" />
        </button>

        <div className="min-w-0">
          <nav
            aria-label="Breadcrumb"
            className="flex items-center gap-1.5 text-[11px] font-medium text-[#96919F] overflow-hidden"
          >
            {(breadcrumbs.length > 0 ? breadcrumbs : ["TraceSutra", pageTitle]).map(
              (crumb, idx, arr) => {
                const isLast = idx === arr.length - 1;
                return (
                  <span key={`${crumb}-${idx}`} className="flex items-center gap-1.5 min-w-0">
                    {idx > 0 && <span className="shrink-0">/</span>}
                    <span
                      className={
                        isLast
                          ? "text-[#A855F7] truncate"
                          : "hidden sm:inline truncate"
                      }
                    >
                      {crumb}
                    </span>
                  </span>
                );
              }
            )}
          </nav>
          <h2 className="text-sm font-semibold text-[#F5F3F7] truncate sm:text-base">
            {pageTitle}
          </h2>
        </div>
      </div>

      {/* Right: Global search + notifications + user profile */}
      <div className="flex items-center gap-2.5 sm:gap-3">
        <div className="relative hidden md:block w-64 lg:w-80">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
          <input
            type="search"
            readOnly
            aria-label="Global search preview"
            placeholder="Search cases, indicators... (UI)"
            className="h-10 w-full rounded-xl border border-[#303039] bg-[#17151B] pl-9 pr-14 text-xs text-[#F5F3F7] placeholder-[#96919F] focus:border-[#8B5CF6] focus:outline-none"
          />
          <span className="pointer-events-none absolute right-2.5 top-1/2 -translate-y-1/2 rounded border border-[#303039] bg-[#241D2B] px-1.5 py-0.5 text-[10px] font-mono text-[#96919F]">
            Ctrl K
          </span>
        </div>

        {/* Visual-only Notifications */}
        <div className="relative">
          <button
            type="button"
            onClick={toggleNotifications}
            aria-label="Notifications"
            aria-expanded={notificationsOpen}
            className="relative flex h-10 w-10 items-center justify-center rounded-xl border border-[#303039] bg-[#17151B] text-[#96919F] transition-colors hover:border-[#8B5CF6]/50 hover:text-[#F5F3F7] cursor-pointer"
          >
            <Bell className="h-4 w-4" />
            <span className="absolute right-2.5 top-2.5 h-2 w-2 rounded-full bg-[#EC4899]" />
          </button>

          {notificationsOpen && (
            <div className="ts-glass-card absolute right-0 mt-2 w-72 rounded-2xl p-4 shadow-2xl">
              <div className="flex items-center justify-between border-b border-[#303039] pb-2.5">
                <span className="text-xs font-semibold text-[#F5F3F7]">
                  Notifications
                </span>
                <span className="rounded bg-[#241D2B] px-1.5 py-0.5 text-[10px] text-[#96919F]">
                  UI Preview
                </span>
              </div>
              <div className="mt-3 flex items-start gap-2.5 text-xs text-[#96919F]">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
                <p className="leading-relaxed">
                  Real-time OSINT alert notifications will connect in upcoming
                  phases.
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Authenticated User Profile Dropdown */}
        <div className="relative">
          <button
            type="button"
            onClick={toggleProfile}
            aria-label="User profile menu"
            aria-expanded={profileOpen}
            className="flex h-10 items-center gap-2 rounded-xl border border-[#303039] bg-[#17151B] px-2.5 text-left transition-colors hover:border-[#8B5CF6]/50 cursor-pointer"
          >
            <div className="flex h-7 w-7 items-center justify-center rounded-lg bg-gradient-to-br from-[#8B5CF6] to-[#EC4899] text-xs font-bold text-[#F5F3F7]">
              {initials}
            </div>
            <div className="hidden sm:block leading-tight max-w-[130px]">
              <div className="text-xs font-medium text-[#F5F3F7] truncate">
                {user?.full_name || "Investigator"}
              </div>
              <div className="text-[10px] text-[#A855F7] font-semibold">
                {user?.role || "INVESTIGATOR"}
              </div>
            </div>
            <ChevronDown className="h-3.5 w-3.5 text-[#96919F]" />
          </button>

          {profileOpen && (
            <div className="ts-glass-card absolute right-0 mt-2 w-60 rounded-2xl p-2 shadow-2xl">
              <div className="border-b border-[#303039] px-3 py-2">
                <p className="text-xs font-semibold text-[#F5F3F7] truncate">
                  {user?.full_name}
                </p>
                <p className="text-[11px] text-[#96919F] truncate">
                  {user?.email}
                </p>
              </div>
              <div className="mt-1 space-y-1">
                <Link
                  to="/profile"
                  onClick={() => setProfileOpen(false)}
                  className="flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium text-[#F5F3F7] hover:bg-[#241D2B]"
                >
                  <User className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>User Profile</span>
                </Link>
                <Link
                  to="/settings"
                  onClick={() => setProfileOpen(false)}
                  className="flex items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium text-[#F5F3F7] hover:bg-[#241D2B]"
                >
                  <Settings className="h-3.5 w-3.5 text-[#A855F7]" />
                  <span>Workspace Settings</span>
                </Link>
                <button
                  type="button"
                  onClick={handleLogout}
                  className="flex w-full items-center gap-2 rounded-xl px-3 py-2 text-xs font-medium text-[#EC4899] hover:bg-[#EC4899]/10 cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  <span>Sign Out</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
