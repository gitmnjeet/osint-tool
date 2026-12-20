import { Link, useLocation } from "react-router-dom";
import {
  LayoutDashboard,
  Waypoints,
  FolderSearch,
  ScanSearch,
  Radar,
  GitCompare,
  Share2,
  Network,
  Clock,
  Database,
  Award,
  FileText,
  Sparkles,
  Smartphone,
  Settings,
  ChevronLeft,
  ChevronRight,
  X,
  Shield,
} from "lucide-react";

export const NAV_GROUPS = [
  {
    id: "main-workspace",
    label: "MAIN WORKSPACE",
    displayLabel: "Main Workspace",
    items: [
      { label: "Overview", path: "/", icon: LayoutDashboard },
      { label: "Investigations", path: "/investigations", icon: FolderSearch },
      { label: "Case review", path: "/review", icon: Waypoints },
      { label: "Identifier Analyzer", path: "/analyzer", icon: ScanSearch },
      { label: "OSINT Lookup", path: "/osint", icon: Radar },
      {
        label: "Correlation & Intelligence",
        path: "/correlations",
        icon: GitCompare,
      },
      { label: "Investigation Graph", path: "/graph", icon: Share2 },
      {
        label: "Cross-Case Intelligence",
        path: "/cross-case",
        icon: Network,
      },
      {
        label: "Investigation Timeline",
        path: "/timeline",
        icon: Clock,
      },
    ],
  },
  {
    id: "evidence-reporting",
    label: "EVIDENCE & REPORTING",
    displayLabel: "Evidence & Reporting",
    items: [
      { label: "Evidence Ledger", path: "/evidence", icon: Database },
      {
        label: "Investigation Quality",
        path: "/quality",
        icon: Award,
      },
      { label: "Reports", path: "/reports", icon: FileText },
      { label: "AI Copilot", path: "/copilot", icon: Sparkles },
    ],
  },
  {
    id: "tools-account",
    label: "TOOLS & ACCOUNT",
    displayLabel: "Tools & Account",
    items: [
      { label: "APK & File Analysis", path: "/apk-analysis", icon: Smartphone },
      { label: "Settings", path: "/settings", icon: Settings },
    ],
  },
];

export const NAV_ITEMS = NAV_GROUPS.flatMap((group) =>
  group.items.map((item) => ({
    ...item,
    groupId: group.id,
    groupLabel: group.displayLabel,
  }))
);

const caseTools = new Set(["/review","/analyzer","/osint","/correlations","/graph","/timeline","/quality","/evidence","/reports","/apk-analysis","/copilot"]);

export function casePath(path, { pathname, search }) {
  const id = pathname.match(/^\/investigations\/(\d+)(?:\/|$)/)?.[1] || new URLSearchParams(search).get("investigationId");
  return caseTools.has(path) && /^[1-9]\d*$/.test(id) ? path+"?investigationId="+id : path;
}

export function isNavItemActive(path, pathname) {
  if (path === "/") {
    return pathname === "/";
  }
  if (path === "/investigations") {
    return (
      pathname === "/investigations" ||
      (pathname.startsWith("/investigations/") && !pathname.includes("/reports/"))
    );
  }
  if (path === "/reports") {
    return (
      pathname === "/reports" ||
      (pathname.startsWith("/investigations/") && pathname.includes("/reports/"))
    );
  }
  return pathname === path || pathname.startsWith(`${path}/`);
}

function BrandHeader({ collapsed }) {
  return (
    <div className="flex items-center gap-3 min-w-0">
      <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#8B5CF6]/45 bg-gradient-to-br from-[#8B5CF6]/25 via-[#A855F7]/20 to-[#EC4899]/20 text-[#F5F3F7] shadow-[0_0_18px_-4px_rgba(139,92,246,0.55)]">
        <Shield className="h-5 w-5 text-[#A855F7]" />
      </div>
      {!collapsed && (
        <div className="min-w-0">
          <div className="text-base font-bold tracking-tight text-[#F5F3F7] truncate">
            TraceSutra
          </div>
          <div className="text-[11px] font-medium text-[#96919F] truncate">
            Investigator OSINT
          </div>
        </div>
      )}
    </div>
  );
}

export function Sidebar({
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
}) {
  const location = useLocation();
  const { pathname } = location;

  const renderNavLinks = (isCollapsed = false, onItemClick) => (
    <nav
      className="flex-1 overflow-y-auto px-3 py-4 space-y-5"
      aria-label="Main navigation"
    >
      {NAV_GROUPS.map((group) => (
        <div key={group.id} className="space-y-1">
          {!isCollapsed ? (
            <div className="px-3 pb-1 text-[10px] font-semibold uppercase tracking-wider text-[#96919F]/85">
              {group.label}
            </div>
          ) : (
            <div className="mx-2 my-1 border-t border-[#303039]/80" />
          )}

          {group.items.map(({ label, path, icon: Icon, isNew }) => {
            const active = isNavItemActive(path, pathname);
            return (
              <Link
                key={path}
                to={casePath(path,location)}
                onClick={onItemClick}
                aria-label={label}
                title={label}
                aria-current={active ? "page" : undefined}
                className={`group flex items-center gap-3 rounded-xl border px-3 py-2 min-h-[42px] text-[13px] font-medium transition-all duration-150 ${
                  isCollapsed ? "justify-center px-2" : ""
                } ${
                  active
                    ? "ts-nav-active text-[#F5F3F7]"
                    : "border-transparent text-[#96919F] hover:border-[#303039] hover:bg-[#241D2B]/60 hover:text-[#F5F3F7]"
                }`}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 transition-colors ${
                    active
                      ? "text-[#A855F7]"
                      : "text-[#96919F] group-hover:text-[#F5F3F7]"
                  }`}
                />
                {!isCollapsed && (
                  <span className="flex flex-1 items-center justify-between gap-2 min-w-0">
                    <span className="truncate">{label}</span>
                    {isNew && (
                      <span className="shrink-0 rounded-full border border-[#D946EF]/45 bg-[#D946EF]/15 px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-wider text-[#F5D0FE]">
                        NEW
                      </span>
                    )}
                  </span>
                )}
              </Link>
            );
          })}
        </div>
      ))}
    </nav>
  );

  return (
    <>
      {/* Desktop collapsible sidebar */}
      <aside
        className={`hidden lg:flex lg:flex-col lg:shrink-0 lg:sticky lg:top-0 lg:h-screen border-r border-[#303039] bg-[#17151B]/85 backdrop-blur-md transition-all duration-200 ${
          collapsed ? "lg:w-20" : "lg:w-[268px]"
        }`}
      >
        <div
          className={`flex h-16 shrink-0 items-center border-b border-[#303039] px-4 ${
            collapsed ? "justify-center" : "justify-between"
          }`}
        >
          <BrandHeader collapsed={collapsed} />
          {!collapsed && (
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label="Collapse sidebar"
              className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B]/70 text-[#96919F] transition-colors hover:border-[#8B5CF6]/50 hover:text-[#F5F3F7] cursor-pointer"
            >
              <ChevronLeft className="h-4 w-4" />
            </button>
          )}
        </div>

        {collapsed && (
          <div className="flex shrink-0 justify-center pt-3">
            <button
              type="button"
              onClick={onToggleCollapse}
              aria-label="Expand sidebar"
              className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B]/70 text-[#96919F] transition-colors hover:border-[#8B5CF6]/50 hover:text-[#F5F3F7] cursor-pointer"
            >
              <ChevronRight className="h-4 w-4" />
            </button>
          </div>
        )}

        {renderNavLinks(collapsed)}

        <div className="shrink-0 border-t border-[#303039] p-3">
          <div
            className={`rounded-xl border border-[#303039] bg-[#241D2B]/55 px-3 py-2.5 ${
              collapsed ? "text-center" : ""
            }`}
          >
            <div className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
              {collapsed ? "TS" : "TraceSutra Web"}
            </div>
            {!collapsed && (
              <a className="mt-0.5 text-xs text-violet-200 hover:underline" href="/TraceSutra-Demo.html" target="_blank" rel="noreferrer">
                Open the offline demo ↗
              </a>
            )}
          </div>
        </div>
      </aside>

      {/* Mobile navigation drawer */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-50 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-[#08070C]/80 backdrop-blur-sm"
            onClick={onCloseMobile}
          />

          <aside className="relative z-10 flex w-[288px] max-w-[85vw] flex-col border-r border-[#303039] bg-[#17151B] shadow-2xl">
            <div className="flex h-16 shrink-0 items-center justify-between border-b border-[#303039] px-4">
              <BrandHeader collapsed={false} />
              <button
                type="button"
                onClick={onCloseMobile}
                aria-label="Close navigation menu"
                className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            {renderNavLinks(false, onCloseMobile)}

            <div className="shrink-0 border-t border-[#303039] p-4">
              <div className="rounded-xl border border-[#303039] bg-[#241D2B]/55 px-3 py-2.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
                  TraceSutra Web
                </div>
                <a className="mt-0.5 text-xs text-violet-200 hover:underline" href="/TraceSutra-Demo.html" target="_blank" rel="noreferrer">Open the offline demo ↗</a>
              </div>
            </div>
          </aside>
        </div>
      )}
    </>
  );
}
