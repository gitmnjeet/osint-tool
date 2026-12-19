import { useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { Sidebar, NAV_ITEMS } from "../components/Sidebar";
import { TopNavbar } from "../components/TopNavbar";

function resolveRouteHeader(pathname) {
  if (pathname === "/profile") {
    return {
      pageTitle: "User Profile",
      breadcrumbs: ["TraceSutra", "Tools & Account", "User Profile"],
    };
  }
  if (/^\/investigations\/[^/]+\/reports\/[^/]+/.test(pathname)) {
    return {
      pageTitle: "Report Preview",
      breadcrumbs: ["TraceSutra", "Evidence & Reporting", "Reports", "Report Preview"],
    };
  }
  if (pathname.startsWith("/investigations/")) {
    return {
      pageTitle: "Investigation Details",
      breadcrumbs: ["TraceSutra", "Main Workspace", "Investigations", "Investigation Details"],
    };
  }

  const matched = NAV_ITEMS.find((item) => item.path === pathname);
  if (matched) {
    return {
      pageTitle: matched.label,
      breadcrumbs: ["TraceSutra", matched.groupLabel, matched.label],
    };
  }

  return {
    pageTitle: "Overview",
    breadcrumbs: ["TraceSutra", "Main Workspace", "Overview"],
  };
}

export function MainLayout() {
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const location = useLocation();

  const { pageTitle, breadcrumbs } = resolveRouteHeader(location.pathname);

  return (
    <div className="ts-app-backdrop min-h-screen flex text-[#F5F3F7]">
      <Sidebar
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((prev) => !prev)}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <TopNavbar
          pageTitle={pageTitle}
          breadcrumbs={breadcrumbs}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
        />

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto w-full max-w-[1400px] space-y-6">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
