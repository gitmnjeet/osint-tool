import { lazy, Suspense } from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute, PublicOnlyRoute } from "../components/ProtectedRoute";
import { MainLayout } from "../layouts/MainLayout";
const CaseReviewPage = lazy(() =>
  import("../pages/CaseReviewPage").then((m) => ({ default: m.CaseReviewPage })),
);
const OverviewPage = lazy(() =>
  import("../pages/OverviewPage").then((m) => ({ default: m.OverviewPage })),
);
const InvestigationsPage = lazy(() =>
  import("../pages/InvestigationsPage").then((m) => ({ default: m.InvestigationsPage })),
);
const InvestigationDetailPage = lazy(() =>
  import("../pages/InvestigationDetailPage").then((m) => ({ default: m.InvestigationDetailPage })),
);
const IdentifierAnalyzerPage = lazy(() =>
  import("../pages/IdentifierAnalyzerPage").then((m) => ({ default: m.IdentifierAnalyzerPage })),
);
const OsintLookupPage = lazy(() =>
  import("../pages/OsintLookupPage").then((m) => ({ default: m.OsintLookupPage })),
);
const EvidenceLedgerPage = lazy(() =>
  import("../pages/EvidenceLedgerPage").then((m) => ({ default: m.EvidenceLedgerPage })),
);
const CorrelationWorkspacePage = lazy(() =>
  import("../pages/CorrelationWorkspacePage").then((m) => ({ default: m.CorrelationWorkspacePage })),
);
const InvestigationGraphPage = lazy(() =>
  import("../pages/InvestigationGraphPage").then((m) => ({ default: m.InvestigationGraphPage })),
);
const CrossCaseIntelligencePage = lazy(() =>
  import("../pages/CrossCaseIntelligencePage").then((m) => ({ default: m.CrossCaseIntelligencePage })),
);
const InvestigationTimelinePage = lazy(() =>
  import("../pages/InvestigationTimelinePage").then((m) => ({ default: m.InvestigationTimelinePage })),
);
const InvestigationQualityPage = lazy(() =>
  import("../pages/InvestigationQualityPage").then((m) => ({ default: m.InvestigationQualityPage })),
);
const ApkAnalysisPage = lazy(() =>
  import("../pages/ApkAnalysisPage").then((m) => ({ default: m.ApkAnalysisPage })),
);
const ReportsPage = lazy(() => import("../pages/ReportsPage").then((m) => ({ default: m.ReportsPage })));
const ReportPreviewPage = lazy(() =>
  import("../pages/ReportPreviewPage").then((m) => ({ default: m.ReportPreviewPage })),
);
const InvestigationCopilot = lazy(() =>
  import("../pages/InvestigationCopilot").then((m) => ({ default: m.InvestigationCopilot })),
);
const SettingsPage = lazy(() =>
  import("../pages/SettingsPage").then((m) => ({ default: m.SettingsPage })),
);
const ProfilePage = lazy(() => import("../pages/ProfilePage").then((m) => ({ default: m.ProfilePage })));
const LoginPage = lazy(() => import("../pages/LoginPage").then((m) => ({ default: m.LoginPage })));
const RegisterPage = lazy(() =>
  import("../pages/RegisterPage").then((m) => ({ default: m.RegisterPage })),
);

export function AppRoutes() {
  return (
    <Suspense
      fallback={
        <div className="p-6 text-slate-300" role="status">
          Opening workspace…
        </div>
      }
    >
      <Routes>
        <Route element={<PublicOnlyRoute />}>
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
        </Route>

        <Route element={<ProtectedRoute />}>
          <Route element={<MainLayout />}>
            <Route path="/" element={<OverviewPage />} />
            <Route path="/investigations" element={<InvestigationsPage />} />
            <Route path="/investigations/:id" element={<InvestigationDetailPage />} />
            <Route path="/review" element={<CaseReviewPage />} />
            <Route path="/analyzer" element={<IdentifierAnalyzerPage />} />
            <Route path="/osint" element={<OsintLookupPage />} />
            <Route path="/evidence" element={<EvidenceLedgerPage />} />
            <Route path="/correlations" element={<CorrelationWorkspacePage />} />
            <Route path="/graph" element={<InvestigationGraphPage />} />
            <Route path="/cross-case" element={<CrossCaseIntelligencePage />} />
            <Route path="/timeline" element={<InvestigationTimelinePage />} />
            <Route path="/quality" element={<InvestigationQualityPage />} />
            <Route path="/apk-analysis" element={<ApkAnalysisPage />} />
            <Route path="/reports" element={<ReportsPage />} />
            <Route path="/investigations/:id/reports/:reportId" element={<ReportPreviewPage />} />
            <Route path="/copilot" element={<InvestigationCopilot />} />
            <Route path="/settings" element={<SettingsPage />} />
            <Route path="/profile" element={<ProfilePage />} />
          </Route>
        </Route>

        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}
