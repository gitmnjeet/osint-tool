import { Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute, PublicOnlyRoute } from "../components/ProtectedRoute";
import { MainLayout } from "../layouts/MainLayout";
import { OverviewPage } from "../pages/OverviewPage";
import { InvestigationsPage } from "../pages/InvestigationsPage";
import { InvestigationDetailPage } from "../pages/InvestigationDetailPage";
import { IdentifierAnalyzerPage } from "../pages/IdentifierAnalyzerPage";
import { OsintLookupPage } from "../pages/OsintLookupPage";
import { EvidenceLedgerPage } from "../pages/EvidenceLedgerPage";
import { CorrelationWorkspacePage } from "../pages/CorrelationWorkspacePage";
import { InvestigationGraphPage } from "../pages/InvestigationGraphPage";
import { CrossCaseIntelligencePage } from "../pages/CrossCaseIntelligencePage";
import { InvestigationTimelinePage } from "../pages/InvestigationTimelinePage";
import { InvestigationQualityPage } from "../pages/InvestigationQualityPage";
import { ApkAnalysisPage } from "../pages/ApkAnalysisPage";
import { ReportsPage } from "../pages/ReportsPage";
import { ReportPreviewPage } from "../pages/ReportPreviewPage";
import { InvestigationCopilot } from "../pages/InvestigationCopilot";
import { SettingsPage } from "../pages/SettingsPage";
import { ProfilePage } from "../pages/ProfilePage";
import { LoginPage } from "../pages/LoginPage";
import { RegisterPage } from "../pages/RegisterPage";

export function AppRoutes() {
  return (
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
  );
}
