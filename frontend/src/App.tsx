import { Link, Navigate, Route, Routes } from "react-router-dom";
import { Compass } from "lucide-react";
import { AppShell } from "./components/layout/AppShell";
import { NoAccessView, RequireAuth, RequireModule } from "./components/auth/RouteGuard";
import { getLandingRouteForUser, useAuth } from "./components/auth/AuthContext";
import { MainDashboardPage } from "./pages/dashboard/MainDashboardPage";
import { BehaviourAnalysisPage } from "./pages/behaviour/BehaviourAnalysisPage";
import { KinesisGraphPage } from "./pages/graph/KinesisGraphPage";
import { CallerIntelligencePage } from "./pages/callers/CallerIntelligencePage";
import { EmailIntelligencePage } from "./pages/email/EmailIntelligencePage";
import { WebsiteIntelligencePage } from "./pages/websites/WebsiteIntelligencePage";
import { IPIntelligencePage } from "./pages/ip-intelligence/IPIntelligencePage";
import { DeviceIntelligencePage } from "./pages/devices/DeviceIntelligencePage";
import { InvestigationCentrePage } from "./pages/investigations/InvestigationCentrePage";
import { AlertsIncidentsPage } from "./pages/alerts/AlertsIncidentsPage";
import { OrganisationRegistryPage } from "./pages/organisations/OrganisationRegistryPage";
import { ReportsAnalyticsPage } from "./pages/reports/ReportsAnalyticsPage";
import { SettingsPage } from "./pages/settings/SettingsPage";
import { GlobalIntelligenceMapPage } from "./pages/map/GlobalIntelligenceMapPage";
import { ThreatGlobePage } from "./pages/globe/ThreatGlobePage";
import { SMSIntelligencePage } from "./pages/sms/SMSIntelligencePage";
import { SystemVisualization3DPage } from "./pages/visualization/SystemVisualization3DPage";
import { IntegrationsPage } from "./pages/integrations/IntegrationsPage";
import { LocationSharePage } from "./pages/location-share/LocationSharePage";
import { HowCyberKillWorksPage } from "./pages/how-it-works/HowCyberKillWorksPage";
import { LandingPage } from "./pages/landing/LandingPage";
import { LoginPage } from "./pages/auth/LoginPage";
import { RegisterPage } from "./pages/auth/RegisterPage";
import { ForgotPasswordPage } from "./pages/auth/ForgotPasswordPage";
import { EndpointOverviewPage } from "./pages/esm/EndpointOverviewPage";
import { DeviceInventoryPage } from "./pages/esm/DeviceInventoryPage";
import { LiveMonitoringPage } from "./pages/esm/LiveMonitoringPage";
import { ThreatDetectionPage } from "./pages/esm/ThreatDetectionPage";
import { RiskAssessmentPage } from "./pages/esm/RiskAssessmentPage";
import { VulnerabilityManagementPage } from "./pages/esm/VulnerabilityManagementPage";
import { ComplianceCenterPage } from "./pages/esm/ComplianceCenterPage";
import { IncidentResponsePage } from "./pages/esm/IncidentResponsePage";
import { ForensicTimelinePage } from "./pages/esm/ForensicTimelinePage";
import { AiSecurityAssistantPage } from "./pages/esm/AiSecurityAssistantPage";
import { UserManagementPage } from "./pages/admin/UserManagementPage";
import { ThreatCorrelationPage } from "./pages/threats/ThreatCorrelationPage";
import { HelpSupportPage } from "./pages/help/HelpSupportPage";
import { AnalyticsPage } from "./pages/analytics/AnalyticsPage";
import { Button } from "./components/ui/Button";

function HomeGate() {
  const { user, loading } = useAuth();
  if (loading || !user) return null;
  if (user.modules.length === 0) return <Navigate to="/no-access" replace />;
  if (user.modules.length === 1) return <Navigate to={getLandingRouteForUser(user)} replace />;
  return <MainDashboardPage />;
}

function NotFoundPage() {
  const { user } = useAuth();
  return (
    <div className="flex min-h-[60dvh] flex-col items-center justify-center text-center">
      <span className="grid h-14 w-14 place-items-center rounded-2xl border border-line bg-panel text-cyan">
        <Compass className="h-6 w-6" />
      </span>
      <p className="mt-4 font-mono text-xs text-faint">404 · PAGE NOT FOUND</p>
      <h1 className="mt-1 text-xl font-semibold text-ink">This page does not exist</h1>
      <p className="mt-1 max-w-sm text-xs text-muted">
        Return to your dashboard to continue using CyberKill.
      </p>
      <Link to={getLandingRouteForUser(user)} className="mt-5">
        <Button variant="primary">Back to Dashboard</Button>
      </Link>
    </div>
  );
}

export function App() {
  return (
    <Routes>
      {/* Public standalone authentication pages (no sidebar shell) */}
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/welcome" element={<LandingPage />} />
      <Route path="/share-location/:token" element={<LocationSharePage />} />
      <Route
        path="/no-access"
        element={
          <RequireAuth>
            <NoAccessView />
          </RequireAuth>
        }
      />

      {/* Protected application shell */}
      <Route
        path="*"
        element={
          <RequireAuth>
            <AppShell>
              <Routes>
                <Route path="/" element={<HomeGate />} />

                {/* Threat Intelligence */}
                <Route
                  path="/ip"
                  element={
                    <RequireModule anyOf={["ip_intel"]} moduleName="IP Intelligence">
                      <IPIntelligencePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/email"
                  element={
                    <RequireModule anyOf={["email_security"]} moduleName="Email Security">
                      <EmailIntelligencePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/sms"
                  element={
                    <RequireModule anyOf={["sms_intel"]} moduleName="SMS Intelligence">
                      <SMSIntelligencePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/callers"
                  element={
                    <RequireModule anyOf={["caller_intel"]} moduleName="Caller Intelligence">
                      <CallerIntelligencePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/threat-correlation"
                  element={
                    <RequireModule anyOf={["threat_correlation"]} moduleName="Threat Correlation">
                      <ThreatCorrelationPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/websites"
                  element={
                    <RequireModule anyOf={["email_security", "threat_correlation", "ip_intel"]} moduleName="Website Analysis">
                      <WebsiteIntelligencePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/behaviour"
                  element={
                    <RequireModule anyOf={["threat_correlation", "incidents"]} moduleName="Behaviour Analysis">
                      <BehaviourAnalysisPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/graph"
                  element={
                    <RequireModule anyOf={["threat_correlation", "incidents"]} moduleName="Relationship Graph">
                      <KinesisGraphPage />
                    </RequireModule>
                  }
                />

                {/* Endpoint Security Management (10 views) */}
                <Route
                  path="/esm"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Endpoint Security">
                      <EndpointOverviewPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/inventory"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Device Inventory">
                      <DeviceInventoryPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/monitoring"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Live Monitoring">
                      <LiveMonitoringPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/threats"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Threat Detection">
                      <ThreatDetectionPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/risk"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Risk Assessment">
                      <RiskAssessmentPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/vulnerabilities"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Vulnerabilities">
                      <VulnerabilityManagementPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/patches"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Patch Management">
                      <VulnerabilityManagementPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/compliance"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Compliance Center">
                      <ComplianceCenterPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/incidents"
                  element={
                    <RequireModule anyOf={["endpoint_security", "incidents"]} moduleName="Incident Response">
                      <IncidentResponsePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/timeline"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Forensic Timeline">
                      <ForensicTimelinePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/esm/assistant"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="AI Security Assistant">
                      <AiSecurityAssistantPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/devices"
                  element={
                    <RequireModule anyOf={["endpoint_security"]} moduleName="Device Analysis">
                      <DeviceIntelligencePage />
                    </RequireModule>
                  }
                />

                {/* Global Threat Visualization */}
                <Route
                  path="/globe"
                  element={
                    <RequireModule anyOf={["globe"]} moduleName="Global Threat Globe">
                      <ThreatGlobePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/map"
                  element={
                    <RequireModule anyOf={["globe"]} moduleName="Global Intelligence Map">
                      <GlobalIntelligenceMapPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/visualization-3d"
                  element={
                    <RequireModule anyOf={["globe", "threat_correlation"]} moduleName="3D Visualization">
                      <SystemVisualization3DPage />
                    </RequireModule>
                  }
                />

                {/* Operations */}
                <Route
                  path="/incidents"
                  element={
                    <RequireModule anyOf={["incidents"]} moduleName="Incident Management">
                      <AlertsIncidentsPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/alerts"
                  element={
                    <RequireModule anyOf={["incidents"]} moduleName="Alerts & Incidents">
                      <AlertsIncidentsPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/investigations"
                  element={
                    <RequireModule anyOf={["incidents"]} moduleName="Investigations">
                      <InvestigationCentrePage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/organisations"
                  element={
                    <RequireModule anyOf={["incidents", "threat_correlation"]} moduleName="Organisations">
                      <OrganisationRegistryPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/analytics"
                  element={
                    <RequireModule anyOf={["reports", "incidents", "threat_correlation"]} moduleName="Analytics">
                      <AnalyticsPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/reports"
                  element={
                    <RequireModule anyOf={["reports"]} moduleName="Reports">
                      <ReportsAnalyticsPage />
                    </RequireModule>
                  }
                />

                {/* Administration */}
                <Route
                  path="/admin/users"
                  element={
                    <RequireModule anyOf={["user_management"]} moduleName="User Management">
                      <UserManagementPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/settings"
                  element={
                    <RequireModule anyOf={["settings"]} moduleName="Settings">
                      <SettingsPage />
                    </RequireModule>
                  }
                />
                <Route
                  path="/integrations"
                  element={
                    <RequireModule anyOf={["settings"]} moduleName="Integrations">
                      <IntegrationsPage />
                    </RequireModule>
                  }
                />
                <Route path="/location-share" element={<LocationSharePage />} />

                {/* Help & Support (always accessible to authenticated users) */}
                <Route path="/help" element={<HelpSupportPage />} />
                <Route path="/how-it-works" element={<HowCyberKillWorksPage />} />

                <Route path="*" element={<NotFoundPage />} />
              </Routes>
            </AppShell>
          </RequireAuth>
        }
      />
    </Routes>
  );
}

export default App;
