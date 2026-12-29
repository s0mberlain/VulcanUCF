import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { AuthProvider, RequireAuth } from "./auth";
import Layout from "./components/Layout";
import SettingsLayout, { SettingsIndex } from "./components/SettingsLayout";
import { ConfirmHost } from "./components/ui";
import { lazyPage } from "./lazyPage";
import Dashboard from "./pages/Dashboard";
import Login from "./pages/Login";
import NotFound from "./pages/NotFound";

// Every other screen is its own file, loaded when it is first opened.
const Account = lazyPage(() => import("./pages/Account"));
const Help = lazyPage(() => import("./pages/Help"));
const AttackPage = lazyPage(() => import("./pages/AttackPage"));
const AuditLog = lazyPage(() => import("./pages/AuditLog"));
const CampaignDetail = lazyPage(() => import("./pages/CampaignDetail"));
const Campaigns = lazyPage(() => import("./pages/Campaigns"));
const DetectionRequests = lazyPage(() => import("./pages/DetectionRequests"));
const Drivers = lazyPage(() => import("./pages/Drivers"));
const ExceptionDetail = lazyPage(() => import("./pages/ExceptionDetail"));
const ExceptionForm = lazyPage(() => import("./pages/ExceptionForm"));
const Exceptions = lazyPage(() => import("./pages/Exceptions"));
const Gaps = lazyPage(() => import("./pages/Gaps"));
const History = lazyPage(() => import("./pages/History"));
const ImportExport = lazyPage(() => import("./pages/ImportExport"));
const Integrations = lazyPage(() => import("./pages/Integrations"));
const Interview = lazyPage(() => import("./pages/Interview"));
const OutputPage = lazyPage(() => import("./pages/OutputPage"));
const Priorities = lazyPage(() => import("./pages/Priorities"));
const QuickTests = lazyPage(() => import("./pages/QuickTests"));
const References = lazyPage(() => import("./pages/References"));
const RuleDetail = lazyPage(() => import("./pages/RuleDetail"));
const Settings = lazyPage(() => import("./pages/Settings"));
const SettingsAttack = lazyPage(() => import("./pages/Settings").then((m) => ({ default: m.SettingsAttack })));
const SettingsVerification = lazyPage(() => import("./pages/Settings").then((m) => ({ default: m.SettingsVerification })));
const SettingsEvidence = lazyPage(() => import("./pages/Settings").then((m) => ({ default: m.SettingsEvidence })));
const RiskOwners = lazyPage(() => import("./pages/RiskOwners"));
const SsoSettings = lazyPage(() => import("./pages/SsoSettings"));
const StrideMappingPage = lazyPage(() => import("./pages/StrideMappingPage"));
const SystemDetail = lazyPage(() => import("./pages/SystemDetail"));
const Systems = lazyPage(() => import("./pages/Systems"));
const TestDetail = lazyPage(() => import("./pages/TestDetail"));
const LogSources = lazyPage(() => import("./pages/LogSources"));
const Reports = lazyPage(() => import("./pages/Reports"));
const MyWork = lazyPage(() => import("./pages/MyWork"));
const Tasks = lazyPage(() => import("./pages/Tasks"));
const TestLibrary = lazyPage(() => import("./pages/TestLibrary"));
const UseCases = lazyPage(() => import("./pages/UseCases"));
const Users = lazyPage(() => import("./pages/Users"));
const DueChecks = lazyPage(() => import("./pages/DueChecks"));

/** Old address -> new address (query string and #anchor are kept). */
const LEGACY: [string, string][] = [
  ["usecases/requests", "/requests"],
  ["verification/log-sources", "/verification/due?tab=log-sources"],
  ["verification", "/verification/due"],
  ["verification/rules", "/verification/due"],
  ["verification/gaps", "/verification/findings"],
  ["drivers", "/settings/drivers"],
  ["stride-mapping", "/settings/stride"],
  ["references", "/settings/references"],
  ["import-export", "/settings/data"],
  ["integrations", "/settings/integrations"],
  ["audit", "/settings/audit"],
  ["admin/users", "/settings/users"],
  ["admin/sso", "/settings/sso"],
];

function LegacyRedirect({ to }: { to: string }) {
  const { search, hash } = useLocation();
  const query = search ? (to.includes("?") ? "&" + search.slice(1) : search) : "";
  return <Navigate to={to + query + hash} replace />;
}

/** The suggestions moved from Use cases (?view=suggestions) to ATT&CK coverage; ?ls= is kept. */
function UseCasesRoute() {
  const { search } = useLocation();
  const p = new URLSearchParams(search);
  if (p.get("view") !== "suggestions") return <UseCases />;
  const ls = p.get("ls");
  return <Navigate to={"/attack?tab=suggestions" + (ls ? `&ls=${encodeURIComponent(ls)}` : "")} replace />;
}

export default function App() {
  return (
    <AuthProvider>
      <ConfirmHost />
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          element={
            <RequireAuth>
              <Layout />
            </RequireAuth>
          }
        >
          <Route index element={<Dashboard />} />
          <Route path="usecases" element={<UseCasesRoute />} />
          <Route path="usecases/l3/:code" element={<RuleDetail />} />
          <Route path="requests" element={<DetectionRequests />} />
          <Route path="log-sources" element={<LogSources />} />
          <Route path="verification/due" element={<DueChecks />} />
          <Route path="verification/campaigns" element={<Campaigns />} />
          <Route path="verification/campaigns/:id" element={<CampaignDetail />} />
          <Route path="verification/quick-tests" element={<QuickTests />} />
          <Route path="verification/findings" element={<Gaps />} />
          <Route path="verification/library" element={<TestLibrary />} />
          <Route path="verification/tests/:id" element={<TestDetail />} />
          <Route path="my-work" element={<MyWork />} />
          <Route path="reports" element={<Reports />} />
          <Route path="tasks" element={<Tasks />} />
          <Route path="systems" element={<Systems />} />
          <Route path="systems/:id" element={<SystemDetail />} />
          <Route path="interviews/:id" element={<Interview />} />
          <Route path="history" element={<History />} />
          <Route path="priorities" element={<Priorities />} />
          <Route path="exceptions" element={<Exceptions />} />
          <Route path="exceptions/new" element={<ExceptionForm />} />
          <Route path="exceptions/:n" element={<ExceptionDetail />} />
          <Route path="exceptions/:n/request" element={<ExceptionForm />} />
          <Route path="attack" element={<AttackPage />} />
          <Route path="output" element={<OutputPage />} />
          <Route path="account" element={<Account />} />
          <Route path="help" element={<Help />} />
          <Route path="settings" element={<SettingsLayout />}>
            <Route index element={<SettingsIndex />} />
            <Route path="general" element={<RequireAuth roles={["admin"]}><Settings /></RequireAuth>} />
            <Route path="attack" element={<RequireAuth roles={["admin"]}><SettingsAttack /></RequireAuth>} />
            <Route path="verification" element={<RequireAuth roles={["admin"]}><SettingsVerification /></RequireAuth>} />
            <Route path="evidence" element={<RequireAuth roles={["admin"]}><SettingsEvidence /></RequireAuth>} />
            <Route path="drivers" element={<Drivers />} />
            <Route path="risk-owners" element={<RiskOwners />} />
            <Route path="stride" element={<StrideMappingPage />} />
            <Route path="references" element={<References />} />
            <Route path="data" element={<ImportExport />} />
            <Route path="integrations" element={<Integrations />} />
            <Route path="users" element={<RequireAuth roles={["admin"]}><Users /></RequireAuth>} />
            <Route path="sso" element={<RequireAuth roles={["admin"]}><SsoSettings /></RequireAuth>} />
            <Route path="audit" element={<RequireAuth roles={["admin", "auditor"]}><AuditLog /></RequireAuth>} />
          </Route>
          {/* addresses of the menu before December 2026: bookmarks and links in old notes keep working */}
          {LEGACY.map(([from, to]) => (
            <Route key={from} path={from} element={<LegacyRedirect to={to} />} />
          ))}
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </AuthProvider>
  );
}
