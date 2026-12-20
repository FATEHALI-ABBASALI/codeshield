import React, { useState } from "react";
import { BrowserRouter, NavLink, Navigate, Route, Routes } from "react-router-dom";
import {
  FileBarChart2,
  History,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Settings,
  Shield,
  Sun,
  Upload,
  X,
} from "lucide-react";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ThemeProvider, useTheme } from "./context/ThemeContext";
import { ToastProvider } from "./context/ToastContext";
import { AuthCallbackPage } from "./pages/AuthCallbackPage";
import { DashboardPage } from "./pages/DashboardPage";
import { FindingDetailPage } from "./pages/FindingDetailPage";
import { HistoryPage } from "./pages/HistoryPage";
import { LoginPage } from "./pages/LoginPage";
import { NewScanPage } from "./pages/NewScanPage";
import { ReportsPage } from "./pages/ReportsPage";
import { ScanProgressPage } from "./pages/ScanProgressPage";
import { ScanResultPage } from "./pages/ScanResultPage";
import { SettingsPage } from "./pages/SettingsPage";
import { UnlockPage } from "./pages/UnlockPage";

const NAV_ITEMS = [
  { to: "/", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/scans/new", label: "New Scan", icon: Upload, end: false },
  { to: "/history", label: "Scan History", icon: History, end: false },
  { to: "/reports", label: "Reports", icon: FileBarChart2, end: false },
  { to: "/settings", label: "Settings", icon: Settings, end: false },
];

const ProtectedShell: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { user, access, loading, backendError, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="cs-card p-6 w-full max-w-md space-y-3 animate-pulse">
          <div className="h-5 w-36 bg-slate-200 dark:bg-slate-800 rounded" />
          <div className="h-4 w-64 bg-slate-200 dark:bg-slate-800 rounded" />
        </div>
      </div>
    );
  }
  if (backendError) {
    return (
      <div className="min-h-screen flex items-center justify-center p-6">
        <div className="cs-card p-6 w-full max-w-lg space-y-3">
          <div className="flex items-center gap-2 text-rose-600 font-semibold">
            <Shield className="w-5 h-5" />
            <span>Backend Not Reachable</span>
          </div>
          <p className="text-sm text-[var(--muted)]">{backendError}</p>
          <p className="text-xs text-[var(--muted)]">
            Make sure Docker Desktop is running and execute <code className="px-1.5 py-0.5 rounded bg-[var(--surface-muted)]">docker compose up</code> in the project folder.
          </p>
        </div>
      </div>
    );
  }
  if (!user) return <Navigate to="/login" replace />;
  if (!access?.unlocked) return <Navigate to="/unlock" replace />;

  return (
    <div className="min-h-screen flex bg-[var(--bg)] text-[var(--text)]">
      {/* Mobile drawer backdrop */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-30 bg-black/40 lg:hidden"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      {/* Collapsible Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-40 h-screen flex flex-col bg-slate-950 text-slate-100 border-r border-slate-800 transition-all duration-200 ${
          collapsed ? "w-16" : "w-60"
        } ${mobileOpen ? "translate-x-0" : "-translate-x-full lg:translate-x-0"}`}
      >
        <div className="flex items-center justify-between px-4 py-4 border-b border-slate-800">
          <div className="flex items-center gap-2.5 overflow-hidden">
            <div className="w-8 h-8 rounded-lg bg-sky-500/20 text-sky-400 flex items-center justify-center shrink-0">
              <Shield className="w-5 h-5" aria-hidden="true" />
            </div>
            {!collapsed && (
              <div className="leading-tight truncate">
                <div className="font-bold text-base tracking-tight">CodeShield</div>
                <div className="text-[11px] text-slate-400">Free &bull; AI-Free &bull; Local</div>
              </div>
            )}
          </div>
          <button
            type="button"
            className="lg:hidden text-slate-400 hover:text-white"
            onClick={() => setMobileOpen(false)}
            aria-label="Close navigation"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-2.5 space-y-1" aria-label="Main navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setMobileOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                  isActive
                    ? "bg-sky-500/20 text-sky-300"
                    : "text-slate-300 hover:bg-slate-800/80 hover:text-white"
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
              {!collapsed && <span className="truncate">{label}</span>}
            </NavLink>
          ))}
        </nav>

        <div className="p-2.5 border-t border-slate-800 space-y-1.5">
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            className="hidden lg:flex w-full items-center gap-3 px-3 py-2 rounded-lg text-xs text-slate-400 hover:bg-slate-800 hover:text-white"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
            {!collapsed && <span>Collapse</span>}
          </button>
          <button
            type="button"
            onClick={logout}
            className="flex w-full items-center gap-3 px-3 py-2 rounded-lg text-xs text-slate-300 hover:bg-slate-800 hover:text-rose-300"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Sign out</span>}
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-20 h-14 px-4 lg:px-8 flex items-center justify-between gap-4 border-b border-[var(--border)] bg-[var(--surface)]/95 backdrop-blur">
          <div className="flex items-center gap-3">
            <button
              type="button"
              className="lg:hidden p-1.5 rounded-lg hover:bg-[var(--surface-muted)]"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation"
            >
              <Menu className="w-5 h-5" />
            </button>
            <span className="text-xs font-medium text-[var(--muted)] hidden sm:inline">
              100% Deterministic &bull; Zero AI &bull; Local Scanner
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            <NavLink
              to="/unlock"
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-semibold border border-emerald-300 bg-emerald-50 text-emerald-800 dark:bg-emerald-950/50 dark:text-emerald-200 dark:border-emerald-800"
            >
              <Lock className="w-3 h-3" aria-hidden="true" />
              <span>{user.is_owner ? "Owner" : "Unlocked"}</span>
            </NavLink>
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
              className="p-2 rounded-lg border border-[var(--border)] hover:bg-[var(--surface-muted)]"
            >
              {theme === "dark" ? <Sun className="w-4 h-4 text-amber-400" /> : <Moon className="w-4 h-4 text-slate-600" />}
            </button>
            <div className="flex items-center gap-2 pl-1">
              <div className="w-7 h-7 rounded-full bg-sky-600 text-white text-xs font-bold flex items-center justify-center uppercase">
                {user.github_login.slice(0, 1)}
              </div>
              <span className="text-sm font-medium hidden md:inline">@{user.github_login}</span>
            </div>
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-6xl w-full mx-auto pb-20 lg:pb-10">
          {children}
        </main>
      </div>
    </div>
  );
};

export const AppRoutes: React.FC = () => (
  <Routes>
    <Route path="/login" element={<LoginPage />} />
    <Route path="/auth/callback" element={<AuthCallbackPage />} />
    <Route path="/unlock" element={<UnlockPage />} />
    <Route path="/" element={<ProtectedShell><DashboardPage /></ProtectedShell>} />
    <Route path="/scans/new" element={<ProtectedShell><NewScanPage /></ProtectedShell>} />
    <Route path="/scans/:scanId/progress" element={<ProtectedShell><ScanProgressPage /></ProtectedShell>} />
    <Route path="/scans/:scanId" element={<ProtectedShell><ScanResultPage /></ProtectedShell>} />
    <Route path="/findings/:findingId" element={<ProtectedShell><FindingDetailPage /></ProtectedShell>} />
    <Route path="/history" element={<ProtectedShell><HistoryPage /></ProtectedShell>} />
    <Route path="/reports" element={<ProtectedShell><ReportsPage /></ProtectedShell>} />
    <Route path="/settings" element={<ProtectedShell><SettingsPage /></ProtectedShell>} />
    <Route path="*" element={<Navigate to="/" replace />} />
  </Routes>
);

export const App: React.FC = () => (
  <ThemeProvider>
    <ToastProvider>
      <BrowserRouter>
        <AuthProvider>
          <AppRoutes />
        </AuthProvider>
      </BrowserRouter>
    </ToastProvider>
  </ThemeProvider>
);

export default App;
