import {
  FileCheck2,
  FolderSearch,
  LogOut,
  ScrollText,
  Settings,
  ShieldCheck,
  Upload,
  Users,
} from "lucide-react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { useTheme } from "../context/ThemeContext";

const PAGE_TITLES: Record<string, string> = {
  "/analyze": "Analyze Image",
  "/records": "Uploads & Reports",
  "/verify": "Verify Signed Report",
  "/admin/users": "Account Provisioning",
  "/admin/audit": "Append-Only Audit Log",
  "/settings": "Settings & Local PKI",
};

export function AppShell() {
  const { user, logout } = useAuth();
  const { resolved } = useTheme();
  const location = useLocation();

  const title =
    PAGE_TITLES[location.pathname] ??
    (location.pathname.startsWith("/records/") ? "Inspection Detail" : "Varmint Console");

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={15} />
          </div>
          <div>
            <div className="brand-title">Varmint</div>
            <div className="brand-sub">Internal Forensics</div>
          </div>
        </div>

        <div>
          <div className="nav-section-label">Verification</div>
          <nav className="nav-list">
            <NavLink to="/analyze" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
              <Upload size={15} /> Analyze Image
            </NavLink>
            <NavLink to="/records" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
              <FolderSearch size={15} /> Records
            </NavLink>
            <NavLink to="/verify" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
              <FileCheck2 size={15} /> Verify Report
            </NavLink>
          </nav>
        </div>

        {user?.role === "admin" && (
          <div>
            <div className="nav-section-label">Administration</div>
            <nav className="nav-list">
              <NavLink to="/admin/users" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
                <Users size={15} /> Users
              </NavLink>
              <NavLink to="/admin/audit" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
                <ScrollText size={15} /> Audit Log
              </NavLink>
            </nav>
          </div>
        )}

        <div>
          <div className="nav-section-label">Workspace</div>
          <nav className="nav-list">
            <NavLink to="/settings" className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
              <Settings size={15} /> Settings
            </NavLink>
          </nav>
        </div>

        <div className="sidebar-footer">
          {user && (
            <div className="user-chip">
              <div className="user-chip-name">{user.display_name}</div>
              <div className="user-chip-meta mono">
                @{user.username} · {user.role}
              </div>
            </div>
          )}
          <button type="button" className="btn btn-sm" onClick={() => void logout()}>
            <LogOut size={13} /> Sign out
          </button>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <div className="topbar-title">{title}</div>
          <div className="topbar-meta">
            <span className="badge">100% Local Processing</span>
            <span className="mono" style={{ fontSize: 11.5 }}>
              theme:{resolved}
            </span>
          </div>
        </header>
        <main className="page-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
