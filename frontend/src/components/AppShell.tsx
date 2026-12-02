import {
  FileCheck2,
  FolderSearch,
  LogOut,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Settings,
  Upload,
  Users,
} from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useAuth } from "../context/AuthContext";

const PAGE_TITLES: Record<string, string> = {
  "/analyze": "Analyze",
  "/records": "Records",
  "/verify": "Verify Report",
  "/admin/users": "Users",
  "/admin/audit": "Audit Log",
  "/settings": "Settings",
};

const SIDEBAR_STORAGE_KEY = "veriem_sidebar_collapsed";

function readCollapsedState(): boolean {
  try {
    return localStorage.getItem(SIDEBAR_STORAGE_KEY) === "1";
  } catch {
    return false;
  }
}

export function AppShell() {
  const { user, logout } = useAuth();
  const location = useLocation();
  const [collapsed, setCollapsed] = useState<boolean>(readCollapsedState);

  const toggleSidebar = () => {
    setCollapsed((prev) => {
      const next = !prev;
      try {
        localStorage.setItem(SIDEBAR_STORAGE_KEY, next ? "1" : "0");
      } catch {
        // ignore storage errors
      }
      return next;
    });
  };

  const title =
    PAGE_TITLES[location.pathname] ??
    (location.pathname.startsWith("/records/") ? "Record Detail" : "Veriem");

  return (
    <div className={`app-shell ${collapsed ? "sidebar-collapsed" : ""}`}>
      <aside className="sidebar" aria-label="Primary navigation">
        <div className="sidebar-head">
          <span className="brand-wordmark">Veriem</span>
          <button
            type="button"
            className="sidebar-toggle"
            onClick={toggleSidebar}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          >
            {collapsed ? <PanelLeftOpen size={16} /> : <PanelLeftClose size={16} />}
          </button>
        </div>

        <div className="nav-section">
          <div className="nav-section-label">Workspace</div>
          <nav className="nav-list">
            <NavLink
              to="/analyze"
              title="Analyze"
              className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
            >
              <Upload size={16} />
              <span className="nav-label">Analyze</span>
            </NavLink>
            <NavLink
              to="/records"
              title="Records"
              className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
            >
              <FolderSearch size={16} />
              <span className="nav-label">Records</span>
            </NavLink>
            <NavLink
              to="/verify"
              title="Verify Report"
              className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
            >
              <FileCheck2 size={16} />
              <span className="nav-label">Verify Report</span>
            </NavLink>
          </nav>
        </div>

        {user?.role === "admin" && (
          <div className="nav-section">
            <div className="nav-section-label">Administration</div>
            <nav className="nav-list">
              <NavLink
                to="/admin/users"
                title="Users"
                className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
              >
                <Users size={16} />
                <span className="nav-label">Users</span>
              </NavLink>
              <NavLink
                to="/admin/audit"
                title="Audit Log"
                className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
              >
                <ScrollText size={16} />
                <span className="nav-label">Audit Log</span>
              </NavLink>
            </nav>
          </div>
        )}

        <div className="nav-section">
          <nav className="nav-list">
            <NavLink
              to="/settings"
              title="Settings"
              className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}
            >
              <Settings size={16} />
              <span className="nav-label">Settings</span>
            </NavLink>
          </nav>
        </div>

        <div className="sidebar-footer">
          {user && (
            <div className="sidebar-user">
              <span className="sidebar-user-name">{user.display_name}</span>
              <span className="sidebar-user-handle mono">@{user.username}</span>
            </div>
          )}
          <button
            type="button"
            className="btn btn-ghost"
            onClick={() => void logout()}
            aria-label="Sign out"
            title="Sign out"
          >
            <LogOut size={15} />
          </button>
        </div>
      </aside>

      <div className="main-column">
        <header className="topbar">
          <h1 className="topbar-title">{title}</h1>
        </header>
        <main className="page-content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
