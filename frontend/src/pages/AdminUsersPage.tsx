import { Eye, EyeOff, KeyRound, UserPlus } from "lucide-react";
import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, ApiError } from "../api/client";
import type { AdminUserListItem, UserRole } from "../api/types";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { useAuth } from "../context/AuthContext";

export function AdminUsersPage() {
  const { user: currentUser } = useAuth();
  const [users, setUsers] = useState<AdminUserListItem[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [showNewPw, setShowNewPw] = useState(false);
  const [role, setRole] = useState<UserRole>("staff");

  const [resetTarget, setResetTarget] = useState<AdminUserListItem | null>(null);
  const [resetPw, setResetPw] = useState("");
  const [showResetPw, setShowResetPw] = useState(false);

  const load = useCallback(async () => {
    try {
      setUsers(await api.adminListUsers());
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load users.");
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const onCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    try {
      await api.adminCreateUser({
        username,
        display_name: displayName,
        password,
        role,
        must_change_password: true,
      });
      setUsername("");
      setDisplayName("");
      setPassword("");
      setStatusMsg("Account provisioned.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create account.");
    }
  };

  const toggleActive = async (u: AdminUserListItem) => {
    setError(null);
    setStatusMsg(null);
    try {
      await api.adminUpdateUser(u.id, { is_active: !u.is_active });
      setStatusMsg(
        u.is_active
          ? `Disabled @${u.username} and revoked all active sessions.`
          : `Re-enabled @${u.username}.`
      );
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update user.");
    }
  };

  const toggleRole = async (u: AdminUserListItem) => {
    setError(null);
    setStatusMsg(null);
    try {
      const nextRole: UserRole = u.role === "admin" ? "staff" : "admin";
      await api.adminUpdateUser(u.id, { role: nextRole });
      setStatusMsg(`Updated @${u.username} role to ${nextRole} (active sessions revoked).`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update role.");
    }
  };

  const onResetPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!resetTarget) return;
    setError(null);
    try {
      await api.adminResetPassword(resetTarget.id, resetPw, true);
      setStatusMsg(`Password reset for @${resetTarget.username}; active sessions revoked.`);
      setResetTarget(null);
      setResetPw("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Password reset failed.");
    }
  };

  return (
    <>
      {error && <IntegrityStatus status="fail" message={error} />}
      {statusMsg && <IntegrityStatus status="pass" message={statusMsg} />}

      <div className="split-grid" style={{ gridTemplateColumns: "340px 1fr" }}>
        <form className="panel" onSubmit={onCreate}>
          <div className="panel-header">
            <span className="panel-title">Provision Account</span>
          </div>
          <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="field">
              <label className="field-label" htmlFor="new-username">
                Username
              </label>
              <input
                id="new-username"
                className="input"
                required
                minLength={3}
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="new-display">
                Display Name
              </label>
              <input
                id="new-display"
                className="input"
                required
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="new-password">
                Initial Password (min 12 chars)
              </label>
              <div className="password-wrap">
                <input
                  id="new-password"
                  type={showNewPw ? "text" : "password"}
                  className="input"
                  required
                  minLength={12}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                />
                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowNewPw((prev) => !prev)}
                  aria-label={showNewPw ? "Hide password" : "Show password"}
                >
                  {showNewPw ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="new-role">
                Role
              </label>
              <select
                id="new-role"
                className="select"
                value={role}
                onChange={(e) => setRole(e.target.value as UserRole)}
              >
                <option value="staff">Staff</option>
                <option value="admin">Admin</option>
              </select>
            </div>
            <div>
              <button type="submit" className="btn btn-primary">
                <UserPlus size={14} /> Create Account
              </button>
            </div>
          </div>
        </form>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">{users.length} accounts</span>
          </div>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Uploads</th>
                  <th>Sessions</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{u.display_name}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        @{u.username}
                      </div>
                    </td>
                    <td>
                      <span className={u.role === "admin" ? "badge badge-info" : "status-quiet"}>{u.role}</span>
                    </td>
                    <td>
                      {u.is_active ? (
                        <span className="status-quiet">
                          <span className="status-dot ok" />
                          Active
                        </span>
                      ) : (
                        <span className="badge badge-danger">Disabled</span>
                      )}
                    </td>
                    <td className="mono tabular">{u.upload_count}</td>
                    <td className="mono tabular">{u.active_session_count}</td>
                    <td>
                      <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={u.id === currentUser?.id}
                          onClick={() => void toggleActive(u)}
                        >
                          {u.is_active ? "Disable" : "Enable"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={u.id === currentUser?.id}
                          onClick={() => void toggleRole(u)}
                        >
                          Make {u.role === "admin" ? "Staff" : "Admin"}
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setResetTarget(u);
                            setResetPw("");
                          }}
                        >
                          <KeyRound size={12} /> Reset Password
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {resetTarget && (
            <form
              className="panel-body"
              style={{ borderTop: "1px solid var(--border)", display: "flex", gap: 8, alignItems: "end" }}
              onSubmit={onResetPassword}
            >
              <div className="field" style={{ flex: 1 }}>
                <label className="field-label" htmlFor="reset-pw-input">
                  New Password for @{resetTarget.username} (min 12 chars)
                </label>
                <div className="password-wrap">
                  <input
                    id="reset-pw-input"
                    type={showResetPw ? "text" : "password"}
                    className="input"
                    minLength={12}
                    required
                    value={resetPw}
                    onChange={(e) => setResetPw(e.target.value)}
                  />
                  <button
                    type="button"
                    className="password-toggle"
                    onClick={() => setShowResetPw((prev) => !prev)}
                    aria-label={showResetPw ? "Hide password" : "Show password"}
                  >
                    {showResetPw ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <button type="submit" className="btn btn-primary">
                Confirm Reset
              </button>
              <button type="button" className="btn" onClick={() => setResetTarget(null)}>
                Cancel
              </button>
            </form>
          )}
        </div>
      </div>
    </>
  );
}
