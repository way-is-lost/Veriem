import { KeyRound, Palette } from "lucide-react";
import { FormEvent, useState } from "react";
import { api, ApiError } from "../api/client";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { useAuth } from "../context/AuthContext";
import { THEME_OPTIONS, useTheme } from "../context/ThemeContext";

export function SettingsPage() {
  const { choice, resolved, setChoice } = useTheme();
  const { sessionExpiresAt, sessionIdleTtlSeconds, rootCaFingerprint } = useAuth();
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [pwMsg, setPwMsg] = useState<string | null>(null);
  const [pwErr, setPwErr] = useState<string | null>(null);

  const onChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setPwErr(null);
    setPwMsg(null);
    try {
      await api.changePassword(currentPw, newPw);
      setCurrentPw("");
      setNewPw("");
      setPwMsg("Password updated and all other active sessions revoked.");
    } catch (err) {
      setPwErr(err instanceof ApiError ? err.message : "Failed to update password.");
    }
  };

  return (
    <>
      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">
            <Palette size={14} style={{ verticalAlign: "middle", marginRight: 6 }} />
            Color Theme ({choice === "system" ? `System -> ${resolved}` : resolved})
          </span>
        </div>
        <div className="panel-body">
          <div className="theme-grid">
            {THEME_OPTIONS.map((t) => (
              <button
                key={t.id}
                type="button"
                className={`theme-card ${choice === t.id ? "selected" : ""}`}
                onClick={() => setChoice(t.id)}
              >
                <div className="swatch-row">
                  {t.swatches.map((hex, i) => (
                    <span key={i} className="swatch-dot" style={{ background: hex }} />
                  ))}
                </div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{t.label}</div>
                <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{t.mode}</div>
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="split-grid">
        <form className="panel" onSubmit={onChangePassword}>
          <div className="panel-header">
            <span className="panel-title">Change Password</span>
          </div>
          <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {pwErr && <IntegrityStatus status="fail" message={pwErr} />}
            {pwMsg && <IntegrityStatus status="pass" message={pwMsg} />}
            <div className="field">
              <label className="field-label" htmlFor="cur-pw">
                Current Password
              </label>
              <input
                id="cur-pw"
                type="password"
                className="input"
                required
                value={currentPw}
                onChange={(e) => setCurrentPw(e.target.value)}
              />
            </div>
            <div className="field">
              <label className="field-label" htmlFor="nxt-pw">
                New Password (min 12 chars)
              </label>
              <input
                id="nxt-pw"
                type="password"
                className="input"
                minLength={12}
                required
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-primary">
              <KeyRound size={14} /> Update Password
            </button>
          </div>
        </form>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Session & Local Internal PKI</span>
          </div>
          <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div className="kv-grid">
              <div className="kv-label">Session Expires (UTC)</div>
              <div className="kv-value mono">{sessionExpiresAt ?? "—"}</div>
              <div className="kv-label">Idle Timeout</div>
              <div className="kv-value mono">{Math.round(sessionIdleTtlSeconds / 60)} minutes</div>
              <div className="kv-label">Root CA SHA-256</div>
              <div className="kv-value">
                {rootCaFingerprint ? <HashCell value={rootCaFingerprint} /> : "Not configured"}
              </div>
            </div>
            <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
              Root CA stays project-local (<code>.local/pki/root/root-ca.crt</code>). Optional Windows CurrentUser
              import/removal commands:
              <pre
                className="mono"
                style={{
                  marginTop: 6,
                  padding: 8,
                  background: "var(--bg-inset)",
                  border: "1px solid var(--border-subtle)",
                  borderRadius: 4,
                  fontSize: 11,
                  overflowX: "auto",
                }}
              >
                {`certutil -user -addstore Root ".local\\pki\\root\\root-ca.crt"\ncertutil -user -delstore Root "Varmint Internal Root CA"`}
              </pre>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
