import { Check, ChevronDown, ChevronRight, Copy, Eye, EyeOff, KeyRound } from "lucide-react";
import { FormEvent, useState } from "react";
import { api, ApiError } from "../api/client";
import { HashCell } from "../components/HashCell";
import { IntegrityStatus } from "../components/IntegrityStatus";
import { useAuth } from "../context/AuthContext";
import { THEME_OPTIONS, useTheme } from "../context/ThemeContext";
import { formatTimestamp } from "../utils/format";

const CERTUTIL_COMMANDS = `certutil -user -addstore Root ".local\\pki\\root\\root-ca.crt"\ncertutil -user -delstore Root "Veriem Internal Root CA"`;

export function SettingsPage() {
  const { choice, resolved, setChoice } = useTheme();
  const { sessionExpiresAt, sessionIdleTtlSeconds, rootCaFingerprint } = useAuth();
  const [currentPw, setCurrentPw] = useState("");
  const [newPw, setNewPw] = useState("");
  const [showCurPw, setShowCurPw] = useState(false);
  const [showNewPw, setShowNewPw] = useState(false);
  const [pwMsg, setPwMsg] = useState<string | null>(null);
  const [pwErr, setPwErr] = useState<string | null>(null);
  const [showPkiHelp, setShowPkiHelp] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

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

  const copyCommands = async () => {
    try {
      await navigator.clipboard.writeText(CERTUTIL_COMMANDS);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <>
      <div className="panel">
        <div className="panel-header">
          <span className="panel-title">Appearance</span>
        </div>
        <div className="panel-body">
          <div className="theme-grid">
            {THEME_OPTIONS.map((t) => {
              const p = t.preview;
              const isSelected = choice === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  className={`theme-card ${isSelected ? "selected" : ""}`}
                  onClick={() => setChoice(t.id)}
                  aria-pressed={isSelected}
                >
                  <div
                    className="theme-mini"
                    style={{ background: p.canvas, border: `1px solid ${p.border}` }}
                  >
                    <div
                      className="theme-mini-side"
                      style={{ background: p.sidebar, borderRight: `1px solid ${p.border}` }}
                    >
                      <span style={{ height: 4, width: "75%", borderRadius: 2, background: p.muted, opacity: 0.6 }} />
                      <span style={{ height: 4, width: "60%", borderRadius: 2, background: p.accent }} />
                      <span style={{ height: 4, width: "68%", borderRadius: 2, background: p.muted, opacity: 0.45 }} />
                    </div>
                    <div className="theme-mini-main">
                      <span style={{ height: 5, width: "55%", borderRadius: 2, background: p.text, opacity: 0.85 }} />
                      <div
                        className="theme-mini-card"
                        style={{ background: p.surface, border: `1px solid ${p.border}` }}
                      >
                        <span style={{ height: 4, width: "50%", borderRadius: 2, background: p.muted, opacity: 0.65 }} />
                        <span style={{ height: 6, width: 12, borderRadius: 2, background: p.accent }} />
                      </div>
                    </div>
                  </div>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 6 }}>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>{t.label}</span>
                    {t.id === "system" && isSelected && (
                      <span className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>
                        {resolved}
                      </span>
                    )}
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>{t.mode}</div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      <div className="split-grid">
        <form className="panel" onSubmit={onChangePassword}>
          <div className="panel-header">
            <span className="panel-title">Change Password</span>
          </div>
          <div className="panel-body form-constrained" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            {pwErr && <IntegrityStatus status="fail" message={pwErr} />}
            {pwMsg && <IntegrityStatus status="pass" message={pwMsg} />}
            <div className="field">
              <label className="field-label" htmlFor="cur-pw">
                Current Password
              </label>
              <div className="password-wrap">
                <input
                  id="cur-pw"
                  type={showCurPw ? "text" : "password"}
                  className="input"
                  required
                  value={currentPw}
                  onChange={(e) => setCurrentPw(e.target.value)}
                />
                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowCurPw((prev) => !prev)}
                  aria-label={showCurPw ? "Hide current password" : "Show current password"}
                >
                  {showCurPw ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>
            <div className="field">
              <label className="field-label" htmlFor="nxt-pw">
                New Password (min 12 chars)
              </label>
              <div className="password-wrap">
                <input
                  id="nxt-pw"
                  type={showNewPw ? "text" : "password"}
                  className="input"
                  minLength={12}
                  required
                  value={newPw}
                  onChange={(e) => setNewPw(e.target.value)}
                />
                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowNewPw((prev) => !prev)}
                  aria-label={showNewPw ? "Hide new password" : "Show new password"}
                >
                  {showNewPw ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>
            <div>
              <button type="submit" className="btn btn-primary">
                <KeyRound size={14} /> Update Password
              </button>
            </div>
          </div>
        </form>

        <div className="panel">
          <div className="panel-header">
            <span className="panel-title">Session & Internal PKI</span>
          </div>
          <div className="panel-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
            <div className="kv-grid">
              <div className="kv-label">Session Expires</div>
              <div className="kv-value mono">{formatTimestamp(sessionExpiresAt)}</div>
              <div className="kv-label">Idle Timeout</div>
              <div className="kv-value mono">{Math.round(sessionIdleTtlSeconds / 60)} minutes</div>
              <div className="kv-label">Root CA SHA-256</div>
              <div className="kv-value">
                {rootCaFingerprint ? <HashCell value={rootCaFingerprint} /> : "Not configured"}
              </div>
            </div>

            <div style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: 10 }}>
              <button
                type="button"
                className="disclosure-btn"
                onClick={() => setShowPkiHelp((prev) => !prev)}
                aria-expanded={showPkiHelp}
              >
                {showPkiHelp ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                Windows Root CA Trust Commands (Optional)
              </button>
              {showPkiHelp && (
                <div style={{ marginTop: 8, position: "relative" }}>
                  <pre
                    className="mono"
                    style={{
                      margin: 0,
                      padding: "10px 36px 10px 10px",
                      background: "var(--bg-inset)",
                      border: "1px solid var(--border-subtle)",
                      borderRadius: 5,
                      fontSize: 11,
                      overflowX: "auto",
                    }}
                  >
                    {CERTUTIL_COMMANDS}
                  </pre>
                  <button
                    type="button"
                    className="icon-btn"
                    style={{ position: "absolute", top: 6, right: 6 }}
                    onClick={() => void copyCommands()}
                    aria-label="Copy certutil commands"
                    title="Copy commands"
                  >
                    {copiedCmd ? <Check size={12} /> : <Copy size={12} />}
                  </button>
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
