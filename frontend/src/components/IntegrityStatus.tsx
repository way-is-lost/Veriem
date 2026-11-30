import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";

export function IntegrityStatus({
  status,
  message,
}: {
  status: "pass" | "fail" | "warning";
  message: string;
}) {
  if (status === "pass") {
    return (
      <div className="alert-banner ok">
        <CheckCircle2 size={16} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>{message}</span>
      </div>
    );
  }
  if (status === "warning") {
    return (
      <div className="alert-banner warn">
        <AlertTriangle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
        <span>{message}</span>
      </div>
    );
  }
  return (
    <div className="alert-banner danger">
      <ShieldAlert size={16} style={{ flexShrink: 0, marginTop: 1 }} />
      <span>{message}</span>
    </div>
  );
}
