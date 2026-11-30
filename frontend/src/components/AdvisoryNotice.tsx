import { Info } from "lucide-react";

export function AdvisoryNotice({ text }: { text: string }) {
  return (
    <div className="alert-banner info" role="note">
      <Info size={16} style={{ flexShrink: 0, marginTop: 1 }} />
      <div>
        <strong>Forensic Advisory:</strong> {text}
      </div>
    </div>
  );
}
