import { Upload } from "lucide-react";
import { DragEvent, useId, useRef, useState } from "react";

interface FileDropzoneProps {
  accept?: string;
  multiple?: boolean;
  compact?: boolean;
  disabled?: boolean;
  title: string;
  subtitle?: string;
  rightMeta?: string;
  onFiles: (files: File[]) => void;
}

export function FileDropzone({
  accept,
  multiple = false,
  compact = false,
  disabled = false,
  title,
  subtitle,
  rightMeta,
  onFiles,
}: FileDropzoneProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const inputId = useId();
  const [dragging, setDragging] = useState(false);

  const emit = (fileList: FileList | null) => {
    if (!fileList || fileList.length === 0) return;
    const files = Array.from(fileList);
    onFiles(multiple ? files : files.slice(0, 1));
  };

  const onDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setDragging(false);
    if (!disabled) {
      emit(e.dataTransfer.files);
    }
  };

  const handleOpen = () => {
    if (!disabled) inputRef.current?.click();
  };

  return (
    <div
      className={`dropzone ${compact ? "dropzone-compact" : ""} ${dragging ? "dragging" : ""}`}
      onClick={handleOpen}
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
      role="button"
      tabIndex={disabled ? -1 : 0}
      aria-label={title}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          handleOpen();
        }
      }}
    >
      <input
        id={inputId}
        ref={inputRef}
        type="file"
        accept={accept}
        multiple={multiple}
        disabled={disabled}
        style={{ display: "none" }}
        onChange={(e) => {
          emit(e.target.files);
          e.target.value = "";
        }}
      />

      {compact ? (
        <>
          <div style={{ display: "flex", alignItems: "center", gap: 10, minWidth: 0 }}>
            <Upload size={15} style={{ color: "var(--accent)", flexShrink: 0 }} />
            <div style={{ minWidth: 0 }}>
              <div style={{ fontWeight: 500, fontSize: 12.5 }}>{title}</div>
              {subtitle && (
                <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 1 }}>{subtitle}</div>
              )}
            </div>
          </div>
          {rightMeta && (
            <span className="btn btn-sm" style={{ pointerEvents: "none" }}>
              {rightMeta}
            </span>
          )}
        </>
      ) : (
        <>
          <Upload size={22} style={{ color: "var(--accent)", marginBottom: 8 }} />
          <div style={{ fontWeight: 600, fontSize: 13.5 }}>{title}</div>
          {subtitle && (
            <div style={{ fontSize: 12, color: "var(--text-muted)", marginTop: 4 }}>{subtitle}</div>
          )}
        </>
      )}
    </div>
  );
}
