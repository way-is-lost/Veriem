import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api, getCsrfToken, setCsrfToken } from "../api/client";
import type { UploadRecordItem } from "../api/types";
import { VerdictBadge } from "../components/VerdictBadge";
import { ThemeProvider, useTheme } from "../context/ThemeContext";
import { AnalyzePage } from "../pages/AnalyzePage";
import { VerifyPage } from "../pages/VerifyPage";

function ThemeHarness() {
  const { choice, resolved, setChoice } = useTheme();
  return (
    <div>
      <span data-testid="choice">{choice}</span>
      <span data-testid="resolved">{resolved}</span>
      <button onClick={() => setChoice("obsidian-dark")}>Switch Obsidian</button>
    </div>
  );
}

function makeFakeUploadRecord(id: string, filename: string, pct: number, label: string): UploadRecordItem {
  return {
    id,
    owner_id: "user-1",
    owner_username: "staff1",
    owner_display_name: "Staff One",
    original_filename: filename,
    detected_mime: "image/png",
    byte_size: 4096,
    width_px: 512,
    height_px: 512,
    sha256_hex: "a".repeat(64),
    enc_alg: "AES-256-GCM",
    created_at: "2026-12-02T12:00:00Z",
    report: {
      id: `rep-${id}`,
      ai_probability: pct / 100,
      ai_percentage: pct,
      verdict_label: label,
      thresholds_json: { very_likely_authentic_max: 15, likely_authentic_max: 35, inconclusive_max: 65, likely_ai_max: 85 },
      advisory_notice: "Supporting forensic evidence only.",
      model_name: "veriem/ensemble-commfor2026-raiw10",
      model_version: "v2-test",
      model_checksum_sha256: "b".repeat(64),
      signature_alg: "ECDSA-P256-SHA256",
      signature_b64: "c2ln",
      signing_cert_serial: "0a",
      signing_cert_fingerprint_sha256: "c".repeat(64),
      created_at: "2026-12-02T12:00:00Z",
      content_domain: "photo",
    },
  };
}

describe("Veriem UI components", () => {
  beforeEach(() => {
    localStorage.clear();
    setCsrfToken(null);
    vi.restoreAllMocks();
    if (!URL.createObjectURL) {
      URL.createObjectURL = vi.fn(() => "blob:mock");
    } else {
      vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:mock");
    }
    if (!URL.revokeObjectURL) {
      URL.revokeObjectURL = vi.fn();
    } else {
      vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => {});
    }
  });

  it("renders VerdictBadge with exact percentage and scale label", () => {
    render(<VerdictBadge percentage={91.23} label="Very Likely AI-Generated" showBar />);
    expect(screen.getByText("91.23%")).toBeInTheDocument();
    expect(screen.getByText("Very Likely AI-Generated")).toBeInTheDocument();
  });

  it("switches neutral dark themes and stores only theme preference under veriem_theme", () => {
    render(
      <ThemeProvider>
        <ThemeHarness />
      </ThemeProvider>
    );
    fireEvent.click(screen.getByText("Switch Obsidian"));
    expect(screen.getByTestId("resolved")).toHaveTextContent("obsidian-dark");
    expect(document.documentElement.getAttribute("data-theme")).toBe("obsidian-dark");
    expect(localStorage.getItem("veriem_theme")).toBe("obsidian-dark");
  });

  it("sends X-CSRF-Token from memory on mutating requests", async () => {
    setCsrfToken("csrf_test_token_123");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ ok: true }), { status: 200, headers: { "Content-Type": "application/json" } })
    );
    await api.changePassword("oldpassword123", "newpassword12345");
    expect(getCsrfToken()).toBe("csrf_test_token_123");
    const [, init] = fetchSpy.mock.calls[0];
    const headers = init?.headers as Headers;
    expect(headers.get("X-CSRF-Token")).toBe("csrf_test_token_123");
  });

  it("supports multi-file batch image uploads on AnalyzePage", async () => {
    vi.spyOn(api, "listUploads").mockResolvedValue({ items: [], total: 0, limit: 6, offset: 0 });
    const uploadSpy = vi
      .spyOn(api, "uploadImage")
      .mockResolvedValueOnce(makeFakeUploadRecord("1", "one.png", 98.4, "Very Likely AI-Generated"))
      .mockResolvedValueOnce(makeFakeUploadRecord("2", "two.png", 2.1, "Very Likely Authentic"));

    const { container } = render(
      <MemoryRouter>
        <AnalyzePage />
      </MemoryRouter>
    );

    const fileInput = container.querySelector('input[type="file"]') as HTMLInputElement;
    expect(fileInput).not.toBeNull();
    expect(fileInput.multiple).toBe(true);

    const f1 = new File(["img1"], "one.png", { type: "image/png" });
    const f2 = new File(["img2"], "two.png", { type: "image/png" });
    fireEvent.change(fileInput, { target: { files: [f1, f2] } });

    await waitFor(() => {
      expect(uploadSpy).toHaveBeenCalledTimes(2);
      expect(screen.getByText(/Batch results \(2\/2 complete\)/i)).toBeInTheDocument();
    });
    expect(screen.getAllByText("98.40%").length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("2.10%")).toBeInTheDocument();
  });

  it("displays 3-row verification pass/fail breakdown on VerifyPage", async () => {
    vi.spyOn(api, "verifyReport").mockResolvedValue({
      overall_valid: false,
      ca_chain: { passed: true, reason: "Valid CA chain" },
      signature: { passed: true, reason: "Signature valid" },
      image_hash: { passed: false, reason: "Image SHA-256 mismatch" },
      report_id: "rep-1",
      upload_id: "up-1",
      signer_subject: "CN=Veriem Report Signing",
      signer_serial_hex: "0a",
      signer_fingerprint_sha256: "f".repeat(64),
      local_record_match: true,
      parsed_payload: null,
    });

    render(
      <MemoryRouter>
        <VerifyPage />
      </MemoryRouter>
    );

    fireEvent.change(screen.getByLabelText(/Signed Report JSON Payload/i), {
      target: { value: '{"schema_version":"1.0"}' },
    });
    fireEvent.click(screen.getByRole("button", { name: /Verify Integrity/i }));

    await waitFor(() => {
      expect(screen.getByText(/VERIFICATION FAILED/i)).toBeInTheDocument();
    });
    expect(screen.getByText("CA Chain & Signing EKU")).toBeInTheDocument();
    expect(screen.getByText("Canonical Signature")).toBeInTheDocument();
    expect(screen.getByText("Image SHA-256 Match")).toBeInTheDocument();
    expect(screen.getByText("Image SHA-256 mismatch")).toBeInTheDocument();
  });
});
