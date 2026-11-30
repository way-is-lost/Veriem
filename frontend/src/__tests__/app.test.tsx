import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { api, getCsrfToken, setCsrfToken } from "../api/client";
import { VerdictBadge } from "../components/VerdictBadge";
import { ThemeProvider, useTheme } from "../context/ThemeContext";
import { VerifyPage } from "../pages/VerifyPage";

function ThemeHarness() {
  const { choice, resolved, setChoice } = useTheme();
  return (
    <div>
      <span data-testid="choice">{choice}</span>
      <span data-testid="resolved">{resolved}</span>
      <button onClick={() => setChoice("kanagawa-dark")}>Switch Kanagawa</button>
    </div>
  );
}

describe("Varmint UI components", () => {
  beforeEach(() => {
    localStorage.clear();
    setCsrfToken(null);
    vi.restoreAllMocks();
  });

  it("renders VerdictBadge with exact percentage and scale label", () => {
    render(<VerdictBadge percentage={91.23} label="Very Likely AI-Generated" showBar />);
    expect(screen.getByText("91.23%")).toBeInTheDocument();
    expect(screen.getByText("Very Likely AI-Generated")).toBeInTheDocument();
  });

  it("switches themes and stores only theme preference in localStorage", () => {
    render(
      <ThemeProvider>
        <ThemeHarness />
      </ThemeProvider>
    );
    fireEvent.click(screen.getByText("Switch Kanagawa"));
    expect(screen.getByTestId("resolved")).toHaveTextContent("kanagawa-dark");
    expect(document.documentElement.getAttribute("data-theme")).toBe("kanagawa-dark");
    expect(localStorage.getItem("varmint_theme")).toBe("kanagawa-dark");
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

  it("displays 3-row verification pass/fail breakdown on VerifyPage", async () => {
    vi.spyOn(api, "verifyReport").mockResolvedValue({
      overall_valid: false,
      ca_chain: { passed: true, reason: "Valid CA chain" },
      signature: { passed: true, reason: "Signature valid" },
      image_hash: { passed: false, reason: "Image SHA-256 mismatch" },
      report_id: "rep-1",
      upload_id: "up-1",
      signer_subject: "CN=Varmint Report Signing",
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
    fireEvent.click(screen.getByRole("button", { name: /Verify Cryptographic Integrity/i }));

    await waitFor(() => {
      expect(screen.getByText(/VERIFICATION FAILED/i)).toBeInTheDocument();
    });
    expect(screen.getByText("CA Chain & Signing EKU")).toBeInTheDocument();
    expect(screen.getByText("Canonical Signature")).toBeInTheDocument();
    expect(screen.getByText("Image SHA-256 Match")).toBeInTheDocument();
    expect(screen.getByText("Image SHA-256 mismatch")).toBeInTheDocument();
  });
});
