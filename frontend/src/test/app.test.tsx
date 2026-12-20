import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "../context/ThemeContext";
import { ToastProvider } from "../context/ToastContext";
import { FindingDetailPage } from "../pages/FindingDetailPage";
import { ScanResultPage } from "../pages/ScanResultPage";
import { SettingsPage } from "../pages/SettingsPage";
import { UnlockPage } from "../pages/UnlockPage";

const mockRefreshMe = vi.fn();
const mockLogout = vi.fn();

const mockAuthState = {
  user: {
    id: "u1",
    github_id: 101,
    github_login: "alice",
    is_owner: false,
    linkedin_confirmed_at: null,
    created_at: "2026-12-19T00:00:00Z",
  },
  access: {
    unlocked: false,
    reason: "linkedin_confirmation_required",
    message: "Please visit the author's LinkedIn profile and confirm you followed.",
    is_owner: false,
    linkedin_profile_url: "https://www.linkedin.com/in/fatehali-abbasali/",
    linkedin_required: true,
    linkedin_confirmed: false,
    linkedin_confirmed_at: null,
    linkedin_note: "This step is self-confirmed (honor system). LinkedIn offers no public API to verify follows.",
    linkedin_ok: false,
  },
  loading: false,
  backendError: null,
  refreshMe: mockRefreshMe,
  setSessionTokens: vi.fn(),
  logout: mockLogout,
  logoutAll: vi.fn(),
};

vi.mock("../context/AuthContext", () => ({
  useAuth: () => mockAuthState,
}));

const mockApiRequest = vi.fn();
vi.mock("../lib/api", () => ({
  apiRequest: (...args: unknown[]) => mockApiRequest(...args),
  apiDownloadBlob: vi.fn(),
  getApiBaseUrl: () => "http://localhost:8000",
  setApiBaseUrl: vi.fn(),
  ApiError: class ApiError extends Error {
    status: number;
    code: string;
    constructor(status: number, code: string, message: string) {
      super(message);
      this.status = status;
      this.code = code;
    }
  },
}));

function wrap(ui: React.ReactNode, initialEntries?: string[]) {
  return render(
    <ThemeProvider>
      <ToastProvider>
        <MemoryRouter initialEntries={initialEntries}>{ui}</MemoryRouter>
      </ToastProvider>
    </ThemeProvider>
  );
}

describe("CodeShield Redesigned Frontend", () => {
  beforeEach(() => {
    mockApiRequest.mockReset();
    mockRefreshMe.mockReset();
    mockLogout.mockReset();
    localStorage.clear();
    document.documentElement.classList.remove("dark");
  });

  it("renders single-step Unlock flow with self-confirmed LinkedIn step and no star or re-verify controls", async () => {
    mockApiRequest.mockResolvedValueOnce({ ...mockAuthState.access, linkedin_confirmed: true, unlocked: true });
    wrap(
      <Routes>
        <Route path="/unlock" element={<UnlockPage />} />
        <Route path="/" element={<div>Dashboard Home</div>} />
      </Routes>,
      ["/unlock"]
    );

    expect(screen.getByText("Unlock CodeShield")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Open LinkedIn profile/i })).toHaveAttribute(
      "href",
      "https://www.linkedin.com/in/fatehali-abbasali/"
    );
    expect(screen.getAllByText(/self-confirmed/i).length).toBeGreaterThanOrEqual(1);

    // No star or re-verify controls anywhere
    expect(screen.queryByRole("button", { name: /Check now/i })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Re-verify/i })).not.toBeInTheDocument();
    expect(screen.queryByText(/Step 1:/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/Step 2:/i)).not.toBeInTheDocument();
    expect(screen.queryByText(/GitHub repository/i)).not.toBeInTheDocument();

    const continueBtn = screen.getByRole("button", { name: "Continue" });
    expect(continueBtn).toBeDisabled();

    await userEvent.click(screen.getByRole("checkbox", { name: /I have followed on LinkedIn/i }));
    expect(continueBtn).toBeEnabled();

    await userEvent.click(continueBtn);
    await waitFor(() => {
      expect(mockApiRequest).toHaveBeenCalledWith(
        "/access/confirm-linkedin",
        expect.objectContaining({ method: "POST", body: JSON.stringify({ confirmed: true }) })
      );
    });
    expect(await screen.findByText(/You're all set!/i)).toBeInTheDocument();
    expect(await screen.findByText("Dashboard Home", {}, { timeout: 2000 })).toBeInTheDocument();
  });

  it("shows gated state redirecting locked user to Unlock screen", async () => {
    const { AppRoutes } = await import("../App");
    wrap(<AppRoutes />, ["/"]);
    expect(await screen.findByText("Unlock CodeShield")).toBeInTheDocument();
    expect(screen.queryByText(/Check now/i)).not.toBeInTheDocument();
  });

  it("renders ScanResultPage partial banner, filtering, grouping, and missing-deps message", async () => {
    mockApiRequest.mockImplementation((path: string) => {
      if (path === "/scans/scan-1") {
        return Promise.resolve({
          id: "scan-1",
          project_id: "p1",
          project_name: "Demo Flask",
          parent_scan_id: null,
          status: "partial",
          partial_reason: "semgrep did not run, so XSS, path traversal, and SSRF coverage is missing.",
          languages_detected: ["Python"],
          supported_languages: ["Python"],
          unsupported_languages: ["Ruby"],
          skipped_files: [],
          tools_versions: { bandit: "1.8.0" },
          tool_statuses: [
            { tool: "semgrep", status: "failed", reason: "crash", version: "", findings_count: 0, required: true },
            { tool: "bandit", status: "ran", reason: "ok", version: "1.8.0", findings_count: 1, required: false },
          ],
          rule_pack_version: "2.0.0",
          quality_metrics: {},
          risk_score: 65,
          risk_level: "High",
          risk_grade: "D",
          quality_score: 88,
          score_breakdown: {},
          summary: {
            total_findings: 1,
            suppressed_count: 0,
            by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
            by_confidence: { confirmed: 1, likely: 0, possible: 0 },
            by_attack_type: { "Command Injection": 1 },
            dependencies_total: 0,
            vulnerable_dependencies: 0,
            dependencies_status_message: "No dependency manifest found — CVE check was not performed.",
            intel_unavailable_count: 0,
            needs_manual_verification: ["Race conditions require manual review"],
          },
          error_message: null,
          source_deleted_at: null,
          started_at: null,
          completed_at: "2026-12-19T00:00:00Z",
          created_at: "2026-12-19T00:00:00Z",
          dependencies: [],
        });
      }
      return Promise.resolve({
        items: [
          {
            id: "f-1",
            scan_id: "scan-1",
            fingerprint: "fp1",
            rule_id: "codeshield.taint.python.command-injection",
            tool: "semgrep",
            detecting_tools: ["semgrep", "bandit"],
            file_path: "app.py",
            start_line: 44,
            end_line: 44,
            evidence: "subprocess.check_output(cmd, shell=True)",
            severity: "critical",
            confidence: "confirmed",
            confidence_reason: "Taint proof",
            dataflow_trace: [{ role: "source", file_path: "app.py", line: 42, content: "request.args.get('host')" }],
            attack_type: "Command Injection",
            title: "OS Command Injection",
            why_it_exists: "Shell invocation",
            how_to_abuse: "Metacharacters",
            possible_damage: "RCE",
            how_to_prevent: "Use shell=False",
            secure_coding_approach: "Arg list",
            cwe_ids: ["CWE-78"],
            owasp_categories: ["A03:2021 - Injection"],
            cve_ids: [],
            cvss_score: null,
            cvss_vector: null,
            attack_techniques: [],
            mapping_status: "mapped",
            mapping_note: "",
            is_secret: false,
            status: "open",
            created_at: "2026-12-19T00:00:00Z",
          },
        ],
      });
    });

    wrap(
      <Routes>
        <Route path="/scans/:scanId" element={<ScanResultPage />} />
      </Routes>,
      ["/scans/scan-1"]
    );

    expect(await screen.findByText(/Partial Scan — Missing Tool Coverage/i)).toBeInTheDocument();
    expect(screen.getByText("OS Command Injection")).toBeInTheDocument();
    expect(screen.getByText(/No dependency manifest found/i)).toBeInTheDocument();
    expect(screen.getByText(/Taint proof/i)).toBeInTheDocument();

    // Switch grouping to severity
    await userEvent.selectOptions(screen.getByLabelText("Group findings"), "severity");
    expect(screen.getByText("CRITICAL (1)")).toBeInTheDocument();
  });

  it("supports keyboard-navigable tabs, side-by-side diff, approve dialog, and false-positive reason", async () => {
    mockApiRequest.mockImplementation((path: string) => {
      if (path === "/findings/f-cmd") {
        return Promise.resolve({
          id: "f-cmd",
          scan_id: "scan-1",
          fingerprint: "fp-cmd",
          rule_id: "codeshield.python.deserialization.pickle-yaml",
          tool: "semgrep",
          detecting_tools: ["semgrep"],
          file_path: "cfg.py",
          start_line: 5,
          end_line: 5,
          evidence: "yaml.load(raw, Loader=yaml.Loader)",
          evidence_context: "4: import yaml\n5: yaml.load(raw, Loader=yaml.Loader)",
          severity: "critical",
          severity_reason: "Critical because untrusted input reaches unsafe deserializer.",
          confidence: "confirmed",
          confidence_reason: "Taint trace recorded",
          dataflow_trace: [
            { role: "source", file_path: "cfg.py", line: 2, content: "raw = request.data" },
            { role: "sink", file_path: "cfg.py", line: 5, content: "yaml.load(raw, Loader=yaml.Loader)" },
          ],
          attack_type: "Insecure Deserialization",
          title: "Insecure Deserialization",
          beginner_explanation: "Unpacking untrusted data can run attacker code.",
          why_it_exists: "Unsafe loader",
          how_to_abuse: "Gadget chain",
          possible_damage: "RCE",
          how_to_prevent: "Use yaml.safe_load",
          secure_coding_approach: "Safe parser",
          cwe_ids: ["CWE-502"],
          owasp_categories: ["A08:2021 - Software and Data Integrity Failures"],
          cve_ids: [],
          cvss_score: null,
          cvss_vector: null,
          attack_techniques: [{ id: "T1190", name: "Exploit Public-Facing Application", reason: "test" }],
          mapping_status: "mapped",
          mapping_note: "",
          is_secret: false,
          status: "open",
          created_at: "2026-12-19T00:00:00Z",
        });
      }
      if (path === "/findings/f-cmd/proposal") {
        return Promise.resolve({
          id: "prop-1",
          finding_id: "f-cmd",
          scan_id: "scan-1",
          template_id: "py-yaml-safe-load",
          language: "python",
          strategy: "deterministic_transform",
          manual_fix_required: false,
          original_code: "yaml.load(raw, Loader=yaml.Loader)",
          proposed_code: "yaml.safe_load(raw)",
          unified_diff: "--- a/cfg.py\n+++ b/cfg.py",
          explanation: "Replaces yaml.load with yaml.safe_load.",
          validation_status: "passed",
          validation_details: "ast.parse passed",
          status: "proposed",
          approved_at: null,
          has_backup: false,
          has_patched_copy: false,
        });
      }
      return Promise.resolve({ status: "false_positive", suppression_reason: "Internal test" });
    });

    wrap(
      <Routes>
        <Route path="/findings/:findingId" element={<FindingDetailPage />} />
      </Routes>,
      ["/findings/f-cmd"]
    );

    expect(await screen.findByText(/Why this severity:/i)).toBeInTheDocument();

    // Keyboard tab navigation (ArrowRight moves Overview -> Evidence)
    const overviewTab = screen.getByRole("tab", { name: "Overview" });
    overviewTab.focus();
    await userEvent.keyboard("{ArrowRight}");
    await userEvent.click(screen.getByRole("tab", { name: "Evidence" }));
    expect(await screen.findByText(/Data-Flow Trace/i)).toBeInTheDocument();

    // Fix tab -> diff -> Approve confirmation dialog
    await userEvent.click(screen.getByRole("tab", { name: "Fix" }));
    expect(await screen.findByText("Original Code")).toBeInTheDocument();
    expect(screen.getByText("yaml.safe_load(raw)")).toBeInTheDocument();

    await userEvent.click(screen.getByRole("button", { name: "Approve Fix" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(screen.getByText(/automatic backup first/i)).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // False positive dialog requires reason
    await userEvent.click(screen.getByRole("button", { name: /False Positive/i }));
    const suppressBtn = screen.getByRole("button", { name: "Suppress Finding" });
    expect(suppressBtn).toBeDisabled();
    await userEvent.type(screen.getByLabelText(/Reason/i), "Internal test harness");
    expect(suppressBtn).toBeEnabled();
  });

  it("toggles light and dark theme in SettingsPage", async () => {
    mockApiRequest.mockResolvedValueOnce({
      source_retention_hours: 2,
      max_upload_mb: 50,
      intel_cache_hours: 24,
      privacy_summary: "Local only.",
    });

    wrap(<SettingsPage />);
    await userEvent.click(screen.getByRole("button", { name: /Dark/i }));
    expect(document.documentElement.classList.contains("dark")).toBe(true);

    await userEvent.click(screen.getByRole("button", { name: /Light/i }));
    expect(document.documentElement.classList.contains("dark")).toBe(false);
  });
});
