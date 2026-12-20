export interface UserInfo {
  id: string;
  github_id: number;
  github_login: string;
  is_owner: boolean;
  linkedin_confirmed_at: string | null;
  created_at: string;
}

export interface AccessStatus {
  unlocked: boolean;
  reason: string;
  message: string;
  is_owner: boolean;
  linkedin_profile_url: string;
  linkedin_required: boolean;
  linkedin_confirmed: boolean;
  linkedin_confirmed_at: string | null;
  linkedin_note: string;
  linkedin_ok: boolean;
}

export interface ToolStatus {
  tool: string;
  status: "ran" | "failed" | "skipped" | "timed_out" | string;
  reason: string;
  version: string;
  findings_count: number;
  raw_count?: number;
  final_count?: number;
  required: boolean;
}

export interface CheckedValidationItem {
  file_path: string;
  line: number;
  guard_line?: number;
  guard_code?: string;
  rule_id: string;
  cwe_ids: string[];
  reason: string;
}

export interface MappingProvenanceRecord {
  cwe_id: string;
  owasp: string;
  provenance: string;
  provenance_label: string;
  rationale: string;
}

export interface LanguageRemediation {
  language: string;
  vulnerable_example?: string;
  secure_example?: string;
  why_safe?: string;
  common_mistakes?: string;
  how_to_verify?: string;
}

export interface DependencyMeta {
  package_name: string;
  package_version: string;
  ecosystem: string;
  manifest_file: string;
  line_number: number;
  is_direct: boolean;
  advisory_count: number;
  all_advisory_ids: string[];
  all_cve_ids: string[];
  combined_fixed_version: string | null;
  upgrade_recommendation?: string;
  nvd_status?: string;
  per_advisory: Array<{
    id: string;
    cve_ids: string[];
    severity: string;
    cvss_score: number | null;
    cvss_vector: string | null;
    fixed_version: string | null;
    summary: string;
  }>;
  data_source: string;
  intelligence_timestamp: string;
  reachability_note: string;
}

export interface DataflowStep {
  role: "source" | "intermediate" | "sink" | string;
  file_path: string;
  line: number;
  content: string;
}

export interface RelatedNote {
  rule_id: string;
  tool: string;
  severity: string;
  line: number;
  title: string;
  note: string;
}

export interface FixPriorityItem {
  id: string;
  fingerprint: string;
  title: string;
  severity: string;
  confidence: string;
  file_path: string;
  start_line: number;
  severity_reason: string;
}

export interface DependencyInfo {
  id?: string;
  manifest_file: string;
  ecosystem: string;
  package_name: string;
  package_version: string;
  line_number?: number;
  unresolved_reason?: string | null;
  is_direct?: boolean;
  intel_status: string;
  vulnerabilities: Array<{
    osv_id: string;
    cve_ids: string[];
    summary: string;
    affected_versions: string;
    fixed_version: string | null;
    recommended_upgrade: string;
    cvss_score: number | null;
    cvss_vector: string | null;
    severity: string;
    source: string;
  }>;
}

export interface ScanSummary {
  total_findings: number;
  suppressed_count?: number;
  by_severity: Record<string, number>;
  by_confidence: Record<string, number>;
  by_attack_type: Record<string, number>;
  fix_these_first?: FixPriorityItem[];
  dependencies_total: number;
  dependencies_pinned?: number;
  dependencies_unresolved?: number;
  unresolved_items?: Array<{
    manifest_file: string;
    line_number: number;
    ecosystem: string;
    package_name: string;
    package_version: string;
    reason: string;
  }>;
  vulnerable_dependencies: number;
  dependencies_status_message?: string;
  intel_unavailable_count: number;
  needs_manual_verification: string[];
}

export interface ScanItem {
  id: string;
  project_id: string;
  project_name: string;
  parent_scan_id: string | null;
  status: string;
  languages_detected: string[];
  supported_languages: string[];
  unsupported_languages: string[];
  skipped_files: Array<{ path: string; reason: string }>;
  tools_versions: Record<string, string>;
  tool_statuses?: ToolStatus[];
  checked_validations?: CheckedValidationItem[];
  not_checked_classes?: Record<string, string[]>;
  partial_reason?: string | null;
  rule_pack_version: string;
  quality_metrics: Record<string, unknown>;
  risk_score: number | null;
  risk_level?: string | null;
  risk_grade?: string | null;
  quality_score: number | null;
  score_breakdown: {
    risk_score_formula?: string;
    quality_score_formula?: string;
    quality_penalties?: Record<string, number>;
    optimization_suggestions?: string[];
  };
  summary: ScanSummary;
  rescan_comparison?: {
    disclaimer: string;
    no_longer_detected_count: number;
    still_present_count: number;
    new_findings_count: number;
  } | null;
  error_message: string | null;
  source_deleted_at: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  dependencies?: DependencyInfo[];
}

export interface FindingItem {
  id: string;
  scan_id: string;
  fingerprint: string;
  group_key?: string;
  rule_id: string;
  rule_ids?: string[];
  tool: string;
  detecting_tools?: string[];
  file_path: string;
  start_line: number;
  end_line: number;
  evidence: string;
  evidence_context?: string;
  severity: string;
  severity_reason?: string;
  impact_class?: string;
  confidence: string;
  confidence_reason: string;
  dataflow_trace?: DataflowStep[];
  related_notes?: RelatedNote[];
  attack_type: string;
  title: string;
  beginner_explanation?: string;
  why_it_exists: string;
  how_to_abuse: string;
  possible_damage: string;
  how_to_prevent: string;
  secure_coding_approach: string;
  code_examples?: Record<string, string>;
  language_remediation?: LanguageRemediation | null;
  cwe_ids: string[];
  owasp_categories: string[];
  mapping_provenance?: MappingProvenanceRecord[];
  cve_ids: string[];
  cvss_score: number | null;
  cvss_vector: string | null;
  dependency_meta?: DependencyMeta | null;
  attack_techniques: Array<{ id: string; name: string; tactic?: string; reason: string; source?: string }>;
  mapping_status: string;
  mapping_note: string;
  is_secret: boolean;
  status?: "open" | "fixed" | "false_positive" | string;
  suppression_reason?: string | null;
  created_at: string;
}

export interface RemediationProposal {
  id: string;
  finding_id: string;
  scan_id: string;
  template_id: string;
  language: string;
  strategy: string;
  manual_fix_required: boolean;
  original_code: string;
  proposed_code: string;
  unified_diff: string;
  explanation: string;
  validation_status: string;
  validation_details: string;
  status: string;
  approved_at: string | null;
  has_backup: boolean;
  has_patched_copy: boolean;
  note?: string;
}

export interface DashboardData {
  total_scans: number;
  completed_scans: number;
  supported_languages: string[];
  latest_scan: ScanItem | null;
  recent_scans: ScanItem[];
  trends: Array<{
    scan_id: string;
    project_name: string;
    date: string;
    risk_score: number | null;
    risk_level?: string | null;
    risk_grade?: string | null;
    quality_score: number | null;
    total_findings: number;
  }>;
}
