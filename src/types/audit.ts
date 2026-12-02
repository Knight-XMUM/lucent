export type AuditSourceKind =
  | "claudeCodeSession"
  | "codexSession"
  | "claudeMcpConfig"
  | "projectMcpConfig"
  | "cursorMcpConfig";

export type AuditSeverity = "high" | "medium" | "low";

export type AuditFindingCategory =
  | "sessionSecretLeak"
  | "mcpUnpinnedVersion"
  | "mcpBroadPermission"
  | "mcpUnknownSource";

export interface AuditFinding {
  id: string;
  sourceKind: AuditSourceKind;
  category: AuditFindingCategory;
  severity: AuditSeverity;
  ruleId: string;
  titleZh: string;
  titleEn: string;
  filePath: string;
  lineNumber: number;
  maskedPreview: string;
  contextHint: string;
  remediationZh: string;
  remediationEn: string;
  detectedAtMs: number;
  dismissed: boolean;
}

export interface AuditSummary {
  totalFindings: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  leakedSessionCount: number;
  mcpIssueCount: number;
  scannedSessionFiles: number;
  scannedMcpFiles: number;
}

export interface AuditReport {
  scannedAtMs: number;
  lookbackDays: number;
  durationMs: number;
  summary: AuditSummary;
  findings: AuditFinding[];
}
