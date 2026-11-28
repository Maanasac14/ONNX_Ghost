export type ScanStatus = 'SAFE' | 'INFECTED';

export interface HexDumpLine {
  offset: number;
  hex: string[];
  ascii: string;
  highlightStart?: number;
  highlightEnd?: number;
}

export interface MitreAttackTechnique {
  id: string;
  name: string;
  tactic: string;
  url: string;
}

export interface CorruptedSegment {
  text: string;
  offset: number;
  length: number;
}

export interface ByteCorruptionStats {
  totalCorruptedBytes: number;
  fileSize: number;
  percent: string;
  count: number;
  matches: CorruptedSegment[];
}

export interface ScanEvidence {
  byte_offset: number | null;
  raw_string: string | null;
  domain: string;
  expected_domain: string;
  op_type?: string | null;
  node_name?: string | null;
  location?: string | null;
  matched_signatures: string[];
  gemini_explanation: string | null;
  gemini_error?: string | null;
  mitre_atlas_id: string;
  mitre_atlas_name: string;
  hex_context: HexDumpLine[];
}

export interface NodeSummary {
  index: number;
  name: string;
  op_type: string;
  domain: string;
  doc_string?: string;
  suspicious: boolean;
  reason?: string;
}

export interface MetadataEntry {
  key: string;
  value: string;
  suspicious: boolean;
}

export interface ScanFinding {
  id: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  category: 'PAYLOAD_INJECTION' | 'DOMAIN_ANOMALY' | 'SUSPICIOUS_OP' | 'METADATA_INJECTION';
  location: string;
  detail: string;
  byte_offset: number | null;
  mitre_atlas_id: string;
}

export interface ScanResult {
  status: ScanStatus;
  file_name: string;
  sha256: string;
  file_size: number;
  ir_version: number | null;
  producer_name: string | null;
  graph_name: string | null;
  nodes_scanned: number;
  malicious_nodes: number;
  snyk_result: 'SAFE';
  snyk_detail: string;
  evidence: ScanEvidence;
  byte_corruption: ByteCorruptionStats;
  mitre_attacks: MitreAttackTechnique[];
  findings: ScanFinding[];
  nodes: NodeSummary[];
  metadata_props: MetadataEntry[];
  scan_duration_ms: number;
}

export interface DemoModelInfo {
  id: 'clean' | 'infected';
  label: string;
  file_name: string;
  description: string;
  sha256: string;
  file_size: number;
  nodes_count: number;
  expected_status: ScanStatus;
  architecture: string;
}
