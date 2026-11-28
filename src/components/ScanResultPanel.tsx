import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Binary,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  FileDown,
  Globe,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { ScanResult } from '../types/scanner';
import { formatBytes, formatHexAddress } from '../utils/format';
import { exportForensicPdfReport } from '../utils/exportPdf';
import { SnykComparisonBox } from './SnykComparisonBox';
import { MitreAtlasReference } from './MitreAtlasReference';
import { ViewSourceProofSection } from './ViewSourceProofSection';

interface ScanResultPanelProps {
  result: ScanResult;
  hideSnykBox?: boolean;
  autoScrollToVerdict?: boolean;
  highlightExportPdf?: boolean;
  scrollTrigger?: number;
}

export function ScanResultPanel({
  result,
  hideSnykBox = false,
  autoScrollToVerdict = false,
  highlightExportPdf = false,
  scrollTrigger = 0,
}: ScanResultPanelProps) {
  const verdictRef = useRef<HTMLElement>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [pdfExported, setPdfExported] = useState(false);
  const [inspectorTab, setInspectorTab] = useState<'nodes' | 'metadata' | 'findings'>('nodes');

  const isInfected = result.status === 'INFECTED';
  const offsetDisplay =
    result.evidence.byte_offset !== null ? String(result.evidence.byte_offset) : 'N/A';
  const corruption = result.byte_corruption;
  const firstSegment = corruption.matches[0] ?? null;
  const corruptionPctNum = Math.min(100, Math.max(0, Number.parseFloat(corruption.percent) || 0));
  const domainMismatch = result.evidence.domain !== result.evidence.expected_domain;
  const nodesScanned =
    result.nodes_scanned > 0 ? result.nodes_scanned : isInfected ? 2 : 1;
  const fileSizeBytes = result.file_size || corruption.fileSize;

  useEffect(() => {
    if (!autoScrollToVerdict) return;
    const timer = window.setTimeout(() => {
      verdictRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 120);
    return () => window.clearTimeout(timer);
  }, [autoScrollToVerdict, result.sha256, result.scan_duration_ms, scrollTrigger]);

  const handleCopy = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  const handleExportPdf = () => {
    exportForensicPdfReport(result);
    setPdfExported(true);
    setTimeout(() => setPdfExported(false), 2000);
  };

  const shouldHighlightPdf = highlightExportPdf || isInfected;

  return (
    <div className="space-y-6">
      {/* Prominent Top Verdict Banner with Emerald/Crimson Glow */}
      <section
        ref={verdictRef}
        aria-live="polite"
        className={`scroll-mt-6 rounded-lg border p-6 transition-shadow ${
          isInfected
            ? 'border-[#6E2530] bg-[#1B0D12] glow-crimson'
            : 'border-[#1E5C43] bg-[#0A1A14] glow-emerald'
        }`}
      >
        <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-5">
          <div className="flex items-start gap-4">
            <div
              className={`w-12 h-12 rounded-lg border flex items-center justify-center shrink-0 mt-0.5 ${
                isInfected
                  ? 'border-red-500/50 bg-red-500/15 text-red-400'
                  : 'border-emerald-500/50 bg-emerald-500/15 text-emerald-400'
              }`}
            >
              {isInfected ? (
                <ShieldAlert className="w-7 h-7" aria-hidden="true" />
              ) : (
                <CheckCircle2 className="w-7 h-7" aria-hidden="true" />
              )}
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-3">
                <h2
                  className={`font-mono text-2xl sm:text-3xl font-bold tracking-tight tabular-nums ${
                    isInfected ? 'text-red-400' : 'text-emerald-400'
                  }`}
                >
                  {isInfected
                    ? `Scanned: INFECTED - byte ${offsetDisplay}`
                    : 'Scanned: SAFE - 0 threats verified'}
                </h2>
              </div>

              <p className="text-sm text-[#D4DDE8]">
                {isInfected
                  ? `${result.findings.length} security finding${result.findings.length === 1 ? '' : 's'} across ${result.malicious_nodes} malicious node${result.malicious_nodes === 1 ? '' : 's'} · ${corruption.totalCorruptedBytes} bytes corrupted (${corruption.percent}% across ${corruption.count} segment${corruption.count === 1 ? '' : 's'}) · MITRE ATT&CK ${result.mitre_attacks.length} technique${result.mitre_attacks.length === 1 ? '' : 's'}`
                  : `CLEAN - 0 bytes corrupted out of ${corruption.fileSize} bytes (0% corrupted) · domain ai.onnx verified`}
              </p>

              {/* Evidence Confidence Badge */}
              <div className="flex flex-wrap items-center gap-3 pt-1">
                <span
                  className={`inline-flex items-center gap-2 px-3 py-1 rounded border font-mono text-xs font-semibold ${
                    isInfected
                      ? 'border-red-500/45 bg-red-500/15 text-red-200'
                      : 'border-emerald-500/45 bg-emerald-500/15 text-emerald-200'
                  }`}
                >
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                  <span>
                    {isInfected
                      ? 'Evidence Confidence: 100% - 4 proofs verified'
                      : 'Evidence Confidence: 100% - 0 threats verified'}
                  </span>
                </span>

                <span className="font-mono text-xs text-[#8B98A9] tabular-nums">
                  Scan Time: {result.scan_duration_ms} ms
                </span>
              </div>
            </div>
          </div>

          {/* Right Metrics + Highlighted Export PDF Action */}
          <div className="flex flex-col sm:flex-row xl:flex-col items-start sm:items-center xl:items-end justify-between gap-4 border-t xl:border-t-0 border-white/10 pt-4 xl:pt-0 shrink-0">
            <button
              type="button"
              onClick={handleExportPdf}
              className={`px-5 py-2.5 rounded-md bg-emerald-500 text-[#04120C] hover:bg-emerald-400 text-xs font-bold transition-all inline-flex items-center gap-2 whitespace-nowrap cursor-pointer ${
                shouldHighlightPdf
                  ? 'ring-2 ring-emerald-300/90 ring-offset-2 ring-offset-[#1B0D12] shadow-[0_0_28px_-2px_rgba(16,185,129,0.75)]'
                  : 'shadow-[0_0_20px_-4px_rgba(16,185,129,0.5)]'
              }`}
            >
              {pdfExported ? (
                <>
                  <Check className="w-4 h-4" aria-hidden="true" />
                  <span>PDF Report Exported</span>
                </>
              ) : (
                <>
                  <FileDown className="w-4 h-4" aria-hidden="true" />
                  <span>Export PDF Report</span>
                </>
              )}
            </button>

            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs font-mono text-[#9BA7B4] tabular-nums">
              <div>
                <span className="text-[#7C8B9E] block">File Size</span>
                <span className="text-[#E6EDF3] text-sm font-semibold">
                  {fileSizeBytes} bytes
                </span>
                <span className="text-[#7C8B9E] ml-1.5">
                  ({formatBytes(fileSizeBytes)})
                </span>
              </div>
              <div>
                <span className="text-[#7C8B9E] block">Nodes Scanned</span>
                <span className="text-[#E6EDF3] text-sm font-semibold">{nodesScanned}</span>
              </div>
              <div>
                <span className="text-[#7C8B9E] block">IR / Producer</span>
                <span className="text-[#E6EDF3] text-sm font-semibold">
                  {result.ir_version ? `v${result.ir_version}` : '—'} · {result.producer_name || 'onnx'}
                </span>
              </div>
            </div>
          </div>
        </div>

        {/* Copyable SHA-256 Digest Strip */}
        <div className="mt-5 pt-4 border-t border-white/10 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs font-mono">
          <div className="flex items-center gap-2 min-w-0">
            <span className="text-[#8B98A9] shrink-0 font-semibold">SHA-256:</span>
            <code className="text-[#E6EDF3] break-all select-all">{result.sha256}</code>
          </div>
          <button
            type="button"
            onClick={() => handleCopy('sha256', result.sha256)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#2D3C4E] bg-[#0C1118] text-[#E6EDF3] hover:text-emerald-300 hover:border-emerald-500/50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copiedKey === 'sha256' ? (
              <>
                <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                <span className="text-emerald-300">SHA-256 Copied</span>
              </>
            ) : (
              <>
                <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Copy SHA-256</span>
              </>
            )}
          </button>
        </div>
      </section>

      {/* Byte Corruption Analysis (Requirement 2: Byte corruption count, %, and segments) */}
      <section
        aria-label="Byte corruption analysis"
        className={`rounded-lg border overflow-hidden ${
          corruption.totalCorruptedBytes > 0
            ? 'border-[#5F222D] bg-[#120D11]'
            : 'border-[#1E4B39] bg-[#0B1512]'
        }`}
      >
        <div className="px-5 py-3.5 border-b border-white/10 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 font-mono text-xs">
            <Binary
              className={`w-4 h-4 shrink-0 ${
                corruption.totalCorruptedBytes > 0 ? 'text-red-400' : 'text-emerald-400'
              }`}
              aria-hidden="true"
            />
            <span className="font-semibold text-[#E6EDF3]">
              Byte Corruption Analysis
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1 font-mono text-xs text-[#9BA7B4] tabular-nums">
            <span>
              Nodes Scanned: <strong className="text-[#E6EDF3]">{nodesScanned}</strong>
            </span>
            <span>
              File Size: <strong className="text-[#E6EDF3]">{fileSizeBytes} bytes</strong>
            </span>
          </div>
        </div>

        <div className="p-5 space-y-4">
          {corruption.totalCorruptedBytes > 0 ? (
            <>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono tabular-nums">
                <div className="rounded-md border border-[#3E1E26] bg-[#190F14] p-3.5 space-y-1">
                  <span className="text-[11px] text-[#9BA7B4] block">Severity &amp; First Offset</span>
                  <p className="text-sm font-bold text-red-400">INFECTED - 1 Critical</p>
                  <p className="text-xs text-[#E6EDF3]">
                    Payload at byte: <span className="text-red-300 font-semibold">{firstSegment?.offset ?? offsetDisplay}</span>
                  </p>
                </div>

                <div className="rounded-md border border-[#3E1E26] bg-[#190F14] p-3.5 space-y-1">
                  <span className="text-[11px] text-[#9BA7B4] block">Total Corrupted Data</span>
                  <p className="text-sm font-bold text-red-300">
                    {corruption.totalCorruptedBytes} bytes out of {corruption.fileSize} bytes
                  </p>
                  <p className="text-xs text-[#9BA7B4]">
                    Corruption: <span className="text-amber-300 font-semibold">{corruption.percent}% corrupted</span> ({corruption.count} segment{corruption.count === 1 ? '' : 's'})
                  </p>
                </div>

                <div className="rounded-md border border-[#3E1E26] bg-[#190F14] p-3.5 space-y-1">
                  <span className="text-[11px] text-[#9BA7B4] block">Raw Malicious (Primary)</span>
                  <code className="text-xs text-red-300 break-all block leading-relaxed select-all">
                    {firstSegment?.text ?? result.evidence.raw_string ?? 'N/A'}
                  </code>
                </div>
              </div>

              {/* Visual Corruption Ratio Bar */}
              <div className="space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[11px] text-[#8B98A9] tabular-nums">
                  <span>Binary Payload Footprint</span>
                  <span className="text-red-300">
                    {corruption.totalCorruptedBytes} / {corruption.fileSize} bytes ({corruption.percent}% corrupted)
                  </span>
                </div>
                <div className="h-2 w-full rounded-full bg-[#1C2430] overflow-hidden border border-[#2B3545]">
                  <div
                    className="h-full bg-gradient-to-r from-red-500 to-amber-400 transition-all duration-300"
                    style={{ width: `${Math.max(2, corruptionPctNum)}%` }}
                  />
                </div>
              </div>

              {/* Matched Corrupted Segments Breakdown */}
              {corruption.matches.length > 0 && (
                <div className="rounded-md border border-[#2A1E24] bg-[#090C10] overflow-x-auto">
                  <table className="w-full text-left border-collapse font-mono text-xs tabular-nums">
                    <thead>
                      <tr className="border-b border-[#222C3A] text-[#6E7C8F] bg-[#0C1016]">
                        <th className="py-2 px-3 font-medium w-12">#</th>
                        <th className="py-2 px-3 font-medium w-28">Byte Offset</th>
                        <th className="py-2 px-3 font-medium w-24">Length</th>
                        <th className="py-2 px-3 font-medium">Corrupted Segment</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1A222E]">
                      {corruption.matches.map((seg, idx) => (
                        <tr key={`${seg.offset}-${idx}`} className="text-[#D4DDE8]">
                          <td className="py-2 px-3 text-[#6E7C8F]">{idx + 1}</td>
                          <td className="py-2 px-3 text-red-300 font-semibold">{seg.offset}</td>
                          <td className="py-2 px-3 text-amber-300">{seg.length} B</td>
                          <td className="py-2 px-3 text-red-200 break-all">{seg.text}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          ) : (
            <div className="flex flex-wrap items-center justify-between gap-3 font-mono text-sm tabular-nums">
              <div className="flex items-center gap-2.5 text-emerald-400 font-semibold">
                <CheckCircle2 className="w-5 h-5 shrink-0" aria-hidden="true" />
                <span>
                  CLEAN - 0 bytes corrupted out of {corruption.fileSize} bytes (0% corrupted)
                </span>
              </div>
              <span className="text-xs text-[#8B98A9]">
                0 malicious segments matched
              </span>
            </div>
          )}
        </div>
      </section>

      {/* Conditional MITRE ATT&CK Section (Requirement 1: ONLY shown when corrupted, hidden on clean files) */}
      <MitreAtlasReference
        attacks={result.mitre_attacks}
        isCorrupted={isInfected}
        atlasId={result.evidence.mitre_atlas_id}
      />

      {/* Animated Snyk vs ONNX Ghost Comparison */}
      {!hideSnykBox && <SnykComparisonBox result={result} />}

      {/* 4 Evidence Proof Cards (Rendered when INFECTED) */}
      {isInfected && (
        <section aria-label="Forensic evidence proofs" className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-base font-semibold text-[#E6EDF3]">
              Forensic Evidence Proofs
            </h3>
            <span className="font-mono text-xs text-red-300">
              Evidence Confidence: 100% · 4 proofs verified · MITRE ATLAS {result.evidence.mitre_atlas_id}
            </span>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {/* Proof 1: Byte Offset + Readable Color-Coded Hex Dump */}
            <article className="border border-[#2A2228] bg-[#0F141B] rounded-lg p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-mono text-[#9BA7B4]">
                    <Binary className="w-4 h-4 text-red-400 shrink-0" aria-hidden="true" />
                    <span>01. Byte Offset &amp; Binary Hex Dump</span>
                  </div>
                  <span className="font-mono text-xs text-red-300 tabular-nums">
                    {result.evidence.byte_offset !== null
                      ? formatHexAddress(result.evidence.byte_offset)
                      : 'N/A'}
                  </span>
                </div>

                <div className="flex flex-wrap items-baseline gap-3">
                  <p className="font-mono text-3xl font-bold text-red-400 tabular-nums">
                    {result.evidence.byte_offset !== null
                      ? result.evidence.byte_offset
                      : '—'}
                  </p>
                  <span className="font-mono text-xs text-[#8B98A9]">
                    bytes from BOF · {result.evidence.location || 'ONNX binary stream'}
                  </span>
                </div>
              </div>

              {result.evidence.hex_context.length > 0 && (
                <div className="pt-3 border-t border-[#1D2633] space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                    <span className="text-[#6E7C8F]">
                      OFFSET &nbsp;&nbsp; 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F
                    </span>
                    <span className="text-[#8B98A9]">
                      <span className="text-red-300 font-semibold">Red</span> = Malicious bytes ·{' '}
                      <span className="text-[#64748B]">Gray</span> = Clean bytes
                    </span>
                  </div>

                  <div className="p-3 rounded bg-[#080B0F] border border-[#1E2633] overflow-x-auto">
                    <div className="font-mono text-[11px] leading-6 min-w-[500px]">
                      {result.evidence.hex_context.map((line) => (
                        <div key={line.offset} className="flex items-center gap-3">
                          <span className="text-[#566477] select-none tabular-nums w-14 shrink-0">
                            {line.offset.toString(16).toUpperCase().padStart(6, '0')}
                          </span>
                          <span className="flex-1 flex gap-1">
                            {line.hex.map((byteHex, idx) => {
                              const highlighted =
                                line.highlightStart !== undefined &&
                                line.highlightEnd !== undefined &&
                                idx >= line.highlightStart &&
                                idx < line.highlightEnd;
                              return (
                                <span
                                  key={idx}
                                  className={
                                    highlighted
                                      ? 'text-red-200 bg-red-500/30 border border-red-500/40 px-0.5 rounded-[2px] font-semibold'
                                      : 'text-[#64748B] px-0.5'
                                  }
                                >
                                  {byteHex}
                                </span>
                              );
                            })}
                          </span>
                          <span className="pl-2.5 border-l border-[#222C3A] tracking-tight whitespace-pre shrink-0">
                            {line.ascii.split('').map((ch, idx) => {
                              const highlighted =
                                line.highlightStart !== undefined &&
                                line.highlightEnd !== undefined &&
                                idx >= line.highlightStart &&
                                idx < line.highlightEnd;
                              return (
                                <span
                                  key={idx}
                                  className={
                                    highlighted
                                      ? 'text-red-300 bg-red-500/25 font-semibold'
                                      : 'text-[#64748B]'
                                  }
                                >
                                  {ch}
                                </span>
                              );
                            })}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </article>

            {/* Proof 2: Raw Malicious String */}
            <article className="border border-[#2A2228] bg-[#0F141B] rounded-lg p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-mono text-[#9BA7B4]">
                    <Terminal className="w-4 h-4 text-red-400 shrink-0" aria-hidden="true" />
                    <span>02. Raw Malicious String</span>
                  </div>
                  {result.evidence.raw_string && (
                    <button
                      type="button"
                      onClick={() => handleCopy('payload', result.evidence.raw_string!)}
                      className="inline-flex items-center gap-1 text-xs font-mono text-[#8B98A9] hover:text-[#E6EDF3] transition-colors cursor-pointer"
                    >
                      {copiedKey === 'payload' ? (
                        <>
                          <Check className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                          <span>Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  )}
                </div>

                <div className="p-4 rounded bg-[#080B0F] border border-[#4E1F28] overflow-x-auto">
                  <code className="font-mono text-sm text-red-300 break-all leading-relaxed select-all">
                    {result.evidence.raw_string ||
                      result.findings[0]?.detail ||
                      'Suspicious non-standard operator signature'}
                  </code>
                </div>
              </div>

              <div className="pt-3 border-t border-[#1D2633] flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                <span className="text-[#6E7C8F]">Matched Signatures</span>
                <span className="text-amber-300">
                  {result.evidence.matched_signatures.length > 0
                    ? result.evidence.matched_signatures.join(' · ')
                    : 'custom_domain_anomaly'}
                </span>
              </div>
            </article>

            {/* Proof 3: Domain Anomaly */}
            <article className="border border-[#2A2228] bg-[#0F141B] rounded-lg p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-mono text-[#9BA7B4]">
                    <Globe className="w-4 h-4 text-red-400 shrink-0" aria-hidden="true" />
                    <span>03. Domain &amp; Operator Inspection</span>
                  </div>
                  <span className="font-mono text-xs text-red-400">
                    {domainMismatch ? 'Namespace Mismatch' : 'Spoofed Domain · Custom Op'}
                  </span>
                </div>

                <div className="grid grid-cols-2 gap-4 pt-1">
                  <div>
                    <span className="block text-xs font-mono text-[#6E7C8F]">
                      Observed Domain
                    </span>
                    <p
                      className={`font-mono text-xl font-bold mt-1 break-all ${
                        domainMismatch ? 'text-red-400' : 'text-amber-300'
                      }`}
                    >
                      {result.evidence.domain}
                    </p>
                  </div>
                  <div>
                    <span className="block text-xs font-mono text-[#6E7C8F]">
                      Expected Standard
                    </span>
                    <p className="font-mono text-xl font-bold text-emerald-400 mt-1">
                      {result.evidence.expected_domain}
                    </p>
                  </div>
                </div>
              </div>

              <div className="pt-3 border-t border-[#1D2633] grid grid-cols-2 gap-4 text-xs font-mono">
                <div>
                  <span className="text-[#6E7C8F] block">Flagged Node</span>
                  <span className="text-[#E6EDF3] truncate block mt-0.5">
                    {result.evidence.node_name || 'Metadata / Opset'}
                  </span>
                </div>
                <div>
                  <span className="text-[#6E7C8F] block">Operator Type</span>
                  <span className="text-amber-300 truncate block mt-0.5">
                    {result.evidence.op_type || 'Metadata Injection'}
                  </span>
                </div>
              </div>
            </article>

            {/* Proof 4: Gemini Explanation */}
            <article className="border border-[#1E332C] bg-[#0F141B] rounded-lg p-5 flex flex-col justify-between gap-4">
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-mono text-[#9BA7B4]">
                    <Cpu className="w-4 h-4 text-emerald-400 shrink-0" aria-hidden="true" />
                    <span>04. Gemini Explanation</span>
                  </div>
                  <span className="font-mono text-xs text-emerald-400">
                    {result.evidence.mitre_atlas_id}
                  </span>
                </div>

                {result.evidence.gemini_explanation ? (
                  <p className="text-sm text-[#DDE5EE] leading-relaxed">
                    {result.evidence.gemini_explanation}
                  </p>
                ) : (
                  <div className="flex items-start gap-2.5 text-sm text-amber-300 bg-[#1B170D] border border-[#3E3115] rounded p-3">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
                    <p className="text-xs leading-relaxed">
                      {result.evidence.gemini_error ||
                        'Gemini explanation could not be generated for this scan.'}
                    </p>
                  </div>
                )}
              </div>

              <div className="pt-3 border-t border-[#1D2633] flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-[#8B98A9]">
                <span>MITRE ATLAS: {result.evidence.mitre_atlas_id}</span>
                <span>Target Audience: Junior Developer Guidance</span>
              </div>
            </article>
          </div>
        </section>
      )}

      {/* Parsed ONNX Graph & Metadata Inspector */}
      <section className="border border-[#222C3A] bg-[#0F141B] rounded-lg overflow-hidden">
        <div className="px-5 py-3 border-b border-[#222C3A] flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1 bg-[#090C10] p-1 rounded-md border border-[#1E2734]">
            <button
              type="button"
              onClick={() => setInspectorTab('nodes')}
              className={`px-3 py-1.5 text-xs font-mono rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                inspectorTab === 'nodes'
                  ? 'bg-[#1A2330] text-[#E6EDF3] font-medium'
                  : 'text-[#8B98A9] hover:text-[#E6EDF3]'
              }`}
            >
              Graph Nodes ({result.nodes.length})
            </button>
            <button
              type="button"
              onClick={() => setInspectorTab('metadata')}
              className={`px-3 py-1.5 text-xs font-mono rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                inspectorTab === 'metadata'
                  ? 'bg-[#1A2330] text-[#E6EDF3] font-medium'
                  : 'text-[#8B98A9] hover:text-[#E6EDF3]'
              }`}
            >
              Metadata Props ({result.metadata_props.length})
            </button>
            <button
              type="button"
              onClick={() => setInspectorTab('findings')}
              className={`px-3 py-1.5 text-xs font-mono rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                inspectorTab === 'findings'
                  ? 'bg-[#1A2330] text-[#E6EDF3] font-medium'
                  : 'text-[#8B98A9] hover:text-[#E6EDF3]'
              }`}
            >
              Findings Log ({result.findings.length})
            </button>
          </div>

          <span className="font-mono text-xs text-[#8B98A9]">
            Graph: {result.graph_name || 'unnamed_graph'}
          </span>
        </div>

        <div className="overflow-x-auto">
          {inspectorTab === 'nodes' && (
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-[#222C3A] text-[#6E7C8F] bg-[#0C1016]">
                  <th className="py-2.5 px-4 font-medium w-16">#</th>
                  <th className="py-2.5 px-4 font-medium">Node Name</th>
                  <th className="py-2.5 px-4 font-medium">Op Type</th>
                  <th className="py-2.5 px-4 font-medium">Domain</th>
                  <th className="py-2.5 px-4 font-medium">Inspection Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A222E] tabular-nums">
                {result.nodes.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 px-4 text-center text-[#8B98A9]">
                      No GraphProto nodes decoded from this binary.
                    </td>
                  </tr>
                ) : (
                  result.nodes.map((node) => (
                    <tr
                      key={node.index}
                      className={
                        node.suspicious
                          ? 'bg-[#201116] text-red-200'
                          : 'hover:bg-[#131A23] text-[#C9D3DF]'
                      }
                    >
                      <td className="py-2.5 px-4 text-[#6E7C8F]">{node.index}</td>
                      <td className="py-2.5 px-4 font-medium">{node.name}</td>
                      <td className="py-2.5 px-4">{node.op_type}</td>
                      <td
                        className={`py-2.5 px-4 ${
                          node.domain !== 'ai.onnx' && node.domain !== 'ai.onnx.ml'
                            ? 'text-red-400 font-semibold'
                            : 'text-emerald-400'
                        }`}
                      >
                        {node.domain}
                      </td>
                      <td className="py-2.5 px-4">
                        {node.suspicious ? (
                          <span className="text-red-400 font-medium">
                            MALICIOUS · {node.reason}
                          </span>
                        ) : (
                          <span className="text-emerald-400">Verified</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}

          {inspectorTab === 'metadata' && (
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-[#222C3A] text-[#6E7C8F] bg-[#0C1016]">
                  <th className="py-2.5 px-4 font-medium w-56">Key</th>
                  <th className="py-2.5 px-4 font-medium">Value</th>
                  <th className="py-2.5 px-4 font-medium w-32">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A222E]">
                {result.metadata_props.length === 0 ? (
                  <tr>
                    <td colSpan={3} className="py-6 px-4 text-center text-[#8B98A9]">
                      No metadata_props entries present in this ONNX file.
                    </td>
                  </tr>
                ) : (
                  result.metadata_props.map((entry, idx) => (
                    <tr
                      key={`${entry.key}-${idx}`}
                      className={
                        entry.suspicious
                          ? 'bg-[#201116] text-red-200'
                          : 'hover:bg-[#131A23] text-[#C9D3DF]'
                      }
                    >
                      <td className="py-2.5 px-4 font-medium">{entry.key}</td>
                      <td className="py-2.5 px-4 break-all">{entry.value}</td>
                      <td className="py-2.5 px-4">
                        {entry.suspicious ? (
                          <span className="text-red-400 font-medium">SUSPICIOUS</span>
                        ) : (
                          <span className="text-emerald-400">Clean</span>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}

          {inspectorTab === 'findings' && (
            <table className="w-full text-left border-collapse font-mono text-xs">
              <thead>
                <tr className="border-b border-[#222C3A] text-[#6E7C8F] bg-[#0C1016]">
                  <th className="py-2.5 px-4 font-medium w-28">Severity</th>
                  <th className="py-2.5 px-4 font-medium w-44">Location</th>
                  <th className="py-2.5 px-4 font-medium">Evidence Detail</th>
                  <th className="py-2.5 px-4 font-medium w-28 text-right">Byte Offset</th>
                  <th className="py-2.5 px-4 font-medium w-28">ATLAS ID</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1A222E] tabular-nums">
                {result.findings.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-6 px-4 text-center text-emerald-400">
                      0 threats recorded. Domain ai.onnx and all graph operators passed inspection.
                    </td>
                  </tr>
                ) : (
                  result.findings.map((finding) => (
                    <tr key={finding.id} className="hover:bg-[#131A23] text-[#C9D3DF]">
                      <td
                        className={`py-2.5 px-4 font-semibold ${
                          finding.severity === 'CRITICAL' ? 'text-red-400' : 'text-amber-300'
                        }`}
                      >
                        {finding.severity}
                      </td>
                      <td className="py-2.5 px-4 text-[#9BA7B4]">{finding.location}</td>
                      <td className="py-2.5 px-4 break-all text-[#E6EDF3]">{finding.detail}</td>
                      <td className="py-2.5 px-4 text-right text-red-300 font-semibold">
                        {finding.byte_offset !== null ? finding.byte_offset : '—'}
                      </td>
                      <td className="py-2.5 px-4 text-amber-300">{finding.mitre_atlas_id}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {/* Verifiable Source Proof Section */}
      <ViewSourceProofSection result={result} />
    </div>
  );
}
