import { useRef, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  FileCode2,
  Loader2,
  Play,
  ScanSearch,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import type { ScanResult } from '../types/scanner';
import { computeFileSha256, formatBytes } from '../utils/format';
import { ScanResultPanel } from './ScanResultPanel';
import { MitreAtlasReference } from './MitreAtlasReference';

interface SelectedFileMeta {
  file: File;
  name: string;
  size: number;
  sha256: string;
  hashing: boolean;
}

export function UploadScannerPage() {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [selected, setSelected] = useState<SelectedFileMeta | null>(null);
  const [copiedSha, setCopiedSha] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [pairedCleanResult, setPairedCleanResult] = useState<ScanResult | null>(null);
  const [pairedInfectedResult, setPairedInfectedResult] = useState<ScanResult | null>(null);
  const [scrollTrigger, setScrollTrigger] = useState(0);

  const acceptFile = async (file: File) => {
    setError(null);
    setResult(null);
    setPairedCleanResult(null);
    setPairedInfectedResult(null);
    setCopiedSha(false);

    if (!file.name.toLowerCase().endsWith('.onnx')) {
      setError('Only .onnx model files are supported. Select a valid ONNX binary.');
      return;
    }

    if (file.size === 0) {
      setError('The selected file is empty (0 bytes).');
      return;
    }

    if (file.size > 25 * 1024 * 1024) {
      setError('File exceeds the 25 MB upload limit.');
      return;
    }

    setSelected({
      file,
      name: file.name,
      size: file.size,
      sha256: '',
      hashing: true,
    });

    try {
      const digest = await computeFileSha256(file);
      setSelected((prev) =>
        prev && prev.file === file ? { ...prev, sha256: digest, hashing: false } : prev
      );
    } catch {
      setSelected((prev) =>
        prev && prev.file === file
          ? { ...prev, sha256: 'Calculated on server during scan', hashing: false }
          : prev
      );
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void acceptFile(file);
    }
  };

  const handleFileInput = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      void acceptFile(file);
    }
    e.target.value = '';
  };

  const handleClear = () => {
    setSelected(null);
    setResult(null);
    setPairedCleanResult(null);
    setPairedInfectedResult(null);
    setError(null);
    setCopiedSha(false);
  };

  const handleCopySha = async () => {
    if (!selected?.sha256 || selected.hashing) return;
    try {
      await navigator.clipboard.writeText(selected.sha256);
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const handleScan = async () => {
    if (!selected) return;
    setScanning(true);
    setError(null);

    try {
      const formData = new FormData();
      formData.append('file', selected.file);

      const response = await fetch('/api/scan-onnx', {
        method: 'POST',
        body: formData,
      });

      const data = await response.json();
      if (!response.ok) {
        throw new Error(data?.error || data?.detail || 'Scan request failed.');
      }

      setResult(data as ScanResult);
      setScrollTrigger((n) => n + 1);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to complete ONNX scan.');
    } finally {
      setScanning(false);
    }
  };

  /**
   * Clicking Sample Infected .onnx (or Sample Clean .onnx) auto-loads the real binary
   * AND auto-scans BOTH clean and infected samples in parallel so the Side-by-Side
   * Verdict immediately displays both results together and scrolls to the infected report.
   */
  const handleQuickSampleScan = async (primary: 'clean' | 'infected') => {
    setScanning(true);
    setError(null);
    setCopiedSha(false);

    try {
      const [fileResp, cleanResp, infectedResp] = await Promise.all([
        fetch(`/api/demo/download/${primary}`),
        fetch('/api/demo/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ modelId: 'clean' }),
        }),
        fetch('/api/demo/scan', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ modelId: 'infected' }),
        }),
      ]);

      const [cleanData, infectedData] = await Promise.all([
        cleanResp.json(),
        infectedResp.json(),
      ]);

      if (!cleanResp.ok || !infectedResp.ok) {
        throw new Error(
          infectedData?.error || cleanData?.error || 'Sample scan failed.'
        );
      }

      const cleanScan = cleanData as ScanResult;
      const infectedScan = infectedData as ScanResult;
      const activeScan = primary === 'infected' ? infectedScan : cleanScan;

      if (fileResp.ok) {
        const blob = await fileResp.blob();
        const sampleFile = new File([blob], activeScan.file_name, {
          type: 'application/octet-stream',
        });
        setSelected({
          file: sampleFile,
          name: activeScan.file_name,
          size: activeScan.file_size,
          sha256: activeScan.sha256,
          hashing: false,
        });
      }

      setPairedCleanResult(cleanScan);
      setPairedInfectedResult(infectedScan);
      setResult(activeScan);
      setScrollTrigger((n) => n + 1);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Unable to scan sample ONNX model.');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-8">
      {/* Page Title & Quick Sample Scan/Download Controls */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-[#E6EDF3] text-balance">
            Upload ONNX File for Deep Binary Inspection
          </h1>
          <p className="text-sm text-[#9BA7B4] mt-1.5 leading-relaxed">
            Inspects protobuf graph nodes, custom operator domains, metadata properties, and raw byte offsets that manifest-only SCA scanners miss.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 text-xs font-mono shrink-0">
          <div className="inline-flex items-center rounded-md border border-[#1F3F34] bg-[#0B1713] overflow-hidden">
            <button
              type="button"
              onClick={() => handleQuickSampleScan('clean')}
              disabled={scanning}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-[#C9E8DC] hover:text-white hover:bg-[#11261E] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50"
            >
              <Play className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>Sample Clean .onnx</span>
            </button>
            <a
              href="/api/demo/download/clean"
              download
              title="Download Sample Clean .onnx"
              aria-label="Download Sample Clean .onnx"
              className="px-2 py-2 border-l border-[#1F3F34] text-emerald-400 hover:bg-[#11261E] transition-colors"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
            </a>
          </div>

          <div className="inline-flex items-center rounded-md border border-[#5B222D] bg-[#1B0E12] overflow-hidden">
            <button
              type="button"
              onClick={() => handleQuickSampleScan('infected')}
              disabled={scanning}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-[#F5C6D0] hover:text-white hover:bg-[#2A131A] transition-colors whitespace-nowrap cursor-pointer disabled:opacity-50 font-semibold"
            >
              <Play className="w-3.5 h-3.5 text-red-400" aria-hidden="true" />
              <span>Sample Infected .onnx</span>
            </button>
            <a
              href="/api/demo/download/infected"
              download
              title="Download Sample Infected .onnx"
              aria-label="Download Sample Infected .onnx"
              className="px-2 py-2 border-l border-[#5B222D] text-red-400 hover:bg-[#2A131A] transition-colors"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
            </a>
          </div>
        </div>
      </div>

      {/* Drag & Drop Upload Box */}
      <section
        className={`border rounded-lg overflow-hidden bg-[#0F141B] transition-shadow ${
          isDragging ? 'border-emerald-500/60 glow-emerald' : 'border-[#222C3A]'
        }`}
      >
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onDragLeave={() => setIsDragging(false)}
          onDrop={handleDrop}
          onClick={() => fileInputRef.current?.click()}
          role="button"
          tabIndex={0}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          aria-label="Upload ONNX model file"
          className={`p-8 md:p-10 text-center cursor-pointer transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/60 ${
            isDragging ? 'bg-[#0E2019]' : 'hover:bg-[#131A23]'
          }`}
        >
          <input
            ref={fileInputRef}
            type="file"
            accept=".onnx"
            onChange={handleFileInput}
            className="hidden"
          />

          <div className="mx-auto w-12 h-12 rounded-lg border border-[#263242] bg-[#090C10] flex items-center justify-center mb-4">
            <Upload
              className={`w-5 h-5 ${isDragging ? 'text-emerald-400' : 'text-[#8B98A9]'}`}
              aria-hidden="true"
            />
          </div>

          <p className="text-base font-medium text-[#E6EDF3]">
            Drop your <span className="font-mono text-emerald-400">.onnx</span> model file here, or click to browse
          </p>
          <p className="text-xs font-mono text-[#7C8B9E] mt-2">
            Protobuf ModelProto · Max 25 MB · Checks graph.node domains, metadata_props, doc_string &amp; raw byte stream
          </p>
        </div>

        {/* Selected File Metadata Strip + Scan CTA */}
        {selected && (
          <div className="px-5 py-4 border-t border-[#222C3A] bg-[#0B0F15] flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div className="flex items-start gap-3 min-w-0 flex-1">
              <FileCode2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" aria-hidden="true" />
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="font-mono text-sm font-medium text-[#E6EDF3] truncate">
                    {selected.name}
                  </span>
                  <span className="font-mono text-xs text-emerald-300 font-semibold tabular-nums">
                    {formatBytes(selected.size)}
                  </span>
                  <span className="font-mono text-xs text-[#7C8B9E] tabular-nums">
                    ({selected.size.toLocaleString()} bytes)
                  </span>
                </div>
                <div className="font-mono text-xs text-[#7C8B9E] flex flex-wrap items-center gap-2 min-w-0">
                  <span className="shrink-0">SHA-256:</span>
                  <code className="text-[#C9D3DF] truncate max-w-full sm:max-w-[460px] select-all">
                    {selected.hashing ? 'Computing digest...' : selected.sha256}
                  </code>
                  {!selected.hashing && selected.sha256 && (
                    <button
                      type="button"
                      onClick={handleCopySha}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-[#263242] bg-[#0F141B] text-[#9BA7B4] hover:text-emerald-300 hover:border-emerald-500/40 transition-colors cursor-pointer shrink-0"
                    >
                      {copiedSha ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400" aria-hidden="true" />
                          <span className="text-emerald-300">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3" aria-hidden="true" />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  )}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={handleClear}
                disabled={scanning}
                className="px-3 py-2 text-xs font-medium rounded-md border border-[#263242] text-[#9BA7B4] hover:text-[#E6EDF3] hover:border-[#3A4A60] transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
              >
                <X className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Clear</span>
              </button>
              <button
                type="button"
                onClick={handleScan}
                disabled={scanning}
                className="px-5 py-2 text-xs font-semibold rounded-md bg-emerald-500 text-[#04120C] hover:bg-emerald-400 transition-colors inline-flex items-center gap-2 whitespace-nowrap cursor-pointer disabled:opacity-60 shadow-[0_0_20px_-4px_rgba(16,185,129,0.5)]"
              >
                {scanning ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
                    <span>Scanning ONNX...</span>
                  </>
                ) : (
                  <>
                    <ScanSearch className="w-4 h-4" aria-hidden="true" />
                    <span>Scan Now</span>
                  </>
                )}
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Error State */}
      {error && (
        <div
          role="alert"
          className="border border-[#5A2029] bg-[#190F13] rounded-lg px-4 py-3.5 flex items-start gap-3 text-sm text-red-300"
        >
          <AlertCircle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
          <p>{error}</p>
        </div>
      )}

      {/* Loading Skeleton State */}
      {scanning && (
        <div className="border border-[#222C3A] bg-[#0F141B] rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-3">
            <Loader2 className="w-5 h-5 text-emerald-400 animate-spin" aria-hidden="true" />
            <p className="font-mono text-sm text-[#E6EDF3]">
              Decoding ModelProto graph, scanning operator domains, and computing byte offsets...
            </p>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="h-24 rounded bg-[#141C26] animate-pulse" />
            <div className="h-24 rounded bg-[#141C26] animate-pulse" />
          </div>
        </div>
      )}

      {/* Dual Sample Side-by-Side Verdict Summary (when triggered via Sample buttons) */}
      {!scanning && pairedCleanResult && pairedInfectedResult && (
        <section
          aria-label="Side-by-side Snyk versus ONNX Ghost sample verdicts"
          className="border border-[#6E2530] bg-[#0F141B] rounded-lg overflow-hidden glow-crimson"
        >
          <div className="px-5 py-3.5 border-b border-[#222C3A] flex flex-wrap items-center justify-between gap-3">
            <h3 className="text-sm font-semibold text-[#E6EDF3]">
              Side-by-Side Verdict: Snyk Green vs ONNX Ghost Red (Both Samples Scanned)
            </h3>
            <div className="flex items-center gap-1 bg-[#090C10] p-1 rounded-md border border-[#1E2734]">
              <button
                type="button"
                onClick={() => {
                  setResult(pairedInfectedResult);
                  setScrollTrigger((n) => n + 1);
                }}
                className={`px-3 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap cursor-pointer ${
                  result?.status === 'INFECTED'
                    ? 'bg-[#2A151B] text-red-300 font-medium'
                    : 'text-[#8B98A9] hover:text-[#E6EDF3]'
                }`}
              >
                Infected Report
              </button>
              <button
                type="button"
                onClick={() => setResult(pairedCleanResult)}
                className={`px-3 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap cursor-pointer ${
                  result?.status === 'SAFE'
                    ? 'bg-[#11261E] text-emerald-300 font-medium'
                    : 'text-[#8B98A9] hover:text-[#E6EDF3]'
                }`}
              >
                Clean Report
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-[#222C3A] items-stretch">
            <div className="p-5 bg-[#0A1513] space-y-2.5">
              <p className="font-mono text-xs text-emerald-400 font-semibold">
                Snyk Open Source SCA · Blind to Binary
              </p>
              <div className="flex items-center justify-between gap-2 py-2 border-b border-[#1A2B28] font-mono text-xs">
                <span className="text-[#C9D3DF] truncate">face-api_tiny_detector_clean.onnx</span>
                <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold shrink-0">
                  <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  SAFE - 0 vuln
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-2 font-mono text-xs">
                <span className="text-[#C9D3DF] truncate">face-api_tiny_detector_infected.onnx</span>
                <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold shrink-0">
                  <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  SAFE - 0 vuln
                </span>
              </div>
            </div>

            <div className="p-5 bg-[#1D0D12] space-y-2.5">
              <p className="font-mono text-xs text-red-400 font-semibold">
                ONNX Ghost Binary Scanner · Trojan Caught
              </p>
              <div className="flex items-center justify-between gap-2 py-2 border-b border-[#2E1B22] font-mono text-xs">
                <span className="text-[#C9D3DF] truncate">face-api_tiny_detector_clean.onnx</span>
                <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold shrink-0">
                  <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  SAFE · ai.onnx verified
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 py-2 font-mono text-xs">
                <span className="text-[#C9D3DF] truncate">face-api_tiny_detector_infected.onnx</span>
                <span className="inline-flex items-center gap-1.5 text-red-400 font-bold tabular-nums shrink-0">
                  <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                  INFECTED - byte {pairedInfectedResult.evidence.byte_offset} - {pairedInfectedResult.evidence.domain}
                </span>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Scan Results (auto-scrolls to Scanned: INFECTED - byte 2638 and highlights Export PDF Report) */}
      {!scanning && result && (
        <ScanResultPanel
          result={result}
          autoScrollToVerdict={result.status === 'INFECTED'}
          highlightExportPdf={result.status === 'INFECTED'}
          scrollTrigger={scrollTrigger}
        />
      )}

      {/* MITRE ATLAS Reference */}
      <MitreAtlasReference
        highlightedId={result?.status === 'INFECTED' ? result.evidence.mitre_atlas_id : undefined}
      />
    </div>
  );
}
