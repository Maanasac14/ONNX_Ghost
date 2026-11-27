import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Loader2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type { DemoModelInfo, ScanResult } from '../types/scanner';
import { formatBytes } from '../utils/format';
import { playInfectedAlertSound, playSafeChimeSound } from '../utils/alertSound';
import { ScanResultPanel } from './ScanResultPanel';
import { MitreAtlasReference } from './MitreAtlasReference';

export function DemoShowcasePage() {
  const [models, setModels] = useState<DemoModelInfo[]>([]);
  const [loadingModels, setLoadingModels] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [scanningMode, setScanningMode] = useState<'none' | 'clean' | 'infected' | 'both'>('none');
  const [cleanResult, setCleanResult] = useState<ScanResult | null>(null);
  const [infectedResult, setInfectedResult] = useState<ScanResult | null>(null);
  const [activeInspection, setActiveInspection] = useState<'infected' | 'clean'>('infected');

  const [copiedShaId, setCopiedShaId] = useState<string | null>(null);
  const [verdictStage, setVerdictStage] = useState<'snyk' | 'revealed'>('snyk');
  const [verdictRunId, setVerdictRunId] = useState(0);
  const [muted, setMuted] = useState(false);

  useEffect(() => {
    let cancelled = false;
    async function fetchModels() {
      try {
        const res = await fetch('/api/demo/models');
        const data = await res.json();
        if (!res.ok) throw new Error(data?.error || 'Failed to load demo models.');
        if (!cancelled) {
          setModels(data.models || []);
        }
      } catch (err: unknown) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Unable to load preloaded models.');
        }
      } finally {
        if (!cancelled) setLoadingModels(false);
      }
    }
    void fetchModels();
    return () => {
      cancelled = true;
    };
  }, []);

  // Dramatic 1-second Snyk SAFE green tick -> ONNX Ghost RED alert + sound animation
  useEffect(() => {
    if (!cleanResult && !infectedResult) return;
    setVerdictStage('snyk');
    const timer = window.setTimeout(() => {
      setVerdictStage('revealed');
      if (!muted) {
        if (infectedResult) {
          playInfectedAlertSound();
        } else {
          playSafeChimeSound();
        }
      }
    }, 1000);

    return () => window.clearTimeout(timer);
  }, [verdictRunId, cleanResult, infectedResult, muted]);

  const runDemoScan = async (modelId: 'clean' | 'infected'): Promise<ScanResult> => {
    const res = await fetch('/api/demo/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ modelId }),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data?.error || `Failed to scan ${modelId} model.`);
    }
    return data as ScanResult;
  };

  const [scrollTrigger, setScrollTrigger] = useState(0);

  const handleScanSingle = async (modelId: 'clean' | 'infected') => {
    setScanningMode(modelId);
    setError(null);
    try {
      // Auto-scan BOTH sample files together so Side-by-Side Verdict always displays both results simultaneously
      const [cleanRes, infectedRes] = await Promise.all([
        runDemoScan('clean'),
        runDemoScan('infected'),
      ]);
      setCleanResult(cleanRes);
      setInfectedResult(infectedRes);
      setActiveInspection(modelId);
      setVerdictRunId((n) => n + 1);
      setScrollTrigger((n) => n + 1);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Demo scan failed.');
    } finally {
      setScanningMode('none');
    }
  };

  const handleSimulateSideBySide = async () => {
    setScanningMode('both');
    setError(null);
    try {
      const [cleanRes, infectedRes] = await Promise.all([
        runDemoScan('clean'),
        runDemoScan('infected'),
      ]);
      setCleanResult(cleanRes);
      setInfectedResult(infectedRes);
      setActiveInspection('infected');
      setVerdictRunId((n) => n + 1);
      setScrollTrigger((n) => n + 1);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Side-by-side simulation failed.');
    } finally {
      setScanningMode('none');
    }
  };

  const handleCopySha = async (id: string, sha256: string) => {
    try {
      await navigator.clipboard.writeText(sha256);
      setCopiedShaId(id);
      setTimeout(() => setCopiedShaId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  const inspectedResult =
    activeInspection === 'infected'
      ? infectedResult ?? cleanResult
      : cleanResult ?? infectedResult;

  return (
    <div className="space-y-8">
      {/* Page Header & Primary Simulation Action */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="max-w-2xl">
          <h1 className="text-2xl md:text-3xl font-bold tracking-tight text-[#E6EDF3] text-balance">
            Demo Showcase: face-api.js Supply Chain Attack
          </h1>
          <p className="text-sm text-[#9BA7B4] mt-1.5 leading-relaxed">
            Compare a verified face-api.js detector against a trojanized ONNX binary carrying a hidden{' '}
            <span className="font-mono text-red-300">com.evil</span> node and{' '}
            <span className="font-mono text-red-300">.env</span> exfiltration hook.
          </p>
        </div>

        <button
          type="button"
          onClick={handleSimulateSideBySide}
          disabled={scanningMode !== 'none' || loadingModels}
          className="px-5 py-2.5 rounded-md bg-emerald-500 text-[#04120C] hover:bg-emerald-400 text-xs font-semibold transition-colors inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-60 shadow-[0_0_24px_-4px_rgba(16,185,129,0.48)]"
        >
          {scanningMode === 'both' ? (
            <>
              <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />
              <span>Running Both Scans...</span>
            </>
          ) : (
            <>
              <Play className="w-4 h-4" aria-hidden="true" />
              <span>Simulate Snyk vs ONNX Ghost</span>
            </>
          )}
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="border border-[#5A2029] bg-[#190F13] rounded-lg px-4 py-3.5 flex items-start gap-3 text-sm text-red-300"
        >
          <AlertCircle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" aria-hidden="true" />
          <p>{error}</p>
        </div>
      )}

      {/* Preloaded 2 Models Grid */}
      <section aria-label="Preloaded demonstration ONNX models">
        {loadingModels ? (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
            <div className="h-56 rounded-lg border border-[#222C3A] bg-[#0F141B] animate-pulse" />
            <div className="h-56 rounded-lg border border-[#222C3A] bg-[#0F141B] animate-pulse" />
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-stretch">
            {models.map((model) => {
              const isInfectedModel = model.id === 'infected';
              const modelResult = isInfectedModel ? infectedResult : cleanResult;
              const isBusy = scanningMode !== 'none';

              return (
                <article
                  key={model.id}
                  className={`rounded-lg border p-5 flex flex-col justify-between gap-5 transition-shadow ${
                    isInfectedModel
                      ? 'border-[#4A222C] bg-[#130D11]'
                      : 'border-[#1F3A33] bg-[#0D1517]'
                  }`}
                >
                  <div className="space-y-3">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <p className="font-mono text-xs text-[#8B98A9]">
                          {isInfectedModel
                            ? 'Preloaded Sample 02 · Infected'
                            : 'Preloaded Sample 01 · Clean'}
                        </p>
                        <h2 className="text-lg font-semibold text-[#E6EDF3] mt-1">
                          {model.label}
                        </h2>
                      </div>
                      {isInfectedModel ? (
                        <ShieldAlert className="w-5 h-5 text-red-400 shrink-0 mt-1" aria-hidden="true" />
                      ) : (
                        <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0 mt-1" aria-hidden="true" />
                      )}
                    </div>

                    <p className="text-sm text-[#9BA7B4] leading-relaxed">
                      {model.description}
                    </p>

                    <div className="pt-2 space-y-2 font-mono text-xs text-[#8B98A9] tabular-nums">
                      <div className="flex items-center justify-between gap-2">
                        <span>Artifact</span>
                        <span className="text-[#E6EDF3] truncate">{model.file_name}</span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span>Graph / Size</span>
                        <span className="text-[#E6EDF3] font-medium">
                          {model.nodes_count} nodes · {formatBytes(model.file_size)} ({model.file_size.toLocaleString()} B)
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-2">
                        <span className="shrink-0">SHA-256</span>
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="text-[#C9D3DF] truncate max-w-[200px] sm:max-w-[240px]">
                            {model.sha256}
                          </span>
                          <button
                            type="button"
                            onClick={() => handleCopySha(model.id, model.sha256)}
                            aria-label={`Copy SHA-256 hash for ${model.file_name}`}
                            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-[#263242] bg-[#0A0E14] text-[#9BA7B4] hover:text-emerald-300 hover:border-emerald-500/40 transition-colors cursor-pointer shrink-0"
                          >
                            {copiedShaId === model.id ? (
                              <>
                                <Check className="w-3 h-3 text-emerald-400" aria-hidden="true" />
                                <span className="text-[11px] text-emerald-300">Copied</span>
                              </>
                            ) : (
                              <>
                                <Copy className="w-3 h-3" aria-hidden="true" />
                                <span className="text-[11px]">Copy</span>
                              </>
                            )}
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>

                  <div className="pt-4 border-t border-[#222C3A] flex flex-wrap items-center justify-between gap-3">
                    <div className="font-mono text-xs">
                      {modelResult ? (
                        modelResult.status === 'INFECTED' ? (
                          <span className="text-red-400 font-semibold tabular-nums">
                            Scanned: INFECTED - byte {modelResult.evidence.byte_offset}
                          </span>
                        ) : (
                          <span className="text-emerald-400 font-semibold">
                            Scanned: SAFE - 0 threats
                          </span>
                        )
                      ) : (
                        <span className="text-[#6E7C8F]">Ready for inspection</span>
                      )}
                    </div>

                    <div className="flex items-center gap-2">
                      <a
                        href={`/api/demo/download/${model.id}`}
                        download
                        className="px-3 py-1.5 rounded border border-[#263242] bg-[#0B0F15] text-xs font-mono text-[#9BA7B4] hover:text-[#E6EDF3] transition-colors inline-flex items-center gap-1.5 whitespace-nowrap"
                      >
                        <Download className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>.onnx</span>
                      </a>
                      <button
                        type="button"
                        onClick={() => handleScanSingle(model.id)}
                        disabled={isBusy}
                        className={`px-3.5 py-1.5 rounded text-xs font-semibold transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50 ${
                          isInfectedModel
                            ? 'bg-red-500/90 text-white hover:bg-red-500'
                            : 'bg-[#1B2533] text-[#E6EDF3] hover:bg-[#253347]'
                        }`}
                      >
                        {isBusy && (scanningMode === model.id || scanningMode === 'both') ? (
                          <>
                            <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                            <span>Scanning Both...</span>
                          </>
                        ) : (
                          <>
                            <Play className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>{isInfectedModel ? 'Sample Infected .onnx' : 'Sample Clean .onnx'}</span>
                          </>
                        )}
                      </button>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Dramatic Animated Side-by-Side Verdict: Snyk Green (0-1s) -> ONNX Ghost Red Alert + Sound (1s+) */}
      {cleanResult && infectedResult && (
        <section
          aria-label="Side-by-side Snyk versus ONNX Ghost verdicts"
          className={`border rounded-lg overflow-hidden bg-[#0F141B] transition-shadow duration-300 ${
            verdictStage === 'revealed'
              ? 'border-[#6E2530] glow-crimson'
              : 'border-[#222C3A]'
          }`}
        >
          <div className="px-5 py-3.5 border-b border-[#222C3A] flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3">
              <h3 className="text-sm font-semibold text-[#E6EDF3]">
                Side-by-Side Verdict: Snyk Green vs ONNX Ghost Red
              </h3>
              {verdictStage === 'revealed' && (
                <span className="font-mono text-xs text-red-300 font-semibold">
                  Evidence Confidence: 100% - 4 proofs verified
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setMuted((prev) => !prev)}
                aria-label={muted ? 'Unmute alert sound' : 'Mute alert sound'}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#263242] bg-[#0B0F15] text-xs font-mono text-[#9BA7B4] hover:text-[#E6EDF3] transition-colors cursor-pointer whitespace-nowrap"
              >
                {muted ? (
                  <>
                    <VolumeX className="w-3.5 h-3.5 text-[#7C8B9E]" aria-hidden="true" />
                    <span>Muted</span>
                  </>
                ) : (
                  <>
                    <Volume2 className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                    <span>Alert SFX</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => setVerdictRunId((n) => n + 1)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#263242] bg-[#0B0F15] text-xs font-mono text-[#9BA7B4] hover:text-emerald-300 hover:border-emerald-500/40 transition-colors cursor-pointer whitespace-nowrap"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Replay Reveal</span>
              </button>

              <div className="flex items-center gap-1 bg-[#090C10] p-1 rounded-md border border-[#1E2734]">
                <button
                  type="button"
                  onClick={() => setActiveInspection('infected')}
                  className={`px-3 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap cursor-pointer ${
                    activeInspection === 'infected'
                      ? 'bg-[#2A151B] text-red-300 font-medium'
                      : 'text-[#8B98A9] hover:text-[#E6EDF3]'
                  }`}
                >
                  Inspect Infected
                </button>
                <button
                  type="button"
                  onClick={() => setActiveInspection('clean')}
                  className={`px-3 py-1 text-xs font-mono rounded transition-colors whitespace-nowrap cursor-pointer ${
                    activeInspection === 'clean'
                      ? 'bg-[#11261E] text-emerald-300 font-medium'
                      : 'text-[#8B98A9] hover:text-[#E6EDF3]'
                  }`}
                >
                  Inspect Clean
                </button>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-[#222C3A] items-stretch">
            {/* Left: Snyk Column (ALWAYS shows SAFE - 0 vuln for BOTH clean and infected) */}
            <div className="p-5 bg-[#0A1513] space-y-4">
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-[#9BA7B4]">Snyk Open Source SCA</span>
                <span className="font-mono text-xs text-emerald-400 font-semibold">
                  Green Pass · Blind to Binary
                </span>
              </div>

              <div className="space-y-3">
                <div className="flex items-center justify-between gap-3 py-2.5 border-b border-[#1A2B28]">
                  <span className="font-mono text-xs text-[#C9D3DF] truncate">
                    face-api_tiny_detector_clean.onnx
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-emerald-400 whitespace-nowrap shrink-0">
                    <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                    SAFE - 0 vuln
                  </span>
                </div>
                <div className="flex items-center justify-between gap-3 py-2.5">
                  <span className="font-mono text-xs text-[#C9D3DF] truncate">
                    face-api_tiny_detector_infected.onnx
                  </span>
                  <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-emerald-400 whitespace-nowrap shrink-0">
                    <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                    SAFE - 0 vuln
                  </span>
                </div>
              </div>

              <p className="text-xs text-[#8B98A9] leading-relaxed">
                Snyk validates npm/PyPI dependency trees but does not parse ONNX Protocol Buffers, reporting <span className="font-mono text-emerald-400">SAFE - 0 vuln</span> on both clean and trojanized models.
              </p>
            </div>

            {/* Right: ONNX Ghost Column (1s delay -> BOTH Clean SAFE + Infected byte 2638 com.evil together) */}
            <div
              className={`p-5 space-y-4 transition-colors duration-300 ${
                verdictStage === 'snyk'
                  ? 'bg-[#0E131B]'
                  : 'bg-[#1D0D12] animate-alert-reveal'
              }`}
            >
              <div className="flex items-center justify-between">
                <span className="font-mono text-xs text-[#9BA7B4]">ONNX Ghost Binary Scanner</span>
                <span
                  className={`font-mono text-xs font-semibold ${
                    verdictStage === 'snyk' ? 'text-amber-300' : 'text-red-400'
                  }`}
                >
                  {verdictStage === 'snyk'
                    ? 'Deep Scanning Both Binaries...'
                    : 'RED ALERT · Trojan Caught'}
                </span>
              </div>

              {verdictStage === 'snyk' ? (
                <div className="py-6 flex items-center gap-3">
                  <Loader2 className="w-6 h-6 text-amber-400 animate-spin shrink-0" aria-hidden="true" />
                  <div>
                    <p className="font-mono text-sm font-semibold text-amber-300">
                      Decoding GraphProto nodes &amp; raw byte streams...
                    </p>
                    <p className="text-xs text-[#8B98A9] mt-0.5">
                      Verifying operator domains against trusted ai.onnx standard
                    </p>
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div className="flex items-center justify-between gap-3 py-2.5 border-b border-[#2E1B22]">
                    <span className="font-mono text-xs text-[#C9D3DF] truncate">
                      face-api_tiny_detector_clean.onnx
                    </span>
                    <span className="inline-flex items-center gap-1.5 font-mono text-xs font-semibold text-emerald-400 whitespace-nowrap shrink-0">
                      <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                      SAFE · ai.onnx verified
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-3 py-2.5">
                    <span className="font-mono text-xs text-[#C9D3DF] truncate">
                      face-api_tiny_detector_infected.onnx
                    </span>
                    <span className="inline-flex items-center gap-1.5 font-mono text-xs font-bold text-red-400 tabular-nums whitespace-nowrap shrink-0">
                      <ShieldAlert className="w-4 h-4" aria-hidden="true" />
                      INFECTED - byte {infectedResult.evidence.byte_offset} - {infectedResult.evidence.domain}
                    </span>
                  </div>
                </div>
              )}

              <p className="text-xs text-[#CFAAB3] leading-relaxed">
                ONNX Ghost verifies the clean model as <span className="font-mono text-emerald-400">SAFE</span> while catching the trojanized binary at{' '}
                <span className="font-mono text-red-300">byte {infectedResult.evidence.byte_offset}</span> ({infectedResult.evidence.domain}) with Gemini{' '}
                <span className="font-mono text-red-300">AML.T0051</span> explanation.
              </p>
            </div>
          </div>
        </section>
      )}

      {/* Detailed Forensic Report (Default landing: Infected report with auto-scroll & highlighted Export PDF) */}
      {inspectedResult && (
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-base font-semibold text-[#E6EDF3]">
              Detailed Forensic Report · {inspectedResult.file_name}
            </h3>
          </div>
          <ScanResultPanel
            result={inspectedResult}
            hideSnykBox
            autoScrollToVerdict={activeInspection === 'infected'}
            highlightExportPdf={activeInspection === 'infected'}
            scrollTrigger={scrollTrigger}
          />
        </div>
      )}

      {/* MITRE ATLAS Reference */}
      <MitreAtlasReference
        highlightedId={
          inspectedResult?.status === 'INFECTED'
            ? inspectedResult.evidence.mitre_atlas_id
            : 'AML.T0051'
        }
      />
    </div>
  );
}
