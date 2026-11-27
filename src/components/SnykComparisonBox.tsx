import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Loader2,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Volume2,
  VolumeX,
} from 'lucide-react';
import type { ScanResult } from '../types/scanner';
import { playInfectedAlertSound, playSafeChimeSound } from '../utils/alertSound';

interface SnykComparisonBoxProps {
  result: ScanResult;
}

export function SnykComparisonBox({ result }: SnykComparisonBoxProps) {
  const [stage, setStage] = useState<'snyk' | 'revealed'>('snyk');
  const [muted, setMuted] = useState(false);
  const [replayNonce, setReplayNonce] = useState(0);

  const isInfected = result.status === 'INFECTED';
  const criticalCount =
    result.findings.filter((f) => f.severity === 'CRITICAL').length || (isInfected ? 1 : 0);
  const offsetText =
    result.evidence.byte_offset !== null
      ? `at byte ${result.evidence.byte_offset}`
      : 'in model graph';

  useEffect(() => {
    setStage('snyk');
    const timer = window.setTimeout(() => {
      setStage('revealed');
      if (!muted) {
        if (isInfected) {
          playInfectedAlertSound();
        } else {
          playSafeChimeSound();
        }
      }
    }, 1000);

    return () => window.clearTimeout(timer);
  }, [result.sha256, result.scan_duration_ms, isInfected, muted, replayNonce]);

  return (
    <section
      aria-label="Scanner comparison: Snyk versus ONNX Ghost"
      className={`border rounded-lg overflow-hidden transition-shadow duration-300 bg-[#0F141B] ${
        stage === 'revealed'
          ? isInfected
            ? 'border-[#6A232D] glow-crimson'
            : 'border-[#1E5640] glow-emerald'
          : 'border-[#222C3A]'
      }`}
    >
      <div className="px-5 py-3.5 border-b border-[#222C3A] flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <h3 className="text-sm font-semibold text-[#E6EDF3]">
            Supply Chain Blind Spot Comparison
          </h3>
          <span className="font-mono text-xs text-[#8B98A9] tabular-nums">
            Target: {result.file_name}
          </span>
        </div>

        <div className="flex items-center gap-2">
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
            onClick={() => setReplayNonce((n) => n + 1)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded border border-[#263242] bg-[#0B0F15] text-xs font-mono text-[#9BA7B4] hover:text-emerald-300 hover:border-emerald-500/40 transition-colors cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Replay Reveal</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-[#222C3A] items-stretch">
        {/* Left: Snyk SCA (Immediate Green Pass) */}
        <div className="p-5 flex flex-col justify-between gap-4 bg-[#0B1413]">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs font-mono text-[#8B98A9]">
                Conventional SCA · Snyk
              </span>
              <span className="font-mono text-xs text-emerald-400">
                Manifest-Only Inspection
              </span>
            </div>

            <div className="flex items-center gap-3">
              <CheckCircle2 className="w-7 h-7 text-emerald-400 shrink-0" aria-hidden="true" />
              <div>
                <p className="font-mono text-xl font-bold text-emerald-400 tabular-nums">
                  SAFE - 0 vuln
                </p>
                <p className="text-xs text-[#9BA7B4] mt-0.5">
                  No CVEs detected in package manifests or lockfiles
                </p>
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-[#1A2A27] flex items-center justify-between gap-4 text-xs font-mono text-[#8B98A9]">
            <span>ONNX Protobuf Graph: Skipped</span>
            <span className={isInfected ? 'text-amber-400 font-medium' : 'text-emerald-400'}>
              {isInfected ? 'False Negative' : 'Agreement'}
            </span>
          </div>
        </div>

        {/* Right: ONNX Ghost (1s dramatic delay -> Red Alert + Sound) */}
        <div
          className={`p-5 flex flex-col justify-between gap-4 transition-colors duration-300 ${
            stage === 'snyk'
              ? 'bg-[#0E131B]'
              : isInfected
                ? 'bg-[#1D0D12] animate-alert-reveal'
                : 'bg-[#0B1713] animate-alert-reveal'
          }`}
        >
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-3">
              <span className="text-xs font-mono text-[#8B98A9]">
                Binary Model Forensics · ONNX Ghost
              </span>
              <span
                className={`font-mono text-xs ${
                  stage === 'snyk'
                    ? 'text-amber-300'
                    : isInfected
                      ? 'text-red-400'
                      : 'text-emerald-400'
                }`}
              >
                {stage === 'snyk' ? 'Deep Binary Audit...' : 'Protobuf + Byte Stream'}
              </span>
            </div>

            {stage === 'snyk' ? (
              <div className="flex items-center gap-3">
                <Loader2 className="w-7 h-7 text-amber-400 animate-spin shrink-0" aria-hidden="true" />
                <div>
                  <p className="font-mono text-lg font-semibold text-amber-300">
                    Inspecting {result.nodes_scanned} ONNX nodes...
                  </p>
                  <p className="text-xs text-[#9BA7B4] mt-0.5">
                    Checking operator domains, attributes, and raw byte offsets
                  </p>
                </div>
              </div>
            ) : (
              <div className="flex items-center gap-3">
                {isInfected ? (
                  <ShieldAlert className="w-7 h-7 text-red-400 shrink-0" aria-hidden="true" />
                ) : (
                  <ShieldCheck className="w-7 h-7 text-emerald-400 shrink-0" aria-hidden="true" />
                )}
                <div>
                  <p
                    className={`font-mono text-xl font-bold tabular-nums ${
                      isInfected ? 'text-red-400' : 'text-emerald-400'
                    }`}
                  >
                    {isInfected
                      ? `INFECTED - ${criticalCount} critical ${offsetText}`
                      : 'SAFE - 0 threats verified'}
                  </p>
                  <p className="text-xs text-[#C9D3DF] mt-0.5">
                    {isInfected
                      ? `Flagged domain ${result.evidence.domain} and embedded payload inside ONNX binary`
                      : `All ${result.nodes_scanned} graph nodes verified under trusted ai.onnx domain`}
                  </p>
                </div>
              </div>
            )}
          </div>

          <div className="pt-3 border-t border-[#222C3A] flex items-center justify-between gap-4 text-xs font-mono text-[#8B98A9] tabular-nums">
            <span>Nodes Scanned: {result.nodes_scanned}</span>
            <span
              className={
                stage === 'snyk'
                  ? 'text-amber-300'
                  : isInfected
                    ? 'text-red-400 font-semibold'
                    : 'text-emerald-400 font-semibold'
              }
            >
              {stage === 'snyk'
                ? 'Analyzing...'
                : isInfected
                  ? result.evidence.mitre_atlas_id
                  : 'Domain ai.onnx OK'}
            </span>
          </div>
        </div>
      </div>
    </section>
  );
}
