import {
  Cpu,
  DownloadCloud,
  ExternalLink,
  FileSearch,
  PackageX,
  Send,
  ShieldAlert,
  TerminalSquare,
} from 'lucide-react';
import type { ComponentType } from 'react';
import type { MitreAttackTechnique } from '../types/scanner';

interface MitreAtlasReferenceProps {
  attacks: MitreAttackTechnique[];
  isCorrupted: boolean;
  atlasId?: string;
}

function getIconForTechnique(
  id: string
): ComponentType<{ className?: string; 'aria-hidden'?: boolean }> {
  switch (id) {
    case 'T1059.007':
      return Cpu;
    case 'T1059':
      return TerminalSquare;
    case 'T1041':
      return Send;
    case 'T1105':
      return DownloadCloud;
    case 'T1005':
      return FileSearch;
    case 'T1195.002':
      return PackageX;
    default:
      return ShieldAlert;
  }
}

/**
 * MITRE ATT&CK & ATLAS Threat Detection Section
 * Requirement 1: ONLY renders detected techniques when the ONNX file is corrupted.
 * Completely hidden on clean files (0 techniques).
 */
export function MitreAtlasReference({
  attacks,
  isCorrupted,
  atlasId = 'AML.T0051',
}: MitreAtlasReferenceProps) {
  if (!isCorrupted || attacks.length === 0) {
    return null;
  }

  return (
    <section
      aria-label="MITRE ATT&CK detected techniques"
      className="border border-[#5F222D] bg-[#0F141B] rounded-lg overflow-hidden"
    >
      <div className="px-5 py-4 border-b border-[#2A1E24] bg-[#160D12] flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-md border border-red-500/40 bg-red-500/15 text-red-400 flex items-center justify-center shrink-0 mt-0.5">
            <ShieldAlert className="w-5 h-5" aria-hidden="true" />
          </div>
          <div>
            <h3 className="text-base font-semibold text-[#E6EDF3] font-mono">
              MITRE ATT&amp;CK — {attacks.length} technique{attacks.length === 1 ? '' : 's'} detected
            </h3>
            <p className="text-xs text-[#A8B4C2] mt-0.5">
              Matched across ONNX graph nodes, operator types, doc_string attributes, and raw binary payload signatures
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <a
            href={`https://atlas.mitre.org/techniques/${atlasId}`}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-red-500/40 bg-red-500/10 text-xs font-mono text-red-300 hover:text-red-200 hover:border-red-400/70 transition-colors whitespace-nowrap"
          >
            <span>ATLAS {atlasId}</span>
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
          </a>
          <a
            href="https://atlas.mitre.org/techniques/"
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#1E4B39] bg-[#0B1914] text-xs font-mono text-emerald-400 hover:text-emerald-300 hover:border-emerald-400/60 transition-colors whitespace-nowrap"
          >
            <span>atlas.mitre.org</span>
            <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
          </a>
        </div>
      </div>

      <div className="p-5 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
        {attacks.map((attack) => {
          const IconComponent = getIconForTechnique(attack.id);
          return (
            <a
              key={attack.id}
              href={attack.url}
              target="_blank"
              rel="noopener noreferrer"
              className="group rounded-md border border-[#3E1E26] bg-[#140E13] hover:bg-[#1C1118] hover:border-red-500/50 p-3.5 flex items-start gap-3 transition-colors"
            >
              <div className="w-8 h-8 rounded border border-[#5F222D] bg-[#241117] text-red-400 flex items-center justify-center shrink-0 mt-0.5">
                <IconComponent className="w-4 h-4" aria-hidden={true} />
              </div>
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-center justify-between gap-2 font-mono text-xs">
                  <span className="font-bold text-red-400 group-hover:text-red-300">
                    {attack.id}
                  </span>
                  <span className="text-[11px] text-amber-300/90 truncate">
                    {attack.tactic}
                  </span>
                </div>
                <p className="text-xs font-medium text-[#E6EDF3] leading-snug">
                  {attack.name}
                </p>
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-[#7C8B9E] group-hover:text-emerald-300 transition-colors">
                  <span>attack.mitre.org</span>
                  <ExternalLink className="w-3 h-3" aria-hidden="true" />
                </span>
              </div>
            </a>
          );
        })}
      </div>
    </section>
  );
}
