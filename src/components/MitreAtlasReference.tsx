import { Cpu, ExternalLink, PackageX, TerminalSquare } from 'lucide-react';
import type { ComponentType } from 'react';

interface AtlasTechnique {
  id: string;
  tactic: string;
  name: string;
  vector: string;
  detection: string;
  url: string;
  Icon: ComponentType<{ className?: string; 'aria-hidden'?: boolean }>;
}

const ATLAS_TECHNIQUES: AtlasTechnique[] = [
  {
    id: 'AML.T0051',
    tactic: 'Execution / Persistence',
    name: 'Embedded Payload & Runtime Hook Execution',
    vector:
      'Adversaries inject command strings (child_process.exec, curl, eval) into ONNX node attributes or metadata_props triggered by custom runtime loaders.',
    detection:
      'Inspects ModelProto.doc_string, metadata_props, node attributes, and raw binary byte offsets for command execution and secret exfiltration patterns.',
    url: 'https://atlas.mitre.org/techniques/AML.T0051',
    Icon: TerminalSquare,
  },
  {
    id: 'AML.T0010',
    tactic: 'Initial Access · ML Supply Chain',
    name: 'ML Supply Chain Compromise (Model Files)',
    vector:
      'Repackaged pretrained models (such as face-api.js weights) distributed via registries with clean package.json manifests that bypass Snyk SCA.',
    detection:
      'Validates opset_import and per-node domain declarations against trusted ai.onnx namespaces and flags rogue domains such as com.evil.',
    url: 'https://atlas.mitre.org/techniques/AML.T0010',
    Icon: PackageX,
  },
  {
    id: 'AML.T0018',
    tactic: 'Persistence · Backdoor ML Model',
    name: 'Custom Operator Graph Backdoor',
    vector:
      'Inserts non-standard op_type nodes (e.g., PyFuncExec, ShellExec) appended to legitimate inference graphs like MobileNet-SSD.',
    detection:
      'Enumerates every model.graph.node entry, cross-referencing op_type against suspicious custom execution operators and extracting exact hex context.',
    url: 'https://atlas.mitre.org/techniques/AML.T0018',
    Icon: Cpu,
  },
];

interface MitreAtlasReferenceProps {
  highlightedId?: string;
}

export function MitreAtlasReference({ highlightedId }: MitreAtlasReferenceProps) {
  return (
    <section className="border border-[#222C3A] bg-[#0F141B] rounded-lg overflow-hidden">
      <div className="px-5 py-4 border-b border-[#222C3A] flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-base font-semibold text-[#E6EDF3]">
            MITRE ATLAS Threat Reference
          </h3>
          <p className="text-xs text-[#8B98A9] mt-0.5">
            Adversarial Threat Landscape for Artificial-Intelligence Systems mapped to ONNX binary telemetry
          </p>
        </div>
        <a
          href="https://atlas.mitre.org/techniques/"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#1E4B39] bg-[#0B1914] text-xs font-mono text-emerald-400 hover:text-emerald-300 hover:border-emerald-400/60 transition-colors whitespace-nowrap shrink-0"
        >
          <span>atlas.mitre.org</span>
          <ExternalLink className="w-3.5 h-3.5" aria-hidden="true" />
        </a>
      </div>

      <div className="divide-y divide-[#1D2633]">
        {ATLAS_TECHNIQUES.map((item) => {
          const isHighlighted = highlightedId === item.id;
          const IconComponent = item.Icon;
          return (
            <div
              key={item.id}
              className={`px-5 py-4 grid grid-cols-1 lg:grid-cols-12 gap-4 items-start transition-colors ${
                isHighlighted ? 'bg-[#191015]' : 'hover:bg-[#131A23]'
              }`}
            >
              <div className="lg:col-span-3 flex items-start gap-3">
                <div
                  className={`w-9 h-9 rounded-md border flex items-center justify-center shrink-0 mt-0.5 ${
                    isHighlighted
                      ? 'border-[#5F222D] bg-[#241117] text-red-400'
                      : 'border-[#243242] bg-[#0B0F15] text-emerald-400'
                  }`}
                >
                  <IconComponent className="w-4 h-4" aria-hidden={true} />
                </div>
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 font-mono text-sm">
                    <a
                      href={item.url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className={`font-semibold inline-flex items-center gap-1 hover:underline ${
                        isHighlighted ? 'text-red-400' : 'text-emerald-400'
                      }`}
                    >
                      <span>{item.id}</span>
                      <ExternalLink className="w-3 h-3 opacity-75" aria-hidden="true" />
                    </a>
                    {isHighlighted && (
                      <span className="text-xs text-red-400">· Matched</span>
                    )}
                  </div>
                  <p className="text-xs font-mono text-[#8B98A9]">{item.tactic}</p>
                </div>
              </div>

              <div className="lg:col-span-4">
                <p className="text-sm font-medium text-[#E6EDF3]">{item.name}</p>
                <p className="text-xs text-[#9BA7B4] mt-1 leading-relaxed">
                  {item.vector}
                </p>
              </div>

              <div className="lg:col-span-5">
                <p className="text-xs font-mono text-[#8B98A9]">ONNX Ghost Detection</p>
                <p className="text-xs text-[#C9D3DF] mt-1 leading-relaxed">
                  {item.detection}
                </p>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}
