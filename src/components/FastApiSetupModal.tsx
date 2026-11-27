import { useState } from 'react';
import { Check, Copy, X } from 'lucide-react';

interface FastApiSetupModalProps {
  open: boolean;
  onClose: () => void;
}

const SETUP_SNIPPETS = [
  {
    id: 'pip',
    title: '1. Install Python FastAPI & ONNX Dependencies',
    command: 'pip install fastapi onnx uvicorn google-generativeai python-multipart',
  },
  {
    id: 'generate',
    title: '2. Generate Clean & Infected ONNX Demo Models',
    command: 'python backend/generate_infected_onnx.py',
  },
  {
    id: 'uvicorn',
    title: '3. Start the FastAPI Scanner Backend',
    command: 'export GEMINI_API_KEY="your-key" && uvicorn backend.main:app --reload --port 8000',
  },
  {
    id: 'npm',
    title: '4. Install & Run Frontend Dashboard',
    command: 'npm install && npm run dev',
  },
];

export function FastApiSetupModal({ open, onClose }: FastApiSetupModalProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (!open) return null;

  const copyText = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      // Clipboard unavailable
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/75 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="fastapi-setup-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl rounded-lg border border-[#263242] bg-[#0F141B] overflow-hidden"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-5 py-4 border-b border-[#222C3A] flex items-center justify-between gap-4">
          <div>
            <h2 id="fastapi-setup-title" className="text-base font-semibold text-[#E6EDF3]">
              Local FastAPI Backend &amp; ONNX Generator Setup
            </h2>
            <p className="text-xs text-[#8B98A9] mt-0.5">
              Complete Python FastAPI scanner (<span className="font-mono">backend/main.py</span>) and trojan generator (<span className="font-mono">backend/generate_infected_onnx.py</span>) included in this project.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close setup modal"
            className="p-1.5 rounded text-[#8B98A9] hover:text-[#E6EDF3] hover:bg-[#1A2330] transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4 max-h-[75vh] overflow-y-auto">
          {SETUP_SNIPPETS.map((item) => (
            <div key={item.id} className="space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-medium text-[#C9D3DF]">{item.title}</span>
                <button
                  type="button"
                  onClick={() => copyText(item.id, item.command)}
                  className="inline-flex items-center gap-1 text-xs font-mono text-[#8B98A9] hover:text-emerald-400 transition-colors cursor-pointer"
                >
                  {copiedId === item.id ? (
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
              </div>
              <pre className="p-3 rounded bg-[#090C10] border border-[#1E2734] font-mono text-xs text-emerald-300 overflow-x-auto">
                <code>{item.command}</code>
              </pre>
            </div>
          ))}

          <div className="pt-3 border-t border-[#1E2734] text-xs text-[#8B98A9] leading-relaxed">
            In this live preview, <span className="font-mono text-[#C9D3DF]">POST /scan-onnx</span> and <span className="font-mono text-[#C9D3DF]">POST /api/scan-onnx</span> run an identical spec-accurate ONNX Protobuf parser on Node.js with live server-side Gemini explanations.
          </div>
        </div>
      </div>
    </div>
  );
}
