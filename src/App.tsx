import { useState } from 'react';
import { FlaskConical, Ghost, Terminal, Upload } from 'lucide-react';
import { UploadScannerPage } from './components/UploadScannerPage';
import { DemoShowcasePage } from './components/DemoShowcasePage';
import { FastApiSetupModal } from './components/FastApiSetupModal';

type ActivePage = 'upload' | 'demo';

export default function App() {
  const [activePage, setActivePage] = useState<ActivePage>('upload');
  const [setupOpen, setSetupOpen] = useState(false);

  return (
    <div className="min-h-screen bg-[#090C10] terminal-grid-bg text-[#E6EDF3] flex flex-col lg:flex-row">
      {/* Persistent Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 border-r border-[#1D2633] bg-[#0B0F15]/95">
        <div className="h-16 px-5 border-b border-[#1D2633] flex items-center gap-2.5">
          <Ghost
            className="w-5 h-5 text-emerald-400 shrink-0 drop-shadow-[0_0_8px_rgba(16,185,129,0.55)]"
            aria-hidden="true"
          />
          <span className="font-display text-lg font-bold tracking-tight text-[#E6EDF3] whitespace-nowrap">
            ONNX Ghost
          </span>
        </div>

        <nav aria-label="Primary dashboard navigation" className="p-3 space-y-1 flex-1">
          <p className="px-3 pt-2 pb-1.5 font-mono text-[11px] text-[#6E7C8F]">
            Scanner Workspace
          </p>

          <button
            type="button"
            onClick={() => setActivePage('upload')}
            aria-current={activePage === 'upload' ? 'page' : undefined}
            className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-md text-sm font-medium transition-all text-left whitespace-nowrap cursor-pointer ${
              activePage === 'upload'
                ? 'bg-[#10201C] text-emerald-300 border border-emerald-500/35 shadow-[0_0_16px_-6px_rgba(16,185,129,0.45)]'
                : 'text-[#9BA7B4] hover:text-[#E6EDF3] hover:bg-[#111720] border border-transparent'
            }`}
          >
            <Upload className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Upload ONNX File</span>
          </button>

          <button
            type="button"
            onClick={() => setActivePage('demo')}
            aria-current={activePage === 'demo' ? 'page' : undefined}
            className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-md text-sm font-medium transition-all text-left whitespace-nowrap cursor-pointer ${
              activePage === 'demo'
                ? 'bg-[#10201C] text-emerald-300 border border-emerald-500/35 shadow-[0_0_16px_-6px_rgba(16,185,129,0.45)]'
                : 'text-[#9BA7B4] hover:text-[#E6EDF3] hover:bg-[#111720] border border-transparent'
            }`}
          >
            <FlaskConical className="w-4 h-4 shrink-0" aria-hidden="true" />
            <span>Demo Showcase</span>
          </button>
        </nav>

        <div className="p-4 border-t border-[#1D2633] space-y-2 text-xs font-mono text-[#7C8B9E]">
          <div className="flex items-center justify-between">
            <span>Target Format</span>
            <span className="text-[#C9D3DF]">ONNX Protobuf</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Taxonomy</span>
            <span className="text-[#C9D3DF]">MITRE ATLAS</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Trusted Domain</span>
            <span className="text-emerald-400">ai.onnx</span>
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Top Bar: Clean 3-Zone Contract */}
        <header className="h-16 px-4 sm:px-6 lg:px-8 border-b border-[#1D2633] bg-[#0B0F15]/95 flex items-center justify-between gap-6">
          {/* Zone 1: Mobile Brand / Desktop Breadcrumb */}
          <div className="flex items-center gap-2.5 min-w-0">
            <Ghost
              className="w-5 h-5 text-emerald-400 shrink-0 lg:hidden drop-shadow-[0_0_8px_rgba(16,185,129,0.55)]"
              aria-hidden="true"
            />
            <span className="font-display text-base font-bold text-[#E6EDF3] whitespace-nowrap shrink-0 lg:hidden">
              ONNX Ghost
            </span>
            <div className="hidden lg:flex items-center gap-2 text-xs font-mono text-[#8B98A9] whitespace-nowrap">
              <span>AI Supply Chain Scanner</span>
              <span aria-hidden="true">/</span>
              <span className="text-[#E6EDF3]">
                {activePage === 'upload' ? 'Upload ONNX File' : 'Demo Showcase'}
              </span>
            </div>
          </div>

          {/* Zone 2: Clean Single-Line Nav Links */}
          <nav aria-label="Quick navigation" className="flex items-center gap-5 text-sm font-medium">
            <button
              type="button"
              onClick={() => setActivePage('upload')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activePage === 'upload'
                  ? 'border-emerald-400 text-[#E6EDF3]'
                  : 'border-transparent text-[#8B98A9] hover:text-[#E6EDF3]'
              }`}
            >
              Upload Scan
            </button>
            <button
              type="button"
              onClick={() => setActivePage('demo')}
              className={`py-1 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activePage === 'demo'
                  ? 'border-emerald-400 text-[#E6EDF3]'
                  : 'border-transparent text-[#8B98A9] hover:text-[#E6EDF3]'
              }`}
            >
              Demo Showcase
            </button>
          </nav>

          {/* Zone 3: Single Primary Action */}
          <div className="shrink-0">
            <button
              type="button"
              onClick={() => setSetupOpen(true)}
              className="px-3.5 py-2 rounded-md border border-[#263242] bg-[#121821] text-xs font-mono font-medium text-[#E6EDF3] hover:border-emerald-500/50 hover:text-emerald-300 transition-colors inline-flex items-center gap-2 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Terminal className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
              <span>FastAPI Setup</span>
            </button>
          </div>
        </header>

        {/* Main Workspace Canvas */}
        <main className="flex-1 w-full max-w-[1280px] mx-auto px-4 sm:px-6 lg:px-8 py-8">
          {activePage === 'upload' ? <UploadScannerPage /> : <DemoShowcasePage />}
        </main>

        {/* Footer */}
        <footer className="border-t border-[#1D2633] bg-[#0B0F15]/95 px-4 sm:px-6 lg:px-8 py-4">
          <div className="max-w-[1280px] mx-auto flex flex-col sm:flex-row items-center justify-between gap-2 text-xs font-mono text-[#8B98A9]">
            <p className="text-center sm:text-left">
              Built for SIT Tumakuru - Protecting students using face-api.js | MITRE ATLAS Compliant
            </p>
            <a
              href="https://atlas.mitre.org/techniques/AML.T0051"
              target="_blank"
              rel="noopener noreferrer"
              className="text-emerald-400 hover:text-emerald-300 transition-colors whitespace-nowrap shrink-0"
            >
              AML.T0051 Reference
            </a>
          </div>
        </footer>
      </div>

      <FastApiSetupModal open={setupOpen} onClose={() => setSetupOpen(false)} />
    </div>
  );
}
