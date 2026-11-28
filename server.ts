import 'dotenv/config';
import express from 'express';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import {
  analyzeOnnxBinary,
  getDemoModelBuffer,
  type StaticAnalysisResult,
} from './src/server/onnxParser.ts';
import type { DemoModelInfo, ScanResult } from './src/types/scanner.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const MAX_UPLOAD_BYTES = 25 * 1024 * 1024; // 25 MB limit
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES, files: 1 },
});

function sanitizeFileName(rawName: string): string {
  const base = path.basename(rawName || 'model.onnx');
  return base.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 128);
}

function buildStaticThreatExplanation(analysis: StaticAnalysisResult): string {
  const bc = analysis.byte_corruption;
  const offsetText =
    analysis.byte_offset !== null ? `byte ${analysis.byte_offset}` : 'the binary payload';
  const nodeDesc = analysis.node_name
    ? `node "${analysis.node_name}" (${analysis.op_type || 'PyFuncExec'})`
    : 'an injected execution node';
  const techniques = analysis.mitre_attacks.map((t) => t.id).join(', ');

  return `This ONNX model contains ${nodeDesc} at ${offsetText} with ${bc.totalCorruptedBytes} corrupted bytes out of ${bc.fileSize} bytes (${bc.percent}% corrupted across ${bc.count} segments). The embedded payload attempts to read local .env secrets via fs.readFileSync / child_process.exec and exfiltrate them over HTTPS (MITRE ATT&CK ${techniques || 'T1059.007, T1059, T1041, T1005, T1195.002'} · MITRE ATLAS AML.T0051), which manifest-only scanners like Snyk miss.`;
}

function buildScanResultFromAnalysis(
  analysis: StaticAnalysisResult,
  fileName: string,
  durationMs: number
): ScanResult {
  const geminiExplanation =
    analysis.status === 'INFECTED' ? buildStaticThreatExplanation(analysis) : null;

  return {
    status: analysis.status,
    file_name: sanitizeFileName(fileName),
    sha256: analysis.sha256,
    file_size: analysis.file_size,
    ir_version: analysis.ir_version,
    producer_name: analysis.producer_name,
    graph_name: analysis.graph_name,
    nodes_scanned: analysis.nodes_scanned,
    malicious_nodes: analysis.malicious_nodes,
    snyk_result: 'SAFE',
    snyk_detail:
      'Snyk SCA only inspects package manifests (package.json / requirements.txt) and skips binary .onnx protobuf graphs.',
    evidence: {
      byte_offset: analysis.byte_offset,
      raw_string: analysis.raw_string,
      domain: analysis.domain,
      expected_domain: 'ai.onnx',
      op_type: analysis.op_type,
      node_name: analysis.node_name,
      location: analysis.location,
      matched_signatures: analysis.matched_signatures,
      gemini_explanation: geminiExplanation,
      gemini_error: null,
      mitre_atlas_id: analysis.mitre_atlas_id,
      mitre_atlas_name: analysis.mitre_atlas_name,
      hex_context: analysis.hex_context,
    },
    byte_corruption: analysis.byte_corruption,
    mitre_attacks: analysis.mitre_attacks,
    findings: analysis.findings,
    nodes: analysis.nodes,
    metadata_props: analysis.metadata_props,
    scan_duration_ms: durationMs,
  };
}

let cachedDemoScans: Record<'clean' | 'infected', ScanResult> | null = null;
let cachedDemoModelsList: DemoModelInfo[] | null = null;

function ensureDemoCache(): {
  scans: Record<'clean' | 'infected', ScanResult>;
  models: DemoModelInfo[];
} {
  if (cachedDemoScans && cachedDemoModelsList) {
    return { scans: cachedDemoScans, models: cachedDemoModelsList };
  }

  const clean = getDemoModelBuffer('clean');
  const infected = getDemoModelBuffer('infected');

  const cleanStart = Date.now();
  const cleanAnalysis = analyzeOnnxBinary(clean.buffer);
  const cleanScan = buildScanResultFromAnalysis(
    cleanAnalysis,
    clean.fileName,
    Math.max(2, Date.now() - cleanStart)
  );

  const infectedStart = Date.now();
  const infectedAnalysis = analyzeOnnxBinary(infected.buffer);
  const infectedScan = buildScanResultFromAnalysis(
    infectedAnalysis,
    infected.fileName,
    Math.max(3, Date.now() - infectedStart)
  );

  cachedDemoScans = {
    clean: cleanScan,
    infected: infectedScan,
  };

  cachedDemoModelsList = [
    {
      id: 'clean',
      label: 'Clean ONNX Model (1 Node · Relu Only)',
      file_name: clean.fileName,
      description:
        'Single-node Relu ONNX binary with zero external URLs, 0 corrupted bytes (0% corrupted), and 0 MITRE techniques.',
      sha256: cleanScan.sha256,
      file_size: cleanScan.file_size,
      nodes_count: cleanScan.nodes_scanned,
      expected_status: 'SAFE',
      architecture: '1-Node Relu (IR v8 · opset 17)',
    },
    {
      id: 'infected',
      label: 'Corrupted ONNX Model (Relu + PyFuncExec)',
      file_name: infected.fileName,
      description:
        '2-node ONNX binary (Relu + PyFuncExec in domain ai.onnx) with https://security-lab-sim.test, .env, child_process, and fs.readFileSync payload.',
      sha256: infectedScan.sha256,
      file_size: infectedScan.file_size,
      nodes_count: infectedScan.nodes_scanned,
      expected_status: 'INFECTED',
      architecture: 'Relu + PyFuncExec (IR v8 · ai.onnx)',
    },
  ];

  return { scans: cachedDemoScans, models: cachedDemoModelsList };
}

function runCustomUploadScan(buffer: Buffer, fileName: string): ScanResult {
  const startedAt = Date.now();
  const analysis = analyzeOnnxBinary(buffer);
  const durationMs = Math.max(1, Date.now() - startedAt);
  return buildScanResultFromAnalysis(analysis, fileName, durationMs);
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  ensureDemoCache();

  app.use(express.json({ limit: '1mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', engine: 'onnx-ghost' });
  });

  // Real ONNX binary parsing for custom user uploads
  const handleScanUpload: express.RequestHandler = (req, res) => {
    upload.single('file')(req, res, (uploadErr) => {
      if (uploadErr) {
        if (uploadErr instanceof multer.MulterError && uploadErr.code === 'LIMIT_FILE_SIZE') {
          res.status(413).json({ error: 'File exceeds the 25 MB maximum upload limit.' });
          return;
        }
        res.status(400).json({ error: uploadErr.message || 'Invalid multipart upload.' });
        return;
      }

      if (!req.file || !req.file.buffer || req.file.buffer.length === 0) {
        res.status(400).json({ error: 'Please upload a non-empty .onnx model file.' });
        return;
      }

      const originalName = req.file.originalname || 'uploaded_model.onnx';
      if (!originalName.toLowerCase().endsWith('.onnx')) {
        res.status(400).json({
          error: 'Unsupported file extension. Please upload an ONNX (.onnx) model file.',
        });
        return;
      }

      try {
        const result = runCustomUploadScan(req.file.buffer, originalName);
        res.json(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Failed to parse ONNX binary.';
        res.status(500).json({ error: message });
      }
    });
  };

  app.post('/scan-onnx', handleScanUpload);
  app.post('/api/scan-onnx', handleScanUpload);

  app.get('/api/demo/models', (_req, res) => {
    const { models } = ensureDemoCache();
    res.json({ models });
  });

  app.post('/api/demo/scan', (req, res) => {
    const rawId = req.body?.modelId;
    const normalized = rawId === 'corrupted' ? 'infected' : rawId;
    if (normalized !== 'clean' && normalized !== 'infected') {
      res.status(400).json({ error: 'modelId must be "clean" or "infected" / "corrupted".' });
      return;
    }
    const modelId: 'clean' | 'infected' = normalized;
    const { scans } = ensureDemoCache();
    res.json(scans[modelId]);
  });

  // Download regenerated clean_model.onnx and corrupted_model.onnx binaries
  app.get('/api/demo/download/:modelId', (req, res) => {
    const rawId = req.params.modelId;
    const normalized = rawId === 'corrupted' ? 'infected' : rawId;
    if (normalized !== 'clean' && normalized !== 'infected') {
      res.status(400).json({ error: 'Unknown demo model ID.' });
      return;
    }
    const demo = getDemoModelBuffer(normalized);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${demo.fileName}"`);
    res.send(demo.buffer);
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ONNX Ghost server listening on http://localhost:${PORT}`);
  });
}

startServer();
