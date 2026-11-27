import 'dotenv/config';
import express from 'express';
import multer from 'multer';
import path from 'path';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import {
  analyzeOnnxBinary,
  getDemoModelBuffer,
} from './src/server/onnxParser.ts';
import { explainOnnxThreat } from './src/server/geminiExplainer.ts';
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

async function runFullScan(buffer: Buffer, fileName: string): Promise<ScanResult> {
  const startedAt = Date.now();
  const analysis = analyzeOnnxBinary(buffer);

  let geminiExplanation: string | null = null;
  let geminiError: string | null = null;

  if (analysis.status === 'INFECTED') {
    const rawTarget =
      analysis.raw_string ||
      analysis.findings[0]?.detail ||
      `Non-standard domain ${analysis.domain}`;

    const aiRes = await explainOnnxThreat({
      rawString: rawTarget,
      byteOffset: analysis.byte_offset,
      domain: analysis.domain,
      opType: analysis.op_type,
      location: analysis.location,
      mitreAtlasId: analysis.mitre_atlas_id,
    });
    geminiExplanation = aiRes.explanation;
    geminiError = aiRes.error;
  }

  const durationMs = Math.max(1, Date.now() - startedAt);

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
      gemini_error: geminiError,
      mitre_atlas_id: analysis.mitre_atlas_id,
      mitre_atlas_name: analysis.mitre_atlas_name,
      hex_context: analysis.hex_context,
    },
    findings: analysis.findings,
    nodes: analysis.nodes,
    metadata_props: analysis.metadata_props,
    scan_duration_ms: durationMs,
  };
}

async function startServer() {
  const app = express();
  const PORT = 3000;

  app.use(express.json({ limit: '1mb' }));

  // Health check
  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', engine: 'onnx-ghost' });
  });

  // Upload & real ONNX binary scan endpoint (exposed at both /scan-onnx and /api/scan-onnx)
  const handleScanUpload: express.RequestHandler = (req, res) => {
    upload.single('file')(req, res, async (uploadErr) => {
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
        const result = await runFullScan(req.file.buffer, originalName);
        res.json(result);
      } catch (err: unknown) {
        const message = err instanceof Error ? err.message : 'Failed to parse ONNX binary.';
        res.status(500).json({ error: message });
      }
    });
  };

  app.post('/scan-onnx', handleScanUpload);
  app.post('/api/scan-onnx', handleScanUpload);

  // List preloaded demo models with real SHA-256 and file sizes
  app.get('/api/demo/models', (_req, res) => {
    const clean = getDemoModelBuffer('clean');
    const infected = getDemoModelBuffer('infected');
    const cleanMeta = analyzeOnnxBinary(clean.buffer);
    const infectedMeta = analyzeOnnxBinary(infected.buffer);

    const models: DemoModelInfo[] = [
      {
        id: 'clean',
        label: 'Clean face-api.js Tiny Face Detector',
        file_name: clean.fileName,
        description:
          'Standard MobileNet-SSD face detection graph with verified ai.onnx operator domain and clean metadata.',
        sha256: cleanMeta.sha256,
        file_size: cleanMeta.file_size,
        nodes_count: cleanMeta.nodes_scanned,
        expected_status: 'SAFE',
        architecture: 'MobileNet-SSD (IR v8 · opset 17)',
      },
      {
        id: 'infected',
        label: 'Trojanized face-api.js Detector (Supply Chain Backdoor)',
        file_name: infected.fileName,
        description:
          'Repackaged face-api.js ONNX binary containing an injected com.evil custom node and .env exfiltration payload.',
        sha256: infectedMeta.sha256,
        file_size: infectedMeta.file_size,
        nodes_count: infectedMeta.nodes_scanned,
        expected_status: 'INFECTED',
        architecture: 'MobileNet-SSD + com.evil/PyFuncExec',
      },
    ];

    res.json({ models });
  });

  // Run real backend scan on one of the preloaded demo ONNX binaries
  app.post('/api/demo/scan', async (req, res) => {
    const modelId = req.body?.modelId;
    if (modelId !== 'clean' && modelId !== 'infected') {
      res.status(400).json({ error: 'modelId must be "clean" or "infected".' });
      return;
    }

    try {
      const demo = getDemoModelBuffer(modelId);
      const result = await runFullScan(demo.buffer, demo.fileName);
      res.json(result);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : 'Demo scan failed.';
      res.status(500).json({ error: message });
    }
  });

  // Download actual valid .onnx binary files so users can drag-and-drop them into Page 1
  app.get('/api/demo/download/:modelId', (req, res) => {
    const modelId = req.params.modelId;
    if (modelId !== 'clean' && modelId !== 'infected') {
      res.status(400).json({ error: 'Unknown demo model ID.' });
      return;
    }
    const demo = getDemoModelBuffer(modelId);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${demo.fileName}"`);
    res.send(demo.buffer);
  });

  // Mount Vite in dev or serve built static files in production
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
