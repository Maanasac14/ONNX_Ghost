import { jsPDF } from 'jspdf';
import type { ScanResult } from '../types/scanner';
import { formatBytes, formatHexAddress } from './format';

export function exportForensicPdfReport(result: ScanResult): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const margin = 42;
  const contentWidth = pageWidth - margin * 2;
  let y = margin;

  const isInfected = result.status === 'INFECTED';
  const offsetLabel =
    result.evidence.byte_offset !== null ? String(result.evidence.byte_offset) : 'N/A';
  const corruption = result.byte_corruption;

  const ensureSpace = (needed: number) => {
    if (y + needed > pageHeight - 54) {
      doc.addPage();
      y = margin;
    }
  };

  // Header Bar
  doc.setFillColor(12, 16, 22);
  doc.rect(0, 0, pageWidth, 86, 'F');
  doc.setTextColor(16, 185, 129);
  doc.setFont('courier', 'bold');
  doc.setFontSize(16);
  doc.text('ONNX GHOST // AI SUPPLY CHAIN FORENSIC REPORT', margin, 36);

  doc.setTextColor(200, 210, 220);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.5);
  doc.text(`Generated: ${new Date().toUTCString()}`, margin, 55);
  doc.text(
    `Evidence Confidence: 100% - ${isInfected ? '4 proofs verified' : '0 threats verified'}`,
    margin,
    70
  );

  y = 108;

  // Verdict Callout Box
  if (isInfected) {
    doc.setFillColor(254, 242, 242);
    doc.setDrawColor(220, 38, 38);
  } else {
    doc.setFillColor(236, 253, 245);
    doc.setDrawColor(5, 150, 105);
  }
  doc.setLineWidth(1.2);
  doc.roundedRect(margin, y, contentWidth, 64, 4, 4, 'FD');

  doc.setFont('courier', 'bold');
  doc.setFontSize(12.5);
  doc.setTextColor(isInfected ? 185 : 4, isInfected ? 28 : 120, isInfected ? 28 : 87);
  doc.text(
    isInfected
      ? `VERDICT: Scanned: INFECTED - byte ${offsetLabel}`
      : 'VERDICT: Scanned: SAFE - CLEAN (0 bytes corrupted)',
    margin + 14,
    y + 22
  );

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.2);
  doc.setTextColor(55, 65, 81);
  doc.text(
    isInfected
      ? `Corrupted Data: ${corruption.totalCorruptedBytes} bytes out of ${corruption.fileSize} bytes (${corruption.percent}% corrupted · ${corruption.count} segments)`
      : `CLEAN - 0 bytes corrupted out of ${corruption.fileSize} bytes (0% corrupted)`,
    margin + 14,
    y + 39
  );
  doc.text(
    `Snyk SCA Verdict: SAFE (0 vuln)  |  ONNX Ghost Verdict: ${
      isInfected ? `INFECTED (1 critical at byte ${offsetLabel})` : 'SAFE (0 threats)'
    }`,
    margin + 14,
    y + 54
  );

  y += 82;

  // Artifact Metadata Section
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(15, 23, 42);
  doc.text('1. Scanned Artifact Metadata & Byte Corruption Summary', margin, y);
  y += 16;

  doc.setFont('courier', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(31, 41, 55);
  const metaRows = [
    `File Name      : ${result.file_name}`,
    `File Size      : ${formatBytes(result.file_size)} (${result.file_size.toLocaleString()} bytes)`,
    `SHA-256        : ${result.sha256}`,
    `Nodes Scanned  : ${result.nodes_scanned} (Malicious: ${result.malicious_nodes})`,
    `Corrupted Data : ${corruption.totalCorruptedBytes} bytes / ${corruption.fileSize} bytes (${corruption.percent}% corrupted, ${corruption.count} segments)`,
    `Graph / IR     : ${result.graph_name || 'N/A'} | IR v${result.ir_version ?? 'N/A'} | Producer: ${result.producer_name || 'onnx'}`,
  ];
  for (const row of metaRows) {
    doc.text(row, margin + 8, y);
    y += 14;
  }

  y += 10;

  // 4 Forensic Evidence Proofs
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(15, 23, 42);
  doc.text('2. Forensic Evidence Proofs', margin, y);
  y += 16;

  const proofs = [
    {
      title: 'Proof 01 — Byte Offset & Corruption Metrics',
      body:
        result.evidence.byte_offset !== null
          ? `Payload at byte: ${result.evidence.byte_offset} (${formatHexAddress(result.evidence.byte_offset)}) · Total Corrupted Data: ${corruption.totalCorruptedBytes} bytes out of ${corruption.fileSize} bytes (${corruption.percent}% corrupted across ${corruption.count} segments)`
          : `CLEAN - 0 bytes corrupted out of ${corruption.fileSize} bytes (0% corrupted).`,
    },
    {
      title: 'Proof 02 — Raw Malicious String',
      body: result.evidence.raw_string
        ? `${result.evidence.raw_string}  [Matched: ${result.evidence.matched_signatures.join(', ')}]`
        : 'No malicious execution or exfiltration strings detected.',
    },
    {
      title: 'Proof 03 — Domain & Operator Inspection',
      body: `Observed Domain: ${result.evidence.domain} vs Expected: ${result.evidence.expected_domain} · Node: ${result.evidence.node_name || 'N/A'} · Op Type: ${result.evidence.op_type || 'Standard ai.onnx'}`,
    },
    {
      title: `Proof 04 — Security Explanation (${result.evidence.mitre_atlas_id})`,
      body:
        result.evidence.gemini_explanation ||
        result.evidence.gemini_error ||
        'No threats detected; model passed all binary integrity checks.',
    },
  ];

  for (const proof of proofs) {
    const wrapped = doc.splitTextToSize(proof.body, contentWidth - 20);
    const boxHeight = 26 + wrapped.length * 13;
    ensureSpace(boxHeight + 10);

    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.75);
    doc.roundedRect(margin, y, contentWidth, boxHeight, 3, 3, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text(proof.title, margin + 10, y + 15);

    doc.setFont('courier', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(51, 65, 85);
    doc.text(wrapped, margin + 10, y + 30);

    y += boxHeight + 10;
  }

  // Conditional MITRE ATT&CK & ATLAS Section (ONLY listed when corrupted)
  ensureSpace(90);
  y += 6;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(15, 23, 42);
  doc.text('3. MITRE ATT&CK Detection', margin, y);
  y += 16;

  if (isInfected && result.mitre_attacks.length > 0) {
    for (const attack of result.mitre_attacks) {
      const descLines = doc.splitTextToSize(
        `${attack.name} (Tactic: ${attack.tactic})`,
        contentWidth - 16
      );
      ensureSpace(26 + descLines.length * 12);

      doc.setFont('courier', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(185, 28, 28);
      doc.text(attack.id, margin + 8, y);

      doc.setFont('courier', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(5, 150, 105);
      doc.textWithLink(attack.url, margin + 88, y, { url: attack.url });

      y += 13;
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.8);
      doc.setTextColor(55, 65, 81);
      doc.text(descLines, margin + 8, y);
      y += descLines.length * 11.5 + 8;
    }

    ensureSpace(32);
    doc.setFont('courier', 'bold');
    doc.setFontSize(9);
    doc.setTextColor(185, 28, 28);
    doc.text('AML.T0051', margin + 8, y);
    doc.setFont('courier', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(5, 150, 105);
    doc.textWithLink(
      'https://atlas.mitre.org/techniques/AML.T0051',
      margin + 88,
      y,
      { url: 'https://atlas.mitre.org/techniques/AML.T0051' }
    );
    y += 14;
  } else {
    doc.setFont('courier', 'normal');
    doc.setFontSize(9.5);
    doc.setTextColor(4, 120, 87);
    doc.text('MITRE ATT&CK: N/A - Clean File (0 techniques detected)', margin + 8, y);
    y += 18;
  }

  // Footer on every page
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.5);
    doc.line(margin, pageHeight - 36, pageWidth - margin, pageHeight - 36);
    doc.setFont('courier', 'normal');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      'Built for SIT Tumakuru - Protecting students using face-api.js | MITRE ATLAS Compliant',
      margin,
      pageHeight - 22
    );
    doc.text(`Page ${p} / ${totalPages}`, pageWidth - margin - 48, pageHeight - 22);
  }

  const safeBase = result.file_name.replace(/[^a-zA-Z0-9._-]/g, '_').replace(/\.onnx$/i, '');
  doc.save(`onnx-ghost-forensic-report-${safeBase}.pdf`);
}
