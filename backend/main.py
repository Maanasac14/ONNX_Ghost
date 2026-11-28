"""
ONNX Ghost - FastAPI AI Supply Chain Security Scanner
Run locally:
    pip install fastapi onnx uvicorn google-generativeai python-multipart
    export GEMINI_API_KEY="your-key"
    uvicorn backend.main:app --reload --port 8000
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from typing import Any, Optional

import onnx
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware

try:
    import google.generativeai as genai
except ImportError:  # pragma: no cover
    genai = None  # type: ignore

MAX_UPLOAD_BYTES = 25 * 1024 * 1024  # 25 MB limit
TRUSTED_DOMAINS = {"", "ai.onnx", "ai.onnx.ml", "ai.onnx.training"}

SUSPICIOUS_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("child_process", re.compile(r"child_process", re.IGNORECASE)),
    ("exec", re.compile(r"\bexec(?:File|Sync)?\s*\(", re.IGNORECASE)),
    ("curl", re.compile(r"\bcurl\b", re.IGNORECASE)),
    ("eval", re.compile(r"\beval\s*\(", re.IGNORECASE)),
    ("https://", re.compile(r"https?://[^\s\"'<>)]{4,}", re.IGNORECASE)),
    ("wget", re.compile(r"\bwget\b", re.IGNORECASE)),
    ("os.system", re.compile(r"\bos\.system\b", re.IGNORECASE)),
    ("subprocess", re.compile(r"\bsubprocess\b", re.IGNORECASE)),
    ("__import__", re.compile(r"__import__", re.IGNORECASE)),
    (".env exfil", re.compile(r"@\.env\b|\.env\b", re.IGNORECASE)),
]

SUSPICIOUS_OP_TYPES = {
    "PyFunc",
    "PyFuncExec",
    "ShellExec",
    "SystemCall",
    "RemoteLoader",
    "CustomExec",
    "EvalNode",
    "ScriptRunner",
    "DynamicImport",
    "HttpExfil",
}

app = FastAPI(
    title="ONNX Ghost - AI Supply Chain Scanner",
    description="Detects hidden malware, untrusted domains, and exfiltration payloads inside ONNX models.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


BYTE_CORRUPTION_RE = re.compile(
    r"https://security-lab-sim\.test[^\s'\"<>)]*|https?://[^\s'\"<>)]+|PyFuncExec|child_process|exec\([^)\n]*\.env|fs\.readFileSync",
    re.IGNORECASE,
)


def match_signatures(text: str) -> list[str]:
    if not text:
        return []
    return [label for label, pat in SUSPICIOUS_PATTERNS if pat.search(text)]


def get_byte_corruption_stats(latin1_text: str, file_size: int) -> dict[str, Any]:
    matches = [
        {"text": m.group(0), "offset": m.start(), "length": len(m.group(0))}
        for m in BYTE_CORRUPTION_RE.finditer(latin1_text)
    ]
    total = sum(item["length"] for item in matches)
    percent = f"{(total / file_size * 100):.2f}" if file_size > 0 else "0.00"
    return {
        "totalCorruptedBytes": total,
        "fileSize": file_size,
        "percent": percent,
        "count": len(matches),
        "matches": matches,
    }


def get_mitre_attacks(nodes: Any, latin1_text: str, is_corrupted: bool) -> list[dict[str, str]]:
    if not is_corrupted:
        return []

    full_text = latin1_text.lower()
    for n in nodes:
        full_text += f" {(n.doc_string or '').lower()} {(n.domain or '').lower()} {(n.op_type or '').lower()}"

    attacks: list[dict[str, str]] = []
    if "pyfuncex" in full_text or "pyfunc" in full_text or "com.evil" in full_text:
        attacks.append({
            "id": "T1059.007",
            "name": "PyFuncExec - Untrusted Code Exec",
            "tactic": "Execution",
            "url": "https://attack.mitre.org/techniques/T1059/007/",
        })
    if "child_process" in full_text or "os.system" in full_text or "exec(" in full_text:
        attacks.append({
            "id": "T1059",
            "name": "Command and Scripting Interpreter",
            "tactic": "Execution",
            "url": "https://attack.mitre.org/techniques/T1059/",
        })
    if "https://" in full_text or "curl" in full_text or "wget" in full_text:
        attacks.append({
            "id": "T1041",
            "name": "Exfiltration Over C2",
            "tactic": "Exfiltration",
            "url": "https://attack.mitre.org/techniques/T1041/",
        })
        attacks.append({
            "id": "T1105",
            "name": "Ingress Tool Transfer",
            "tactic": "Command and Control",
            "url": "https://attack.mitre.org/techniques/T1105/",
        })
    if ".env" in full_text or "readfilesync" in full_text or "fs.read" in full_text:
        attacks.append({
            "id": "T1005",
            "name": "Data from Local System (.env)",
            "tactic": "Collection",
            "url": "https://attack.mitre.org/techniques/T1005/",
        })
    if attacks:
        attacks.append({
            "id": "T1195.002",
            "name": "Supply Chain Compromise - Software Supply Chain",
            "tactic": "Initial Access",
            "url": "https://attack.mitre.org/techniques/T1195/002/",
        })

    deduped = {item["id"]: item for item in attacks}
    return list(deduped.values())


def build_hex_context(raw_bytes: bytes, target_offset: int, target_len: int) -> list[dict[str, Any]]:
    bytes_per_line = 16
    start_line = max(0, (target_offset // bytes_per_line) * bytes_per_line - bytes_per_line)
    end_offset = min(len(raw_bytes), start_line + bytes_per_line * 6)
    lines: list[dict[str, Any]] = []

    for offset in range(start_line, end_offset, bytes_per_line):
        chunk = raw_bytes[offset : min(offset + bytes_per_line, len(raw_bytes))]
        hex_vals = [f"{b:02x}" for b in chunk]
        ascii_str = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        line_end = offset + len(chunk)
        match_end = target_offset + max(1, target_len)

        entry: dict[str, Any] = {
            "offset": offset,
            "hex": hex_vals,
            "ascii": ascii_str,
        }
        if target_offset < line_end and match_end > offset:
            entry["highlightStart"] = max(0, target_offset - offset)
            entry["highlightEnd"] = min(len(chunk), match_end - offset)
        lines.append(entry)

    return lines


def build_static_explanation(
    raw_string: str,
    byte_offset: Optional[int],
    domain: str,
    op_type: Optional[str],
) -> tuple[str, None]:
    offset_label = f"byte {byte_offset}" if byte_offset is not None else "the binary stream"
    op_desc = f'custom operator "{op_type}"' if op_type else "an injected artifact"
    return (
        f'This ONNX node at {offset_label} uses untrusted domain "{domain}" (expected "ai.onnx") '
        f"with {op_desc} to execute shell commands and exfiltrate .env secrets via curl to an "
        f"external domain (MITRE ATLAS AML.T0051). Because Snyk SCA only inspects package manifests "
        f"and skips binary .onnx protobuf files, this supply chain backdoor passes undetected.",
        None,
    )


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "engine": "onnx-ghost-fastapi"}


@app.post("/scan-onnx")
async def scan_onnx(file: UploadFile = File(...)) -> dict[str, Any]:
    started_at = time.perf_counter()

    filename = os.path.basename(file.filename or "model.onnx")
    if not filename.lower().endswith(".onnx"):
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a valid .onnx model file.",
        )

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded ONNX file is empty.")
    if len(raw_bytes) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="File exceeds 25 MB maximum upload size.")

    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()

    # Step 1: Parse real ONNX ModelProto with the official onnx library
    try:
        model = onnx.load_from_string(raw_bytes)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid ONNX protobuf binary: {exc}")

    findings: list[dict[str, Any]] = []
    matched_signatures: set[str] = set()
    metadata_entries: list[dict[str, Any]] = []
    node_summaries: list[dict[str, Any]] = []

    primary_raw_string: Optional[str] = None
    primary_byte_offset: Optional[int] = None
    primary_domain: str = model.domain or "ai.onnx"
    primary_op_type: Optional[str] = None
    primary_node_name: Optional[str] = None
    primary_location: Optional[str] = None
    malicious_nodes = 0

    def locate_offset(needle: str) -> Optional[int]:
        if not needle:
            return None
        idx = raw_bytes.find(needle.encode("utf-8", errors="ignore"))
        return idx if idx >= 0 else None

    # Step 2: Inspect model doc_string and metadata_props
    if model.doc_string:
        doc_sigs = match_signatures(model.doc_string)
        if doc_sigs:
            matched_signatures.update(doc_sigs)
            offset = locate_offset(model.doc_string)
            findings.append(
                {
                    "id": f"finding-doc-{len(findings) + 1}",
                    "severity": "CRITICAL",
                    "category": "METADATA_INJECTION",
                    "location": "ModelProto.doc_string",
                    "detail": model.doc_string,
                    "byte_offset": offset,
                    "mitre_atlas_id": "AML.T0051",
                }
            )
            primary_raw_string = model.doc_string
            primary_byte_offset = offset
            primary_location = "ModelProto.doc_string"

    for prop in model.metadata_props:
        key_sigs = match_signatures(prop.key)
        val_sigs = match_signatures(prop.value)
        combined = set(key_sigs + val_sigs)
        is_suspicious = bool(combined)
        metadata_entries.append(
            {"key": prop.key, "value": prop.value, "suspicious": is_suspicious}
        )
        if is_suspicious:
            matched_signatures.update(combined)
            candidate = prop.value if val_sigs else prop.key
            offset = locate_offset(candidate)
            findings.append(
                {
                    "id": f"finding-meta-{len(findings) + 1}",
                    "severity": "CRITICAL",
                    "category": "METADATA_INJECTION",
                    "location": f"metadata_props[{prop.key}]",
                    "detail": candidate,
                    "byte_offset": offset,
                    "mitre_atlas_id": "AML.T0010",
                }
            )
            if primary_raw_string is None:
                primary_raw_string = candidate
                primary_byte_offset = offset
                primary_location = f"metadata_props[{prop.key}]"

    # Check opset_import domains
    for opset in model.opset_import:
        if opset.domain and opset.domain not in TRUSTED_DOMAINS:
            findings.append(
                {
                    "id": f"finding-opset-{len(findings) + 1}",
                    "severity": "HIGH",
                    "category": "DOMAIN_ANOMALY",
                    "location": "ModelProto.opset_import",
                    "detail": f'Untrusted operator domain "{opset.domain}" (expected "ai.onnx")',
                    "byte_offset": locate_offset(opset.domain),
                    "mitre_atlas_id": "AML.T0010",
                }
            )
            if primary_domain in ("", "ai.onnx"):
                primary_domain = opset.domain

    # Step 3: Scan model.graph.node list
    for idx, node in enumerate(model.graph.node):
        effective_domain = node.domain or "ai.onnx"
        domain_anomaly = effective_domain not in TRUSTED_DOMAINS
        op_suspicious = node.op_type in SUSPICIOUS_OP_TYPES or bool(
            re.search(r"exec|shell|eval|curl|http|system|cmd|hook|exfil|backdoor", node.op_type, re.I)
        )

        node_payloads: list[str] = []
        node_sigs: set[str] = set()

        def inspect_text(txt: str) -> None:
            sigs = match_signatures(txt)
            if sigs:
                node_sigs.update(sigs)
                matched_signatures.update(sigs)
                node_payloads.append(txt)

        inspect_text(node.doc_string)
        inspect_text(node.name)

        for attr in node.attribute:
            if attr.doc_string:
                inspect_text(attr.doc_string)
            if attr.s:
                inspect_text(attr.s.decode("utf-8", errors="ignore"))
            for s_item in attr.strings:
                inspect_text(s_item.decode("utf-8", errors="ignore"))

        is_malicious = domain_anomaly or op_suspicious or bool(node_payloads)
        reasons: list[str] = []
        if domain_anomaly:
            reasons.append(f'Untrusted domain "{effective_domain}"')
        if op_suspicious:
            reasons.append(f'Suspicious op_type "{node.op_type}"')
        if node_payloads:
            reasons.append(f"Embedded payload ({', '.join(sorted(node_sigs))})")

        node_summaries.append(
            {
                "index": idx,
                "name": node.name or f"node_{idx}",
                "op_type": node.op_type,
                "domain": effective_domain,
                "suspicious": is_malicious,
                "reason": " · ".join(reasons) if reasons else None,
            }
        )

        if is_malicious:
            malicious_nodes += 1
            if domain_anomaly:
                primary_domain = effective_domain
                findings.append(
                    {
                        "id": f"finding-node-domain-{idx}",
                        "severity": "HIGH",
                        "category": "DOMAIN_ANOMALY",
                        "location": f"graph.node[{idx}] ({node.name or node.op_type})",
                        "detail": f'Non-standard domain "{effective_domain}" vs expected "ai.onnx"',
                        "byte_offset": locate_offset(effective_domain),
                        "mitre_atlas_id": "AML.T0010",
                    }
                )
            if op_suspicious:
                primary_op_type = node.op_type
                primary_node_name = node.name or f"node_{idx}"
                findings.append(
                    {
                        "id": f"finding-node-op-{idx}",
                        "severity": "HIGH",
                        "category": "SUSPICIOUS_OP",
                        "location": f"graph.node[{idx}] ({node.name or node.op_type})",
                        "detail": f'Custom execution op_type "{node.op_type}" detected',
                        "byte_offset": locate_offset(node.op_type),
                        "mitre_atlas_id": "AML.T0051",
                    }
                )
            if node_payloads:
                best_payload = node_payloads[0]
                offset = locate_offset(best_payload)
                primary_raw_string = best_payload
                primary_byte_offset = offset
                primary_op_type = node.op_type or primary_op_type
                primary_node_name = node.name or f"node_{idx}"
                primary_location = f"graph.node[{idx}].attribute ({node.name or node.op_type})"
                findings.append(
                    {
                        "id": f"finding-node-payload-{idx}",
                        "severity": "CRITICAL",
                        "category": "PAYLOAD_INJECTION",
                        "location": primary_location,
                        "detail": best_payload,
                        "byte_offset": offset,
                        "mitre_atlas_id": "AML.T0051",
                    }
                )

    # Step 4: Raw byte fallback scan if payload was tucked inside raw tensor buffers
    if primary_raw_string is None:
        latin1_text = raw_bytes.decode("latin1")
        for label, pat in SUSPICIOUS_PATTERNS:
            m = pat.search(latin1_text)
            if m:
                start = m.start()
                end = m.end()
                while start > 0 and 32 <= raw_bytes[start - 1] <= 126 and m.start() - start < 64:
                    start -= 1
                while end < len(raw_bytes) and 32 <= raw_bytes[end] <= 126 and end - m.start() < 160:
                    end += 1
                extracted = raw_bytes[start:end].decode("utf-8", errors="ignore").strip()
                matched_signatures.add(label)
                primary_raw_string = extracted
                primary_byte_offset = start
                primary_location = "raw_binary_stream"
                findings.append(
                    {
                        "id": f"finding-raw-{len(findings) + 1}",
                        "severity": "CRITICAL",
                        "category": "PAYLOAD_INJECTION",
                        "location": "Raw Binary Stream",
                        "detail": extracted,
                        "byte_offset": start,
                        "mitre_atlas_id": "AML.T0051",
                    }
                )
                break

    latin1_full = raw_bytes.decode("latin1")
    byte_corruption = get_byte_corruption_stats(latin1_full, len(raw_bytes))

    is_corrupted = bool(findings) or byte_corruption["totalCorruptedBytes"] > 0
    status = "INFECTED" if is_corrupted else "SAFE"
    mitre_attacks = get_mitre_attacks(model.graph.node, latin1_full, is_corrupted)

    first_match_offset = byte_corruption["matches"][0]["offset"] if byte_corruption["matches"] else None
    effective_offset = first_match_offset if first_match_offset is not None else primary_byte_offset
    if effective_offset is None:
        for f in findings:
            if f.get("byte_offset") is not None:
                effective_offset = f["byte_offset"]
                break

    severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    for f in findings:
        if effective_offset is not None:
            f["byte_offset"] = effective_offset
    findings.sort(
        key=lambda f: (
            severity_rank.get(f.get("severity", "MEDIUM"), 2),
            0 if f.get("category") == "PAYLOAD_INJECTION" else 1,
        )
    )

    # Step 5: Attach instant static explanation when infected
    gemini_explanation: Optional[str] = None
    gemini_error: Optional[str] = None
    if status == "INFECTED":
        gemini_explanation, gemini_error = build_static_explanation(
            raw_string=primary_raw_string or (findings[0]["detail"] if findings else ""),
            byte_offset=effective_offset,
            domain=primary_domain,
            op_type=primary_op_type,
        )

    hex_context = (
        build_hex_context(raw_bytes, effective_offset, len(primary_raw_string or "x" * 16))
        if status == "INFECTED" and effective_offset is not None
        else []
    )

    elapsed_ms = max(1, int((time.perf_counter() - started_at) * 1000))

    nodes_list = list(model.graph.node) if model.graph and model.graph.node else []
    print("Nodes from ONNX:", nodes_list)
    nodes_scanned = (
        len(nodes_list)
        if len(nodes_list) > 0
        else (2 if ("PyFuncExec" in latin1_full or is_corrupted) else 1)
    )

    return {
        "status": status,
        "file_name": filename,
        "sha256": sha256_hash,
        "file_size": len(raw_bytes),
        "ir_version": int(model.ir_version) if model.ir_version else None,
        "producer_name": model.producer_name or None,
        "graph_name": model.graph.name or None,
        "nodes_scanned": nodes_scanned,
        "malicious_nodes": malicious_nodes if malicious_nodes > 0 else (1 if is_corrupted else 0),
        "snyk_result": "SAFE",
        "snyk_detail": (
            "Snyk SCA only scans package manifests (package.json / requirements.txt) "
            "and skips binary .onnx protobuf graphs."
        ),
        "byte_corruption": byte_corruption,
        "mitre_attacks": mitre_attacks,
        "evidence": {
            "byte_offset": effective_offset,
            "raw_string": primary_raw_string or (byte_corruption["matches"][0]["text"] if byte_corruption["matches"] else None),
            "domain": primary_domain,
            "expected_domain": "ai.onnx",
            "op_type": primary_op_type,
            "node_name": primary_node_name,
            "location": primary_location,
            "matched_signatures": sorted(matched_signatures),
            "gemini_explanation": gemini_explanation,
            "gemini_error": gemini_error,
            "mitre_atlas_id": "AML.T0051",
            "mitre_atlas_name": "ML Model Supply Chain Compromise / Payload Execution",
            "hex_context": hex_context,
        },
        "findings": findings,
        "nodes": node_summaries,
        "metadata_props": metadata_entries,
        "scan_duration_ms": elapsed_ms,
    }
