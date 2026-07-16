"use client";

// Post-scan screen: view the HTML report inline, or download it. PDF/PNG/Figma
// are shown but disabled until the backend export phase lands.

import { useState } from "react";
import { downloadUrl, reportUrl } from "../lib/api";

interface Props {
  jobId: string;
  target: string;
  onReset: () => void;
}

const FORMATS: { id: string; label: string; ready: boolean }[] = [
  { id: "html", label: "HTML", ready: true },
  { id: "zip", label: "ZIP", ready: true },
  { id: "pdf", label: "PDF", ready: false },
  { id: "png", label: "PNG", ready: false },
  { id: "figma", label: "Figma", ready: false },
];

export default function ResultView({ jobId, target, onReset }: Props) {
  const [showReport, setShowReport] = useState(false);

  return (
    <div className="page">
      <div className="masthead">
        <p className="eyebrow">Scan complete</p>
        <h1 className="title">รายงานพร้อมแล้ว</h1>
        <p className="subtitle">{target}</p>
        <div className="rule" />
      </div>

      <div className="result-actions">
        <button className="chip" onClick={() => setShowReport((s) => !s)}>
          {showReport ? "ซ่อนรายงาน" : "เปิดดูรายงาน"}
        </button>
        <a
          className="chip"
          href={reportUrl(jobId)}
          target="_blank"
          rel="noreferrer"
        >
          เปิดในแท็บใหม่
        </a>
        {FORMATS.map((f) => (
          <a
            key={f.id}
            className={`chip ${f.ready ? "" : "disabled"}`}
            href={f.ready ? downloadUrl(jobId, f.id) : undefined}
            aria-disabled={!f.ready}
            title={f.ready ? `ดาวน์โหลด ${f.label}` : "เร็ว ๆ นี้"}
          >
            {f.label}
          </a>
        ))}
        <button className="chip" onClick={onReset}>
          สแกนใหม่
        </button>
      </div>

      {showReport && (
        <iframe
          className="report-frame"
          src={reportUrl(jobId)}
          title="Security audit report"
        />
      )}
    </div>
  );
}
