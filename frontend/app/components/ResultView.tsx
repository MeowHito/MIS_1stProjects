"use client";

// Post-scan screen. First a kinetic-typography splash animates in over the
// interactive dot background; from there the user opens the report, which then
// fills the whole viewport. PDF/PNG/Figma are shown but disabled until the
// backend export phase lands.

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

// Thai is split by word (not codepoint) so combining vowels/tone marks are not
// torn apart. The Latin line below is what gets the per-character kinetic reveal.
const THAI_WORDS = ["รายงาน", "พร้อมแล้ว"];
const KINETIC = "REPORT READY";

export default function ResultView({ jobId, target, onReset }: Props) {
  const [revealed, setRevealed] = useState(false);

  if (!revealed) {
    let charIndex = 0;
    return (
      <div className="result-intro">
        <p className="kt-eyebrow">Scan complete</p>

        <h1 className="kt-title">
          {THAI_WORDS.map((w, i) => (
            <span
              key={w}
              className="kt-word"
              style={{ animationDelay: `${0.15 + i * 0.16}s` }}
            >
              {w}
            </span>
          ))}
        </h1>

        <p className="kt-kinetic" aria-label={KINETIC}>
          {KINETIC.split("").map((ch, i) => (
            <span
              key={i}
              aria-hidden="true"
              className="kt-char"
              style={{ animationDelay: `${0.5 + charIndex++ * 0.05}s` }}
            >
              {ch === " " ? " " : ch}
            </span>
          ))}
        </p>

        <p className="kt-target">{target}</p>

        <button className="kt-cta" onClick={() => setRevealed(true)}>
          เปิดรายงานแบบเต็มจอ
        </button>
      </div>
    );
  }

  return (
    <div className="result-full">
      <header className="result-bar">
        <div className="result-meta">
          <span className="result-eyebrow">Scan complete</span>
          <span className="result-target" title={target}>
            {target}
          </span>
        </div>

        <div className="result-tools">
          <button className="chip" onClick={() => setRevealed(false)}>
            สรุป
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
      </header>

      <iframe
        className="report-frame-full"
        src={reportUrl(jobId)}
        title="Security audit report"
      />
    </div>
  );
}
