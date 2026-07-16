"use client";

// Full-screen "neon / future" scene shown while a scan runs. It subscribes to
// the backend SSE feed and renders each log line into a glowing console. When
// the backend signals completion it calls onDone/onError.

import { useEffect, useRef, useState } from "react";
import { streamUrl } from "../lib/api";

interface Props {
  jobId: string;
  target: string;
  onDone: () => void;
  onError: (message: string) => void;
}

export default function RunningOverlay({
  jobId,
  target,
  onDone,
  onError,
}: Props) {
  const [lines, setLines] = useState<string[]>([]);
  const consoleRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const es = new EventSource(streamUrl(jobId));

    es.onmessage = (ev) => {
      const text = ev.data as string;
      if (text.startsWith("__STATUS__:done")) {
        es.close();
        onDone();
        return;
      }
      if (text.startsWith("__STATUS__:error")) {
        es.close();
        onError(text.replace("__STATUS__:error:", "") || "Scan failed");
        return;
      }
      if (text.trim() === "") return;
      setLines((prev) => [...prev, text]);
    };

    es.addEventListener("end", () => es.close());
    es.onerror = () => {
      // The stream closes normally at end-of-scan; only surface a real failure
      // if we never reached a terminal status (handled above). Close quietly.
      es.close();
    };

    return () => es.close();
  }, [jobId, onDone, onError]);

  useEffect(() => {
    const el = consoleRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [lines]);

  return (
    <div className="run-overlay">
      <div className="reactor">
        <span className="ring r1" />
        <span className="ring r2" />
        <span className="ring r3" />
        <span className="core" />
      </div>

      <h2 className="run-title">กำลังตรวจสอบความปลอดภัย</h2>
      <p className="run-target">{target}</p>

      <div className="console" ref={consoleRef}>
        {lines.map((ln, i) => (
          <div className="ln" key={i}>
            {ln}
          </div>
        ))}
        <span className="caret" />
      </div>

      <p className="run-hint">Scanning · Do not close this window</p>
    </div>
  );
}
