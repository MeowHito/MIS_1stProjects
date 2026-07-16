"use client";

import { useMemo, useState } from "react";
import { CONFIRM_WORD, startScan } from "./lib/api";
import HaruPanel from "./components/HaruPanel";
import RunningOverlay from "./components/RunningOverlay";
import ResultView from "./components/ResultView";

type Phase = "idle" | "running" | "done";

export default function Home() {
  const [phase, setPhase] = useState<Phase>("idle");
  const [apiKey, setApiKey] = useState("");
  const [url, setUrl] = useState("");
  const [owns, setOwns] = useState(false);
  const [confirmText, setConfirmText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);

  const confirmed = confirmText.trim() === CONFIRM_WORD;
  const canSubmit = useMemo(
    () =>
      apiKey.trim().length > 0 &&
      /^https?:\/\//.test(url.trim()) &&
      owns &&
      confirmed &&
      !submitting,
    [apiKey, url, owns, confirmed, submitting]
  );

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!canSubmit) return;
    setError(null);
    setSubmitting(true);
    try {
      const { job_id } = await startScan({
        apiKey: apiKey.trim(),
        url: url.trim(),
        confirmText: confirmText.trim(),
      });
      setJobId(job_id);
      setPhase("running");
    } catch (err) {
      setError(err instanceof Error ? err.message : "เริ่มการสแกนไม่สำเร็จ");
    } finally {
      setSubmitting(false);
    }
  }

  function reset() {
    setPhase("idle");
    setJobId(null);
    setConfirmText("");
    // Keep the key/url so a re-scan is quick; clear confirmation gate.
  }

  if (phase === "running" && jobId) {
    return (
      <RunningOverlay
        jobId={jobId}
        target={url.trim()}
        onDone={() => setPhase("done")}
        onError={(msg) => {
          setError(msg);
          setPhase("idle");
        }}
      />
    );
  }

  if (phase === "done" && jobId) {
    return <ResultView jobId={jobId} target={url.trim()} onReset={reset} />;
  }

  return (
    <>
      <HaruPanel />
      <main className="page">
        <div className="masthead">
          <p className="eyebrow">Authorized Testing</p>
          <h1 className="title">Agentic Security Audit</h1>
          <p className="subtitle">
            ตรวจสอบช่องโหว่ความปลอดภัยของเว็บไซต์ที่คุณเป็นเจ้าของ
            ด้วย API key ของคุณเอง ผลลัพธ์เป็นรายงานฉบับสมบูรณ์
          </p>
          <div className="rule" />
        </div>

        <form className="card" onSubmit={onSubmit}>
          <div className="field">
            <label className="label" htmlFor="apikey">
              API Key
            </label>
            <input
              id="apikey"
              className="input mono"
              type="password"
              autoComplete="off"
              placeholder="sk-..."
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
            <p className="hint">
              เข้ารหัสในหน่วยความจำ ใช้เฉพาะการสแกนนี้ ไม่บันทึกลงฐานข้อมูล
            </p>
          </div>

          <div className="field">
            <label className="label" htmlFor="url">
              URL เว็บไซต์เป้าหมาย
            </label>
            <input
              id="url"
              className="input"
              type="url"
              inputMode="url"
              placeholder="https://example.com"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </div>

          <div className="field">
            <div className="checkline">
              <input
                id="owns"
                type="checkbox"
                checked={owns}
                onChange={(e) => setOwns(e.target.checked)}
              />
              <label htmlFor="owns">
                ข้าพเจ้ายืนยันว่าเว็บไซต์นี้เป็นของข้าพเจ้าเอง
                หรือได้รับอนุญาตให้ทดสอบอย่างถูกต้อง
              </label>
            </div>
          </div>

          <div className="field">
            <label className="label" htmlFor="confirm">
              พิมพ์คำว่า “{CONFIRM_WORD}” เพื่อยืนยัน
            </label>
            <input
              id="confirm"
              className="input"
              type="text"
              autoComplete="off"
              placeholder={CONFIRM_WORD}
              value={confirmText}
              onChange={(e) => setConfirmText(e.target.value)}
            />
          </div>

          <button className="btn" type="submit" disabled={!canSubmit}>
            {submitting ? "กำลังเริ่ม..." : "เริ่มการสแกน"}
          </button>

          {error && <p className="error">{error}</p>}
        </form>

        <section className="team">
          <p className="eyebrow">Our team</p>
          <h2 className="team-title">ทีมของใคร</h2>
          <div className="team-grid">
            {TEAM_PHOTOS.map((src) => (
              <figure key={src} className="team-photo">
                {/* Plain img (not next/image) so the standalone runtime needs no sharp. */}
                <img src={src} alt="สมาชิกในทีม" loading="lazy" />
              </figure>
            ))}
          </div>
        </section>
      </main>
    </>
  );
}

const TEAM_PHOTOS = [
  "/team/team1.jpg",
  "/team/team2.jpg",
  "/team/team3.jpg",
  "/team/team4.jpg",
  "/team/team5.jpg",
  "/team/team6.jpg",
  "/team/team7.jpg",
  "/team/team8.jpg",
];
