// Tiny client for the FastAPI backend. Base URL is overridable so the same
// build works in dev and behind a reverse proxy.
//
//   - unset (dev)            -> http://localhost:8000
//   - set to "" (prod/nginx) -> relative, same-origin requests (no CORS needed)
//   - set to a full origin   -> cross-origin (two-instance deploy)
//
// NEXT_PUBLIC_* is baked at build time, so the frontend Docker image is built
// with the value it should ship with (see frontend/Dockerfile).
const RAW = process.env.NEXT_PUBLIC_API_BASE;
export const API_BASE =
  RAW !== undefined ? RAW.replace(/\/$/, "") : "http://localhost:8000";

export const CONFIRM_WORD = "ยืนยัน";

export interface StartResponse {
  job_id: string;
  status: string;
}

export async function startScan(input: {
  apiKey: string;
  url: string;
  confirmText: string;
}): Promise<StartResponse> {
  const res = await fetch(`${API_BASE}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      api_key: input.apiKey,
      url: input.url,
      confirm_text: input.confirmText,
    }),
  });
  if (!res.ok) {
    const detail = await res.json().catch(() => ({}));
    throw new Error(detail?.detail || `Request failed (${res.status})`);
  }
  return res.json();
}

export function reportUrl(jobId: string): string {
  return `${API_BASE}/api/scan/${jobId}/report`;
}

export function downloadUrl(jobId: string, format: string): string {
  return `${API_BASE}/api/scan/${jobId}/download?format=${format}`;
}

export function streamUrl(jobId: string): string {
  return `${API_BASE}/api/scan/${jobId}/stream`;
}
