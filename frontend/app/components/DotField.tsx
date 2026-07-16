"use client";

// Decorative interactive background: a full-viewport grid of dots rendered on
// a canvas. Dots near the pointer grow larger and brighter, then ease back to
// rest as the pointer moves away. Purely ornamental — pointer-events: none, so
// it never intercepts clicks. Honors prefers-reduced-motion (static grid, no
// pointer response). Theme-aware: it reads the --accent CSS variable.

import { useEffect, useRef } from "react";

const GAP = 30; // px between dots
const RADIUS = 150; // px of pointer influence
const BASE_R = 1; // resting dot radius
const MAX_GROW = 2.8; // extra radius at the pointer
const BASE_A = 0.14; // resting opacity
const MAX_A = 0.9; // opacity at the pointer

function hexToRgb(hex: string): [number, number, number] {
  const h = hex.replace("#", "").trim();
  const full =
    h.length === 3
      ? h
          .split("")
          .map((c) => c + c)
          .join("")
      : h;
  const n = parseInt(full || "1f3a5f", 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

export default function DotField() {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const el = canvasRef.current;
    if (!el) return;
    const context = el.getContext("2d");
    if (!context) return;
    // Re-bind to non-null consts so the nested render/resize closures type-check.
    const canvas: HTMLCanvasElement = el;
    const ctx: CanvasRenderingContext2D = context;

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const reduce = window.matchMedia(
      "(prefers-reduced-motion: reduce)"
    ).matches;

    let width = 0;
    let height = 0;
    let cols = 0;
    let rows = 0;
    // Smoothed pointer position so quick moves trail gently.
    let px = -9999;
    let py = -9999;
    let tx = -9999;
    let ty = -9999;
    let raf = 0;

    let [r, g, b] = hexToRgb(
      getComputedStyle(document.documentElement)
        .getPropertyValue("--accent")
        .trim() || "#1f3a5f"
    );

    function resize() {
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.style.width = width + "px";
      canvas.style.height = height + "px";
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cols = Math.ceil(width / GAP);
      rows = Math.ceil(height / GAP);
    }

    function drawStatic() {
      ctx.clearRect(0, 0, width, height);
      ctx.fillStyle = `rgba(${r},${g},${b},${BASE_A})`;
      for (let i = 0; i <= cols; i++) {
        for (let j = 0; j <= rows; j++) {
          ctx.beginPath();
          ctx.arc(i * GAP, j * GAP, BASE_R, 0, Math.PI * 2);
          ctx.fill();
        }
      }
    }

    function frame() {
      // Ease the pointer toward its target for a fluid trail.
      px += (tx - px) * 0.18;
      py += (ty - py) * 0.18;

      ctx.clearRect(0, 0, width, height);
      const r2 = RADIUS * RADIUS;
      for (let i = 0; i <= cols; i++) {
        const x = i * GAP;
        const dx = x - px;
        for (let j = 0; j <= rows; j++) {
          const y = j * GAP;
          const dy = y - py;
          const d2 = dx * dx + dy * dy;
          let t = 0;
          if (d2 < r2) {
            t = 1 - Math.sqrt(d2) / RADIUS;
            t *= t; // ease-in falloff
          }
          const rad = BASE_R + t * MAX_GROW;
          const alpha = BASE_A + t * (MAX_A - BASE_A);
          ctx.beginPath();
          ctx.arc(x, y, rad, 0, Math.PI * 2);
          ctx.fillStyle = `rgba(${r},${g},${b},${alpha})`;
          ctx.fill();
        }
      }
      raf = requestAnimationFrame(frame);
    }

    function onMove(e: PointerEvent) {
      tx = e.clientX;
      ty = e.clientY;
    }
    function onLeave() {
      tx = -9999;
      ty = -9999;
    }
    function onResize() {
      resize();
      if (reduce) drawStatic();
    }

    resize();

    if (reduce) {
      drawStatic();
    } else {
      window.addEventListener("pointermove", onMove, { passive: true });
      window.addEventListener("pointerleave", onLeave);
      raf = requestAnimationFrame(frame);
    }
    window.addEventListener("resize", onResize);

    // Re-read the accent colour if the OS theme flips.
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onTheme = () => {
      [r, g, b] = hexToRgb(
        getComputedStyle(document.documentElement)
          .getPropertyValue("--accent")
          .trim() || "#1f3a5f"
      );
      if (reduce) drawStatic();
    };
    mq.addEventListener?.("change", onTheme);

    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerleave", onLeave);
      window.removeEventListener("resize", onResize);
      mq.removeEventListener?.("change", onTheme);
    };
  }, []);

  return <canvas ref={canvasRef} className="dotfield" aria-hidden="true" />;
}
