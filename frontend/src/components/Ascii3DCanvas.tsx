import { useEffect, useRef, useState } from "react";
import { Pause, Play, Sparkles } from "lucide-react";

type ShapeMode = "torus" | "cube" | "helix";

const ASCII_CHARS = " .:-=+*#%@";
const AURORA_STOPS = [
  [142, 183, 255], // #8EB7FF
  [198, 207, 255], // #C6CFFF
  [231, 214, 255], // #E7D6FF
  [255, 227, 232], // #FFE3E8
];

function lerpColor(t: number): string {
  const clamped = Math.max(0, Math.min(1, t));
  const scaled = clamped * (AURORA_STOPS.length - 1);
  const idx = Math.floor(scaled);
  const frac = scaled - idx;
  const c1 = AURORA_STOPS[idx];
  const c2 = AURORA_STOPS[Math.min(idx + 1, AURORA_STOPS.length - 1)];
  const r = Math.round(c1[0] + (c2[0] - c1[0]) * frac);
  const g = Math.round(c1[1] + (c2[1] - c1[1]) * frac);
  const b = Math.round(c1[2] + (c2[2] - c1[2]) * frac);
  return `rgb(${r},${g},${b})`;
}

export function Ascii3DCanvas() {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const pointerRef = useRef<{ rx: number; ry: number }>({ rx: 0, ry: 0 });
  const [shape, setShape] = useState<ShapeMode>("torus");
  const [paused, setPaused] = useState<boolean>(() => {
    if (typeof window !== "undefined") {
      return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    }
    return false;
  });

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let animId = 0;
    let angleA = 0.6;
    let angleB = 0.4;

    const cols = 58;
    const rows = 26;
    const cellW = 9.5;
    const cellH = 14.5;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    canvas.width = Math.round(cols * cellW * dpr);
    canvas.height = Math.round(rows * cellH * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.font = '600 12px "JetBrains Mono", monospace';
    ctx.textBaseline = "top";

    const renderFrame = () => {
      const zBuffer = new Float32Array(cols * rows).fill(-Infinity);
      const charBuffer = new Array<string>(cols * rows).fill(" ");
      const lumBuffer = new Float32Array(cols * rows).fill(0);
      const colorMixBuffer = new Float32Array(cols * rows).fill(0);

      const A = angleA + pointerRef.current.ry * 0.6;
      const B = angleB + pointerRef.current.rx * 0.6;
      const cosA = Math.cos(A);
      const sinA = Math.sin(A);
      const cosB = Math.cos(B);
      const sinB = Math.sin(B);

      const plotPoint = (
        x: number,
        y: number,
        z: number,
        nx: number,
        ny: number,
        nz: number,
        paletteT: number
      ) => {
        // Rotate around X (A) and Y (B)
        const y1 = y * cosA - z * sinA;
        const z1 = y * sinA + z * cosA;
        const x2 = x * cosB + z1 * sinB;
        const z2 = -x * sinB + z1 * cosB;

        const ny1 = ny * cosA - nz * sinA;
        const nz1 = ny * sinA + nz * cosA;
        const nx2 = nx * cosB + nz1 * sinB;
        const nz2 = -nx * sinB + nz1 * cosB;

        const dist = 4.6;
        const ooz = 1 / (dist - z2);
        const xp = Math.floor(cols / 2 + x2 * ooz * 34);
        const yp = Math.floor(rows / 2 - y1 * ooz * 17);

        if (xp < 0 || xp >= cols || yp < 0 || yp >= rows) return;
        const idx = yp * cols + xp;
        if (ooz > zBuffer[idx]) {
          zBuffer[idx] = ooz;
          // Light direction (top-right-front)
          const L = nx2 * 0.45 + ny1 * 0.55 + nz2 * 0.7;
          const lum = Math.max(0.12, Math.min(1, (L + 0.65) / 1.55));
          const charIdx = Math.min(
            ASCII_CHARS.length - 1,
            Math.max(1, Math.floor(lum * (ASCII_CHARS.length - 1)))
          );
          charBuffer[idx] = ASCII_CHARS[charIdx];
          lumBuffer[idx] = lum;
          colorMixBuffer[idx] = paletteT;
        }
      };

      if (shape === "torus") {
        const R = 1.25;
        const r = 0.52;
        for (let theta = 0; theta < Math.PI * 2; theta += 0.14) {
          const ct = Math.cos(theta);
          const st = Math.sin(theta);
          for (let phi = 0; phi < Math.PI * 2; phi += 0.06) {
            const cp = Math.cos(phi);
            const sp = Math.sin(phi);
            const cx = R + r * ct;
            const cy = r * st;
            const x = cx * cp;
            const y = cy;
            const z = cx * sp;
            plotPoint(x, y, z, ct * cp, st, ct * sp, (Math.sin(phi + angleA) + 1) * 0.5);
          }
        }
      } else if (shape === "cube") {
        const s = 1.05;
        const step = 0.11;
        const faces: Array<[number, number, number, number, number, number]> = [
          [0, 0, 1, 0, 0, 1],
          [0, 0, -1, 0, 0, -1],
          [1, 0, 0, 1, 0, 0],
          [-1, 0, 0, -1, 0, 0],
          [0, 1, 0, 0, 1, 0],
          [0, -1, 0, 0, -1, 0],
        ];
        for (let u = -s; u <= s; u += step) {
          for (let v = -s; v <= s; v += step) {
            // Draw wireframe-accented lattice faces
            const edge = Math.abs(u) > s - 0.15 || Math.abs(v) > s - 0.15;
            if (!edge && Math.abs(u - v) > 0.12) continue;
            for (const [fx, fy, fz, nx, ny, nz] of faces) {
              const x = fx !== 0 ? fx * s : u;
              const y = fy !== 0 ? fy * s : fx !== 0 ? u : v;
              const z = fz !== 0 ? fz * s : v;
              plotPoint(x, y, z, nx, ny, nz, (u + s) / (2 * s));
            }
          }
        }
      } else {
        // Double-helix security core
        for (let t = -3.2; t <= 3.2; t += 0.05) {
          const rad = 1.05;
          const x1 = Math.cos(t * 2.1) * rad;
          const z1 = Math.sin(t * 2.1) * rad;
          const y1 = t * 0.48;
          plotPoint(x1, y1, z1, x1, 0.3, z1, (t + 3.2) / 6.4);

          const x2 = Math.cos(t * 2.1 + Math.PI) * rad;
          const z2 = Math.sin(t * 2.1 + Math.PI) * rad;
          plotPoint(x2, y1, z2, x2, 0.3, z2, 1 - (t + 3.2) / 6.4);

          if (Math.abs((t * 10) % 4) < 0.25) {
            for (let b = -1; b <= 1; b += 0.15) {
              const bx = x1 + (x2 - x1) * ((b + 1) * 0.5);
              const bz = z1 + (z2 - z1) * ((b + 1) * 0.5);
              plotPoint(bx, y1, bz, 0, 1, 0.5, 0.5);
            }
          }
        }
      }

      ctx.clearRect(0, 0, cols * cellW, rows * cellH);
      for (let rIdx = 0; rIdx < rows; rIdx++) {
        for (let cIdx = 0; cIdx < cols; cIdx++) {
          const idx = rIdx * cols + cIdx;
          const ch = charBuffer[idx];
          if (ch === " ") continue;
          ctx.globalAlpha = 0.35 + lumBuffer[idx] * 0.65;
          ctx.fillStyle = lerpColor(colorMixBuffer[idx]);
          ctx.fillText(ch, cIdx * cellW, rIdx * cellH);
        }
      }
      ctx.globalAlpha = 1;
    };

    const tick = () => {
      renderFrame();
      if (!paused) {
        angleA += 0.014;
        angleB += 0.022;
        animId = requestAnimationFrame(tick);
      }
    };

    tick();
    return () => {
      if (animId) cancelAnimationFrame(animId);
    };
  }, [shape, paused]);

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    const ny = ((e.clientY - rect.top) / rect.height) * 2 - 1;
    pointerRef.current = { rx: nx, ry: ny };
  };

  const handlePointerLeave = () => {
    pointerRef.current = { rx: 0, ry: 0 };
  };

  return (
    <div
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      className="relative overflow-hidden rounded-2xl border aurora-border bg-[#0B0D14]/90 p-3 shadow-2xl"
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2 px-1">
        <span className="inline-flex items-center gap-1.5 text-[11px] font-medium text-[#E7D6FF]">
          <Sparkles className="h-3.5 w-3.5 text-[#FFE3E8]" />
          3D ASCII Consensus Core
        </span>
        <div className="flex items-center gap-1.5">
          {(["torus", "cube", "helix"] as ShapeMode[]).map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setShape(mode)}
              className={`btn-tactile cursor-pointer rounded-md px-2 py-0.5 text-[11px] font-medium capitalize transition ${
                shape === mode
                  ? "bg-[#C6CFFF]/20 text-[#FFE3E8] border border-[#C6CFFF]/40"
                  : "text-slate-400 hover:text-slate-200 border border-transparent"
              }`}
            >
              {mode}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            aria-label={paused ? "Play 3D ASCII animation" : "Pause 3D ASCII animation"}
            className="btn-tactile cursor-pointer rounded-md border border-slate-700/80 bg-slate-900/70 p-1 text-slate-300 hover:border-[#8EB7FF]/50 hover:text-white"
          >
            {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
          </button>
        </div>
      </div>

      <div className="flex items-center justify-center rounded-xl bg-[#07080D] py-1">
        <canvas
          ref={canvasRef}
          aria-label="Interactive 3D ASCII rotating security geometry"
          className="h-auto w-full max-w-[550px]"
        />
      </div>
    </div>
  );
}
