import { useState } from "react";
import { RotateCw, ShieldCheck, CheckCircle2, XCircle } from "lucide-react";

export interface LenticularReport {
  report_ref: string;
  scope_ref: string;
  title: string;
  verdict: string;
  cvss_band: string;
  scope_digest_verified: boolean;
  report_digest_verified: boolean;
  full_coverage_verified: boolean;
  in_scope: boolean;
  has_repro_steps: boolean;
  reason: string;
  acknowledged: boolean;
  fix_commit: string;
  revoked: boolean;
}

const VERDICT_BADGES: Record<string, string> = {
  VALID_CRITICAL: "bg-rose-500/15 text-rose-200 border-rose-400/40",
  VALID_HIGH: "bg-orange-500/15 text-orange-200 border-orange-400/40",
  VALID_MEDIUM: "bg-amber-500/15 text-amber-200 border-amber-400/40",
  VALID_LOW: "bg-[#8EB7FF]/15 text-[#C6CFFF] border-[#8EB7FF]/40",
  OUT_OF_SCOPE: "bg-slate-700/40 text-slate-300 border-slate-600",
  INFORMATIONAL: "bg-slate-700/40 text-slate-300 border-slate-600",
  PENDING: "bg-[#E7D6FF]/15 text-[#E7D6FF] border-[#E7D6FF]/40",
  AMBIGUOUS: "bg-yellow-500/15 text-yellow-200 border-yellow-400/40",
  SOURCE_UNAVAILABLE: "bg-yellow-500/15 text-yellow-200 border-yellow-400/40",
  PROVENANCE_MISMATCH: "bg-rose-500/15 text-rose-200 border-rose-400/40",
  ANALYSIS_LIMIT_EXCEEDED: "bg-rose-500/15 text-rose-200 border-rose-400/40",
};

function GateStatus({ ok, label }: { ok: boolean; label: string }) {
  return (
    <div className="flex items-center justify-between rounded-lg border border-white/10 bg-black/30 px-2.5 py-1.5 text-[11px]">
      <span className="text-slate-300">{label}</span>
      {ok ? (
        <span className="inline-flex items-center gap-1 font-medium text-emerald-300">
          <CheckCircle2 className="h-3.5 w-3.5" /> Pass
        </span>
      ) : (
        <span className="inline-flex items-center gap-1 font-medium text-slate-400">
          <XCircle className="h-3.5 w-3.5" /> No
        </span>
      )}
    </div>
  );
}

export function LenticularCard({ report }: { report: LenticularReport }) {
  const [flipped, setFlipped] = useState(false);
  const [tilt, setTilt] = useState<{ rx: number; ry: number; glareX: number }>({
    rx: 0,
    ry: 0,
    glareX: 50,
  });

  const handlePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = (e.clientX - rect.left) / rect.width;
    const py = (e.clientY - rect.top) / rect.height;
    const ry = (px - 0.5) * 14;
    const rx = (0.5 - py) * 10;
    setTilt({ rx, ry, glareX: Math.round(px * 100) });
  };

  const handlePointerLeave = () => {
    setTilt({ rx: 0, ry: 0, glareX: 50 });
  };

  const badgeStyle = VERDICT_BADGES[report.verdict] || "bg-slate-800 text-slate-300 border-slate-700";

  return (
    <div
      onPointerMove={handlePointerMove}
      onPointerLeave={handlePointerLeave}
      style={{ perspective: "900px" }}
      className="group relative"
    >
      <div
        style={{
          transform: `rotateX(${tilt.rx}deg) rotateY(${tilt.ry + (flipped ? 180 : 0)}deg)`,
          transformStyle: "preserve-3d",
          transition: "transform 420ms cubic-bezier(0.22, 1, 0.36, 1)",
        }}
        className="relative rounded-xl border aurora-border bg-[#11131D]/90 p-4 shadow-lg"
      >
        {/* Lenticular optical ridges + Aurora glare */}
        <div
          aria-hidden="true"
          className="lenticular-ridges pointer-events-none absolute inset-0 rounded-xl opacity-55"
        />
        <div
          aria-hidden="true"
          style={{
            background: `linear-gradient(105deg, transparent ${Math.max(0, tilt.glareX - 24)}%, rgba(255,227,232,0.11) ${tilt.glareX}%, rgba(142,183,255,0.12) ${Math.min(100, tilt.glareX + 12)}%, transparent ${Math.min(100, tilt.glareX + 30)}%)`,
          }}
          className="pointer-events-none absolute inset-0 rounded-xl transition-opacity duration-200"
        />

        {/* Front Face */}
        <div className={flipped ? "hidden" : "relative z-10 space-y-2 text-xs"}>
          <div className="flex items-center justify-between gap-2">
            <span className="font-display font-semibold text-white">{report.report_ref}</span>
            <div className="flex items-center gap-1.5">
              <span className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${badgeStyle}`}>
                {report.verdict}
              </span>
              <button
                type="button"
                onClick={() => setFlipped(true)}
                aria-label={`Flip ${report.report_ref} to verification matrix`}
                className="btn-tactile cursor-pointer rounded-md border border-white/15 bg-white/5 p-1 text-[#C6CFFF] hover:border-[#FFE3E8]/50 hover:text-[#FFE3E8]"
                title="Lenticular flip: view verification matrix"
              >
                <RotateCw className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <p className="text-sm font-medium text-slate-100">{report.title}</p>

          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
            <span>Scope: <strong className="text-[#C6CFFF]">{report.scope_ref}</strong></span>
            <span>•</span>
            <span>CVSS: <strong className="text-[#FFE3E8]">{report.cvss_band || "N/A"}</strong></span>
            {report.acknowledged && (
              <>
                <span>•</span>
                <span className="inline-flex items-center gap-1 text-emerald-300">
                  <ShieldCheck className="h-3.5 w-3.5" /> Fixed ({report.fix_commit.slice(0, 8)})
                </span>
              </>
            )}
          </div>

          {report.reason && <p className="text-slate-300/90 leading-relaxed">{report.reason}</p>}
        </div>

        {/* Back Face (Lenticular Flipped View) */}
        <div
          style={{ transform: "rotateY(180deg)" }}
          className={flipped ? "relative z-10 space-y-2.5 text-xs" : "hidden"}
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display font-semibold text-[#FFE3E8]">
              Verification Matrix · {report.report_ref}
            </span>
            <button
              type="button"
              onClick={() => setFlipped(false)}
              aria-label={`Flip ${report.report_ref} back to summary`}
              className="btn-tactile cursor-pointer rounded-md border border-white/15 bg-white/5 p-1 text-[#C6CFFF] hover:border-[#FFE3E8]/50 hover:text-[#FFE3E8]"
              title="Flip back to summary"
            >
              <RotateCw className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <GateStatus ok={report.scope_digest_verified} label="Scope SHA-256" />
            <GateStatus ok={report.report_digest_verified} label="Report SHA-256" />
            <GateStatus ok={report.full_coverage_verified} label="50k Full Coverage" />
            <GateStatus ok={report.in_scope && report.has_repro_steps} label="Scope + Repro" />
          </div>

          <p className="font-mono-code text-[11px] text-slate-400 break-all">
            {report.revoked ? "STATUS: REVOKED" : report.acknowledged ? `FIX COMMIT: ${report.fix_commit}` : "Awaiting maintainer fix acknowledgement"}
          </p>
        </div>
      </div>
    </div>
  );
}
