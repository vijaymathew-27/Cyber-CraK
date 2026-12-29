import { useEffect, useRef, useState } from "react";
import { cn } from "../../lib/utils";

interface CyberTerminalBackdropProps {
  tone?: "default" | "error" | "granted";
  className?: string;
}

/**
 * Full-screen deep navy/obsidian cybersecurity backdrop with subtle grid,
 * slow horizontal scanning beam, minimal technical coordinates, corner brackets,
 * and a lightweight low-density canvas particle field (respects reduced motion).
 */
export function CyberTerminalBackdrop({
  tone = "default",
  className,
}: CyberTerminalBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [utcTime, setUtcTime] = useState(() =>
    new Date().toISOString().slice(11, 19),
  );

  // Live UTC reference clock in corner
  useEffect(() => {
    const id = window.setInterval(() => {
      setUtcTime(new Date().toISOString().slice(11, 19));
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  // Faint drifting node canvas (<= 26 nodes, paused when prefers-reduced-motion)
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    if (mq.matches) return;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = 0;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const onResize = () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    window.addEventListener("resize", onResize);

    const count = Math.min(26, Math.max(14, Math.floor((width * height) / 58000)));
    const nodes = Array.from({ length: count }, (_, i) => ({
      x: ((i * 197.3) % 1000) * (width / 1000),
      y: ((i * 353.7) % 1000) * (height / 1000),
      vx: (((i % 5) - 2) * 0.08) + 0.02,
      vy: ((((i * 3) % 5) - 2) * 0.07) - 0.015,
      r: i % 4 === 0 ? 1.6 : 1.05,
    }));

    const dotColor = tone === "error" ? "239, 68, 68" : "6, 182, 212";

    const draw = () => {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        a.x += a.vx;
        a.y += a.vy;
        if (a.x < -10) a.x = width + 10;
        if (a.x > width + 10) a.x = -10;
        if (a.y < -10) a.y = height + 10;
        if (a.y > height + 10) a.y = -10;

        ctx.beginPath();
        ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${dotColor}, 0.28)`;
        ctx.fill();

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const distSq = dx * dx + dy * dy;
          if (distSq < 150 * 150) {
            const alpha = (1 - Math.sqrt(distSq) / 150) * 0.09;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.strokeStyle = `rgba(${dotColor}, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 0.7;
            ctx.stroke();
          }
        }
      }
      rafId = window.requestAnimationFrame(draw);
    };

    rafId = window.requestAnimationFrame(draw);
    return () => {
      window.cancelAnimationFrame(rafId);
      window.removeEventListener("resize", onResize);
    };
  }, [tone]);

  return (
    <div
      className={cn(
        "pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#03060d]",
        className,
      )}
      aria-hidden="true"
    >
      {/* Subtle deep-navy radial depth */}
      <div
        className="absolute inset-0 transition-opacity duration-500"
        style={{
          background:
            tone === "error"
              ? "radial-gradient(62% 52% at 50% 48%, rgb(239 68 68 / 0.12), rgb(6 14 28 / 0.92) 60%, #02050a 100%)"
              : tone === "granted"
                ? "radial-gradient(62% 52% at 50% 48%, rgb(16 185 129 / 0.12), rgb(6 14 28 / 0.92) 60%, #02050a 100%)"
                : "radial-gradient(62% 52% at 50% 48%, rgb(6 182 212 / 0.09), rgb(7 15 30 / 0.94) 58%, #02050a 100%)",
        }}
      />

      {/* Fine precision digital grid */}
      <div
        className="absolute inset-0 opacity-70"
        style={{
          backgroundImage:
            "linear-gradient(to right, rgb(56 189 248 / 0.045) 1px, transparent 1px), linear-gradient(to bottom, rgb(56 189 248 / 0.045) 1px, transparent 1px)",
          backgroundSize: "48px 48px",
          maskImage: "radial-gradient(ellipse 80% 78% at 50% 50%, black 42%, transparent 100%)",
        }}
      />

      {/* Subtle circuit trace SVG lines at far edges */}
      <svg
        className="absolute inset-0 h-full w-full opacity-[0.14]"
        viewBox="0 0 1440 900"
        preserveAspectRatio="xMidYMid slice"
        fill="none"
      >
        <path d="M0 160 H190 L230 200 H340" stroke="#06b6d4" strokeWidth="1" />
        <circle cx="340" cy="200" r="3" fill="#06b6d4" />
        <path d="M0 740 H150 L210 680 H310" stroke="#3b82f6" strokeWidth="1" />
        <circle cx="310" cy="680" r="3" fill="#3b82f6" />
        <path d="M1440 180 H1240 L1190 230 H1080" stroke="#06b6d4" strokeWidth="1" />
        <circle cx="1080" cy="230" r="3" fill="#06b6d4" />
        <path d="M1440 720 H1260 L1210 670 H1100" stroke="#3b82f6" strokeWidth="1" />
        <circle cx="1100" cy="670" r="3" fill="#3b82f6" />
      </svg>

      {/* Faint node constellation canvas */}
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />

      {/* Slow horizontal scanning beam */}
      <div
        className={cn(
          "ck-scan-beam absolute inset-x-0 h-28",
          tone === "error"
            ? "bg-gradient-to-b from-transparent via-red-500/[0.06] to-transparent"
            : "bg-gradient-to-b from-transparent via-cyan-400/[0.06] to-transparent",
        )}
      />

      {/* Corner viewport framing brackets & minimal coordinates */}
      <div className="absolute top-5 left-5 hidden items-center gap-2 font-mono text-[10px] tracking-[0.16em] text-cyan-400/50 sm:flex">
        <span className="h-3 w-3 border-t border-l border-cyan-400/45" />
        <span>CYBERKILL // ACCESS LAYER</span>
      </div>
      <div className="absolute top-5 right-5 hidden items-center gap-2 font-mono text-[10px] tracking-[0.16em] text-cyan-400/50 sm:flex">
        <span>UTC {utcTime}Z</span>
        <span className="h-3 w-3 border-t border-r border-cyan-400/45" />
      </div>
      <div className="absolute bottom-5 left-5 hidden items-center gap-2 font-mono text-[10px] tracking-[0.16em] text-slate-400/45 sm:flex">
        <span className="h-3 w-3 border-b border-l border-cyan-400/35" />
        <span>TLS 1.3 · RBAC ENFORCED</span>
      </div>
      <div className="absolute bottom-5 right-5 hidden items-center gap-2 font-mono text-[10px] tracking-[0.16em] text-slate-400/45 sm:flex">
        <span>PORT 3000 · NODE CK-01</span>
        <span className="h-3 w-3 border-b border-r border-cyan-400/35" />
      </div>
    </div>
  );
}
