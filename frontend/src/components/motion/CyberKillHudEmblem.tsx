import { cn } from "../../lib/utils";

export type HudMode =
  | "idle"
  | "authenticating"
  | "boot"
  | "shutdown"
  | "error"
  | "granted";

interface CyberKillHudEmblemProps {
  mode?: HudMode;
  size?: number;
  className?: string;
  showCoreIcon?: boolean;
  showCoordinates?: boolean;
}

/**
 * Original CyberKill intelligence reticle & shield emblem.
 * Pure inline SVG + GPU-composited CSS transforms — zero external assets.
 */
export function CyberKillHudEmblem({
  mode = "idle",
  size = 420,
  className,
  showCoreIcon = false,
  showCoordinates = false,
}: CyberKillHudEmblemProps) {
  const isError = mode === "error";
  const isFast = mode === "authenticating" || mode === "boot" || mode === "granted";
  const isShutdown = mode === "shutdown";
  const accent = isError ? "#ef4444" : mode === "granted" ? "#10b981" : "#06b6d4";
  const secondary = isError ? "#f87171" : "#3b82f6";

  // 72 fine radial compass ticks (every 5 degrees)
  const ticks = Array.from({ length: 72 }, (_, i) => {
    const angle = i * 5;
    const isMajor = i % 9 === 0;
    const isMid = i % 3 === 0;
    const r1 = isMajor ? 186 : isMid ? 190 : 193;
    const r2 = 199;
    return { angle, r1, r2, isMajor, isMid };
  });

  // 12 orbital node dots on outer ring
  const orbitals = [0, 60, 120, 180, 240, 300];

  return (
    <div
      className={cn(
        "ck-hud-root pointer-events-none relative select-none",
        isError && "ck-hud-error",
        isShutdown && "ck-hud-shutdown",
        mode === "boot" && "ck-hud-boot",
        className,
      )}
      style={{ width: size, height: size }}
      aria-hidden="true"
    >
      {/* Subtle radial illumination */}
      <div
        className="absolute inset-[12%] rounded-full transition-colors duration-500"
        style={{
          background: isError
            ? "radial-gradient(circle, rgb(239 68 68 / 0.16) 0%, transparent 68%)"
            : mode === "granted"
              ? "radial-gradient(circle, rgb(16 185 129 / 0.18) 0%, transparent 68%)"
              : "radial-gradient(circle, rgb(6 182 212 / 0.14) 0%, rgb(59 130 246 / 0.05) 45%, transparent 72%)",
        }}
      />

      <svg
        viewBox="0 0 440 440"
        fill="none"
        className="h-full w-full overflow-visible"
      >
        <defs>
          <linearGradient id="ck-sweep-grad" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor={accent} stopOpacity="0" />
            <stop offset="70%" stopColor={accent} stopOpacity="0.16" />
            <stop offset="100%" stopColor={accent} stopOpacity="0.55" />
          </linearGradient>
          <radialGradient id="ck-core-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor={accent} stopOpacity="0.28" />
            <stop offset="65%" stopColor={secondary} stopOpacity="0.06" />
            <stop offset="100%" stopColor={accent} stopOpacity="0" />
          </radialGradient>
        </defs>

        {/* Static outer reference ring */}
        <circle
          cx="220"
          cy="220"
          r="208"
          stroke={accent}
          strokeOpacity="0.16"
          strokeWidth="0.75"
        />

        {/* Layer 1: Outer tick compass ring (slow clockwise / reverse on shutdown) */}
        <g
          className={cn(
            "ck-ring-origin",
            isShutdown
              ? "ck-spin-reverse-fast"
              : isFast
                ? "ck-spin-slow-active"
                : "ck-spin-slow",
          )}
        >
          {ticks.map((t) => {
            const rad = ((t.angle - 90) * Math.PI) / 180;
            const x1 = 220 + Math.cos(rad) * t.r1;
            const y1 = 220 + Math.sin(rad) * t.r1;
            const x2 = 220 + Math.cos(rad) * t.r2;
            const y2 = 220 + Math.sin(rad) * t.r2;
            return (
              <line
                key={t.angle}
                x1={x1}
                y1={y1}
                x2={x2}
                y2={y2}
                stroke={accent}
                strokeOpacity={t.isMajor ? 0.65 : t.isMid ? 0.34 : 0.16}
                strokeWidth={t.isMajor ? 1.5 : 0.8}
              />
            );
          })}
          {/* Segmented directional brackets */}
          <path
            d="M 220 14 A 206 206 0 0 1 325 42"
            stroke={accent}
            strokeOpacity="0.5"
            strokeWidth="1.5"
          />
          <path
            d="M 220 426 A 206 206 0 0 1 115 398"
            stroke={accent}
            strokeOpacity="0.5"
            strokeWidth="1.5"
          />
        </g>

        {/* Layer 2: Segmented mid telemetry arcs (counter-clockwise) */}
        <g
          className={cn(
            "ck-ring-origin",
            isShutdown
              ? "ck-spin-forward-fast"
              : isFast
                ? "ck-spin-ccw-fast"
                : "ck-spin-ccw",
          )}
        >
          <circle
            cx="220"
            cy="220"
            r="170"
            stroke={secondary}
            strokeOpacity="0.32"
            strokeWidth="1.2"
            strokeDasharray="68 28 24 22 92 38"
          />
          <circle
            cx="220"
            cy="220"
            r="161"
            stroke={accent}
            strokeOpacity="0.22"
            strokeWidth="0.75"
            strokeDasharray="4 10"
          />
          {orbitals.map((deg) => {
            const rad = ((deg - 90) * Math.PI) / 180;
            const cx = 220 + Math.cos(rad) * 170;
            const cy = 220 + Math.sin(rad) * 170;
            return (
              <g key={deg}>
                <circle cx={cx} cy={cy} r="2.6" fill={accent} fillOpacity="0.85" />
                <circle
                  cx={cx}
                  cy={cy}
                  r="5.5"
                  stroke={accent}
                  strokeOpacity="0.3"
                  strokeWidth="0.75"
                />
              </g>
            );
          })}
        </g>

        {/* Layer 3: Scanning radar sweep wedge */}
        <g
          className={cn(
            "ck-ring-origin",
            isShutdown
              ? "ck-spin-reverse-fast"
              : isFast
                ? "ck-spin-sweep-fast"
                : "ck-spin-sweep",
          )}
        >
          <path
            d="M 220 220 L 220 74 A 146 146 0 0 1 323 117 Z"
            fill="url(#ck-sweep-grad)"
          />
          <line
            x1="220"
            y1="220"
            x2="220"
            y2="74"
            stroke={accent}
            strokeOpacity="0.55"
            strokeWidth="1"
          />
        </g>

        {/* Layer 4: Inner precision lock ring */}
        <g
          className={cn(
            "ck-ring-origin",
            isShutdown
              ? "ck-spin-forward-fast"
              : isFast
                ? "ck-spin-cw-med"
                : "ck-spin-cw-slow",
          )}
        >
          <circle
            cx="220"
            cy="220"
            r="138"
            stroke={accent}
            strokeOpacity="0.28"
            strokeWidth="1"
            strokeDasharray="18 14 42 14"
          />
          <circle
            cx="220"
            cy="220"
            r="116"
            stroke={secondary}
            strokeOpacity="0.2"
            strokeWidth="0.85"
            strokeDasharray="6 6"
          />
        </g>

        {/* Subtle axis crosshairs */}
        <line x1="220" y1="6" x2="220" y2="30" stroke={accent} strokeOpacity="0.45" strokeWidth="1" />
        <line x1="220" y1="410" x2="220" y2="434" stroke={accent} strokeOpacity="0.45" strokeWidth="1" />
        <line x1="6" y1="220" x2="30" y2="220" stroke={accent} strokeOpacity="0.45" strokeWidth="1" />
        <line x1="410" y1="220" x2="434" y2="220" stroke={accent} strokeOpacity="0.45" strokeWidth="1" />

        {/* Central emblem shield core (visible on boot/shutdown/loader) */}
        {showCoreIcon && (
          <g>
            <circle cx="220" cy="220" r="82" fill="url(#ck-core-glow)" />
            <polygon
              points="220,162 270,191 270,249 220,278 170,249 170,191"
              stroke={accent}
              strokeOpacity="0.55"
              strokeWidth="1.25"
              fill="rgb(6 15 30 / 0.65)"
            />
            <polygon
              points="220,174 259,197 259,243 220,266 181,243 181,197"
              stroke={secondary}
              strokeOpacity="0.35"
              strokeWidth="0.9"
            />
            {/* Original geometric CyberKill shield + vector notch */}
            <path
              d="M220 186 L246 196 V221 C246 237 234.5 248.5 220 254 C205.5 248.5 194 237 194 221 V196 Z"
              stroke={accent}
              strokeWidth="2"
              strokeLinejoin="round"
              fill="rgb(6 182 212 / 0.08)"
            />
            <path
              d="M209 220 L217 228 L233 210"
              stroke={accent}
              strokeWidth="2.2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
          </g>
        )}

        {/* Minimal technical markings */}
        {showCoordinates && (
          <g fill={accent} fillOpacity="0.55" fontFamily="JetBrains Mono, monospace" fontSize="8.5">
            <text x="220" y="130" textAnchor="middle" letterSpacing="2">
              CK-NODE · 01
            </text>
            <text x="220" y="318" textAnchor="middle" letterSpacing="2">
              360° SEC-RING
            </text>
            <text x="90" y="223" textAnchor="end" letterSpacing="1">
              270°
            </text>
            <text x="350" y="223" textAnchor="start" letterSpacing="1">
              090°
            </text>
          </g>
        )}
      </svg>
    </div>
  );
}
