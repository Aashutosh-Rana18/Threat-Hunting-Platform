import { scoreToClassification } from '../lib/classification';

const CLASS_STYLES: Record<string, { bg: string; text: string; ring: string }> = {
  LOW: { bg: 'bg-threat-low/15', text: 'text-threat-low', ring: 'ring-threat-low/30' },
  MODERATE: { bg: 'bg-threat-moderate/15', text: 'text-threat-moderate', ring: 'ring-threat-moderate/30' },
  SUSPICIOUS: { bg: 'bg-threat-suspicious/15', text: 'text-threat-suspicious', ring: 'ring-threat-suspicious/30' },
  HIGH: { bg: 'bg-threat-high/15', text: 'text-threat-high', ring: 'ring-threat-high/30' },
  CRITICAL: { bg: 'bg-threat-critical/15', text: 'text-threat-critical', ring: 'ring-threat-critical/30' },
};

export function ClassificationBadge({ classification }: { classification: string }) {
  const style = CLASS_STYLES[classification] || CLASS_STYLES.LOW;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-xs font-mono font-semibold tracking-wide ring-1 ${style.bg} ${style.text} ${style.ring}`}
    >
      {classification}
    </span>
  );
}

/** Segmented radial dial for a 0-100 threat score — the dashboard's signature element. */
export function ThreatScoreDial({ score, size = 120 }: { score: number; size?: number }) {
  const classification = scoreToClassification(score);
  const style = CLASS_STYLES[classification];
  const radius = (size - 16) / 2;
  const circumference = 2 * Math.PI * radius;
  const filled = (Math.min(score, 100) / 100) * circumference;
  const colorVar = `var(--color-threat-${classification.toLowerCase()})`;

  return (
    <div className="relative inline-flex items-center justify-center" style={{ width: size, height: size }}>
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={radius} stroke="var(--color-hairline)" strokeWidth={8} fill="none" />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke={colorVar}
          strokeWidth={8}
          fill="none"
          strokeDasharray={`${filled} ${circumference}`}
          strokeLinecap="round"
          className="transition-all duration-700 ease-out"
        />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className="font-mono text-2xl font-bold text-ink">{score.toFixed(0)}</span>
        <span className={`text-[10px] font-mono tracking-wider ${style.text}`}>{classification}</span>
      </div>
    </div>
  );
}

export function LiveDot() {
  return (
    <span className="relative flex h-2 w-2">
      <span className="live-pulse absolute inline-flex h-full w-full rounded-full bg-signal opacity-75" />
      <span className="relative inline-flex h-2 w-2 rounded-full bg-signal" />
    </span>
  );
}
