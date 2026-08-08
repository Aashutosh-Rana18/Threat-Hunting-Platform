export type Classification = 'LOW' | 'MODERATE' | 'SUSPICIOUS' | 'HIGH' | 'CRITICAL';

/** Must stay in sync with backend/app/scoring/engine.py's classify() thresholds. */
export function scoreToClassification(score: number): Classification {
  if (score >= 85) return 'CRITICAL';
  if (score >= 70) return 'HIGH';
  if (score >= 50) return 'SUSPICIOUS';
  if (score >= 30) return 'MODERATE';
  return 'LOW';
}
