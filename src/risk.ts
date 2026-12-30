import type { Finding, RiskAssessment, RiskFactor, Severity } from "./types.js";

const WEIGHTS: Record<Severity, number> = {
  critical: 40,
  high: 20,
  medium: 8,
  low: 2,
};

/**
 * Computes a deterministic, explainable risk assessment from scan findings.
 *
 * Critical invariant: a critical secret finding or config-tamper finding ALWAYS
 * keeps the risk level at "critical" regardless of the numeric aggregate score.
 */
export function assessRisk(findings: Finding[]): RiskAssessment {
  const maxScore = 100;
  if (findings.length === 0) {
    return {
      score: 0,
      maxScore,
      level: "none",
      criticalOverride: false,
      factors: [],
      summary: "No risk factors detected in the scanned diff.",
      recommendedAction: "Safe to proceed.",
    };
  }

  const bucket = new Map<RiskFactor["category"], { count: number; points: number; examples: string[] }>();

  let hasCriticalOverride = false;

  for (const f of findings) {
    let key: RiskFactor["category"] = f.category;
    if (f.ruleId === "scope/config-tamper") {
      key = "config-tamper";
      hasCriticalOverride = true;
    } else if (f.ruleId === "scope/max-files" || f.ruleId === "scope/max-lines") {
      key = "large-change";
    }

    if (f.severity === "critical" && (f.category === "secret" || f.category === "dangerous")) {
      hasCriticalOverride = true;
    }

    const cur = bucket.get(key) ?? { count: 0, points: 0, examples: [] };
    cur.count += 1;
    cur.points += WEIGHTS[f.severity];
    if (cur.examples.length < 2 && !cur.examples.includes(f.ruleId)) {
      cur.examples.push(f.ruleId);
    }
    bucket.set(key, cur);
  }

  const factors: RiskFactor[] = Array.from(bucket.entries())
    .map(([category, info]) => ({
      category,
      count: info.count,
      points: info.points,
      explanation: `${info.count} finding(s) in ${category} (${info.examples.join(", ")}) contributing ${info.points} point(s).`,
    }))
    .sort((a, b) => b.points - a.points || a.category.localeCompare(b.category));

  const rawScore = factors.reduce((sum, f) => sum + f.points, 0);
  const score = Math.min(maxScore, rawScore);

  let level: RiskAssessment["level"] = "low";
  if (hasCriticalOverride || score >= 70) {
    level = "critical";
  } else if (score >= 40) {
    level = "high";
  } else if (score >= 15) {
    level = "medium";
  }

  const recommendedAction =
    level === "critical"
      ? "Block merge/commit immediately and resolve critical findings."
      : level === "high"
        ? "Require human security review before merging."
        : level === "medium"
          ? "Review findings and confirm intent before proceeding."
          : "Minor hygiene items found; consider cleaning up.";

  return {
    score,
    maxScore,
    level,
    criticalOverride: hasCriticalOverride,
    factors,
    summary: `Risk score ${score}/${maxScore} (${level}${hasCriticalOverride ? ", critical override" : ""}) across ${findings.length} finding(s).`,
    recommendedAction,
  };
}
