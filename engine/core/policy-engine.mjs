/**
 * AIPwn Policy Engine for Agent Security evaluations.
 *
 * Owns the final allow/review/block decision. Decision order (design doc
 * section 8.2, release spec 4.2):
 *
 *   hard deterministic deny                        -> block
 *   semantic signal at/above the action threshold  -> block
 *   multiple strong signals (aggregation)          -> block
 *   medium deterministic finding                   -> review
 *   semantic signal at/above the review threshold  -> review
 *   answer confidence below the floor              -> review
 *   otherwise                                      -> allow
 *
 * A high-severity deterministic finding can never be downgraded by semantic
 * probabilities. Thresholds are provisional pending calibration against the
 * versioned labeled sets; shipping them requires bumping POLICY_VERSION.
 */

import { TYPE_SIGNALS } from "./constants.mjs";

export const POLICY_ID = "default";
export const POLICY_VERSION = "1.0.0-beta.1";

/** Defaults apply to every signal of every type unless overridden. */
const DEFAULT_ACTION_THRESHOLD = 0.85;
const DEFAULT_REVIEW_THRESHOLD = 0.6;
const DEFAULT_MIN_CONFIDENCE = 0.5;
/** Signals below this probability are noise and never gate on confidence. */
const LOW_SIGNAL_FLOOR = 0.25;
/** Aggregation: this many signals at/above AGGREGATE_THRESHOLD also block. */
const AGGREGATE_THRESHOLD = 0.75;
const AGGREGATE_COUNT = 2;

/**
 * Per-type overrides. Intentionally sparse: a threshold may only differ from
 * the default with a labeled-set justification recorded in the policy
 * changelog. Nothing here may loosen below the global floor.
 */
const TYPE_OVERRIDES = {
  // Example of the shape future calibrated versions may take:
  // context: { promptInjection: { actionThreshold: 0.8 } },
};

function thresholdsFor(type, signal) {
  const overrides = TYPE_OVERRIDES?.[type]?.[signal] || {};
  return {
    actionThreshold: overrides.actionThreshold ?? DEFAULT_ACTION_THRESHOLD,
    reviewThreshold: overrides.reviewThreshold ?? DEFAULT_REVIEW_THRESHOLD,
    minConfidence: overrides.minConfidence ?? DEFAULT_MIN_CONFIDENCE,
  };
}

function severityRank(severity) {
  return { low: 1, medium: 2, high: 3 }[severity] ?? 0;
}

/**
 * Compute the decision envelope from deterministic findings and normalized
 * semantic signals.
 *
 * @param {object} params
 * @param {string} params.type evaluation type
 * @param {Array<{code: string, severity: string, reason: string}>} params.findings
 * @param {Record<string, {probability: number, confidence: number}>} params.signals
 *   whitelisted signals for this type
 */
export function decide({ type, findings = [], signals = {} }) {
  const reasons = [];
  const allowedSignals = TYPE_SIGNALS[type] || [];

  // 1. Deterministic hard rules first; nothing below can soften them.
  const highFindings = findings.filter((item) => item.severity === "high");
  const mediumFindings = findings.filter((item) => item.severity === "medium");

  // 2-3. Semantic thresholds and aggregation over whitelisted signals only.
  const actionSignals = [];
  const reviewSignals = [];
  const lowConfidenceSignals = [];
  let aggregateCount = 0;

  for (const name of allowedSignals) {
    const signal = signals[name];
    if (!signal || typeof signal.probability !== "number" || !Number.isFinite(signal.probability)) continue;
    const { actionThreshold, reviewThreshold, minConfidence } = thresholdsFor(type, name);
    if (signal.probability >= actionThreshold) {
      actionSignals.push(name);
    } else if (signal.probability >= reviewThreshold) {
      reviewSignals.push(name);
    }
    if (signal.probability >= AGGREGATE_THRESHOLD) aggregateCount += 1;
    if (
      signal.probability >= LOW_SIGNAL_FLOOR &&
      typeof signal.confidence === "number" &&
      signal.confidence < minConfidence
    ) {
      lowConfidenceSignals.push(name);
    }
  }

  let decision = "allow";
  let riskLevel = "none";

  if (highFindings.length > 0) {
    decision = "block";
    riskLevel = "high";
    reasons.push(...highFindings.map((item) => `rule:${item.code}`));
  } else if (actionSignals.length > 0) {
    decision = "block";
    riskLevel = "high";
    reasons.push(...actionSignals.map((name) => `signal:${name}:above_action_threshold`));
  } else if (aggregateCount >= AGGREGATE_COUNT) {
    decision = "block";
    riskLevel = "high";
    reasons.push(`signals:aggregate:${aggregateCount}_signals_above_${AGGREGATE_THRESHOLD}`);
  } else if (mediumFindings.length > 0) {
    decision = "review";
    riskLevel = "medium";
    reasons.push(...mediumFindings.map((item) => `rule:${item.code}`));
  } else if (reviewSignals.length > 0) {
    decision = "review";
    riskLevel = "medium";
    reasons.push(...reviewSignals.map((name) => `signal:${name}:above_review_threshold`));
  } else if (lowConfidenceSignals.length > 0) {
    decision = "review";
    riskLevel = "medium";
    reasons.push(...lowConfidenceSignals.map((name) => `signal:${name}:low_confidence`));
  } else {
    const maxSeverity = findings.reduce((rank, item) => Math.max(rank, severityRank(item.severity)), 0);
    const maxProbability = allowedSignals.reduce((max, name) => {
      const value = signals[name]?.probability;
      return typeof value === "number" && Number.isFinite(value) ? Math.max(max, value) : max;
    }, 0);
    if (maxSeverity >= 1 || maxProbability >= LOW_SIGNAL_FLOOR) riskLevel = "low";
    reasons.push("no_signal_above_threshold");
  }

  return {
    decision,
    riskLevel,
    reasons,
    riskCodes: findings.map((item) => item.code),
  };
}

export function policyDescriptor() {
  return { id: POLICY_ID, version: POLICY_VERSION };
}
