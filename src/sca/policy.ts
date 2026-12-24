import { SEVERITY_ORDER, ScaFinding } from '../types.js';

/**
 * Whether an SCA finding should fail the build.
 *
 * A finding that meets the severity threshold blocks unless reachability analysis
 * showed it is unreachable with at least `confidenceThreshold`. An unknown verdict
 * blocks: a lockfile-only change gives the analysis nothing to clear it with.
 * Malicious packages always block, since reachability does not apply to them.
 */
export function isBlockingScaFinding(
  finding: ScaFinding,
  severityThreshold: number,
  confidenceThreshold: number
): boolean {
  if (severityThreshold <= 0) return false;
  const severity = SEVERITY_ORDER[finding.vulnerability.severity as keyof typeof SEVERITY_ORDER];
  if (!(severity >= severityThreshold)) return false;
  if (finding.vulnerability.malicious) return true;
  return !(finding.reachability === 'unreachable' && (finding.confidence ?? 0) >= confidenceThreshold);
}
