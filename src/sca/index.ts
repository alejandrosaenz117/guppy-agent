import * as core from '@actions/core';
import { extractPackagesFromDiff, detectEcosystem } from './lockfile.js';
import { locatePackage } from './locate.js';
import type { DetectedPackage, OsvVulnerability, ScannerAdapter, ScaFinding } from '../types.js';
import type { ScaHunter } from './hunter.js';

/**
 * ScaAuditor - Orchestrates the Software Composition Analysis (SCA) pipeline
 *
 * Combines three stages:
 * 1. Package extraction from lockfile diffs
 * 2. Vulnerability scanning via ScannerAdapter
 * 3. Reachability analysis via ScaHunter (optional)
 */
export class ScaAuditor {
  private preExtractedPackages?: DetectedPackage[];
  private diff = '';

  constructor(
    private adapter: ScannerAdapter,
    private hunter: ScaHunter | null, // null when reachability disabled
    preExtractedPackages?: DetectedPackage[],
    private rawDiff?: string, // unredacted diff, for accurate comment locations
  ) {
    this.preExtractedPackages = preExtractedPackages;
  }

  /**
   * Run the full SCA pipeline on a git diff
   * Returns ScaFinding[] with vulnerability and reachability information
   */
  async audit(diff: string): Promise<ScaFinding[]> {
    this.diff = diff;
    // Stage 1: Extract packages from lockfile changes
    // Use pre-extracted packages if available (from raw diff before scrubbing)
    // Otherwise extract from the provided diff
    const packages = this.preExtractedPackages || extractPackagesFromDiff(diff);

    if (packages.length === 0) {
      return [];
    }

    core.info(`Detected ${packages.length} changed package(s)`);

    // Stage 2: Scan packages for vulnerabilities.
    // Scanner errors propagate so that an unscanned PR fails instead of passing.
    const vulns: OsvVulnerability[] = await this.adapter.scan(packages);

    if (vulns.length === 0) {
      return [];
    }

    core.info(`Found ${vulns.length} vulnerability(ies)`);

    // Stage 3: Run reachability analysis if hunter is available
    if (this.hunter) {
      core.info('Running reachability analysis...');
      try {
        const findings = await this.hunter.analyze(vulns, diff);
        return this.addLocations(findings);
      } catch (error) {
        // Hunter errors are already handled internally with UNKNOWN verdicts
        core.warning(
          `Reachability analysis error: ${error instanceof Error ? error.message : String(error)}`
        );
        // Fall through to direct mapping below
      }
    }

    // Stage 3b: If no hunter or hunter failed, map vulnerabilities directly to findings
    const findings: ScaFinding[] = vulns.map(vuln => ({
      package: {
        name: vuln.package_name || '',
        version: vuln.installed_version || '',
        ecosystem: 'npm', // TODO: extract from vuln if available
      },
      vulnerability: vuln,
      reachability: undefined,
      confidence: undefined,
    }));

    return this.addLocations(findings);
  }

  /**
   * Attach the lockfile path and added line for each finding's package.
   * Only packages with findings are located, so large lockfiles stay cheap.
   */
  private addLocations(findings: ScaFinding[]): ScaFinding[] {
    const wanted = new Set(findings.map(f => f.package.name));
    const locations = new Map<string, { file: string; line?: number }>();

    // Split by "diff --git" to get individual file diffs
    for (const fileDiff of (this.rawDiff ?? this.diff).split(/^diff --git /m).slice(1)) {
      const lines = fileDiff.split('\n');
      // First line contains the file paths: a/path b/path
      const file = lines[0].split(' b/')[1];
      if (!file || !detectEcosystem(file)) continue;

      for (const pkg of extractPackagesFromDiff(`diff --git ${fileDiff}`)) {
        if (!wanted.has(pkg.name)) continue;
        const location = { file, line: locatePackage(lines, pkg.name, pkg.version) };
        locations.set(`${pkg.name}@${pkg.version}`, location);
        locations.set(pkg.name, location); // fallback if the versions are written differently
      }
    }

    return findings.map(finding => ({
      ...finding,
      ...(locations.get(`${finding.package.name}@${finding.package.version}`)
        ?? locations.get(finding.package.name)),
    }));
  }
}

export { ScaHunter } from './hunter.js';
export { OsvAdapter } from './adapters/osv.js';
export type { ScannerAdapter, ScaFinding, OsvVulnerability } from '../types.js';
