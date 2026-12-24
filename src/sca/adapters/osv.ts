import { z } from 'zod';
import { DetectedPackage, OsvVulnerability, ScannerAdapter } from '../../types.js';

/**
 * Maps CVSS scores to severity levels
 */
function mapCvssToSeverity(cvssScore: number | undefined): string | undefined {
  if (cvssScore === undefined) {
    return undefined;
  }

  if (cvssScore >= 9.0) {
    return 'critical';
  } else if (cvssScore >= 7.0) {
    return 'high';
  } else if (cvssScore >= 4.0) {
    return 'medium';
  } else if (cvssScore > 0) {
    return 'low';
  }

  return undefined;
}

/**
 * Maps database-specific severity strings to normalized levels
 */
function mapDatabaseSeverity(severity: string | undefined): string | undefined {
  if (!severity) {
    return undefined;
  }

  const normalized = severity.toUpperCase();
  if (normalized === 'CRITICAL') {
    return 'critical';
  } else if (normalized === 'HIGH') {
    return 'high';
  } else if (normalized === 'MODERATE' || normalized === 'MEDIUM') {
    return 'medium';
  } else if (normalized === 'LOW') {
    return 'low';
  }

  return undefined;
}

/**
 * Picks the ID used to report a vulnerability and to merge duplicate records.
 * Prefers CVE, then GHSA, then the record's own ID.
 */
function canonicalId(vuln: OsvRecord): string {
  const ids = [vuln.id, ...(vuln.aliases ?? [])];
  return ids.find(id => id.startsWith('CVE-'))
    ?? ids.find(id => id.startsWith('GHSA-'))
    ?? vuln.id;
}

const CVSS3_WEIGHTS: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};

/**
 * Computes the CVSS 3.x base score from a vector string.
 * OSV publishes vectors, not numeric scores.
 */
export function cvss3BaseScore(vector: string): number | undefined {
  if (!vector.startsWith('CVSS:3.')) return undefined;
  const m: Record<string, string> = Object.fromEntries(vector.split('/').map(part => part.split(':')));
  const changed = m.S === 'C';
  const pr = ({ N: 0.85, L: changed ? 0.68 : 0.62, H: changed ? 0.5 : 0.27 } as Record<string, number>)[m.PR];
  const [av, ac, ui, c, i, a] = ['AV', 'AC', 'UI', 'C', 'I', 'A'].map(k => CVSS3_WEIGHTS[k][m[k]]);
  if ([av, ac, pr, ui, c, i, a].some(w => w === undefined)) return undefined;

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = changed
    ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15)
    : 6.42 * iss;
  if (impact <= 0) return 0;

  const exploitability = 8.22 * av * ac * pr * ui;
  const raw = Math.min((changed ? 1.08 : 1) * (impact + exploitability), 10);
  // Round up to one decimal, tolerating floating point noise (CVSS 3.1 Appendix A)
  const scaled = Math.round(raw * 100000);
  return scaled % 10000 === 0 ? scaled / 100000 : (Math.floor(scaled / 10000) + 1) / 10;
}

function cvssScoreOf(vuln: OsvRecord): number | undefined {
  for (const entry of vuln.severity ?? []) {
    const score = cvss3BaseScore(entry.score);
    if (score !== undefined) return score;
  }
  return undefined;
}

/** Severity as stated by the record, or undefined if it states none. */
function statedSeverity(vuln: OsvRecord): string | undefined {
  const stated = mapCvssToSeverity(cvssScoreOf(vuln))
    ?? mapDatabaseSeverity(vuln.database_specific?.severity as string | undefined);
  if (stated) return stated;
  // Informational advisories (e.g. RustSec "unmaintained") are not exploitable flaws
  return vuln.affected?.some(a => a.database_specific?.informational) ? 'low' : undefined;
}

/**
 * Extracts CWE IDs from database_specific field
 */
function extractCweIds(databaseSpecific: unknown): string[] {
  const cweIds: string[] = [];

  if (!databaseSpecific || typeof databaseSpecific !== 'object') {
    return cweIds;
  }

  const dbObj = databaseSpecific as Record<string, unknown>;
  const cweList = dbObj.cwe_ids;

  if (Array.isArray(cweList)) {
    for (const item of cweList) {
      if (typeof item === 'string') {
        cweIds.push(item);
      }
    }
  }

  return cweIds;
}

function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[_.]/g, '-');
}

function compareVersions(a: string, b: string): number {
  const parts = (v: string) => v.replace(/^v/, '').split(/[.\-+]/);
  const x = parts(a);
  const y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const diff = (x[i] ?? '0').localeCompare(y[i] ?? '0', 'en', { numeric: true });
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Finds the fix for the release branch that contains the installed version.
 */
function extractFixedVersion(vuln: OsvRecord, pkg: DetectedPackage): string | undefined {
  const entries = (vuln.affected ?? []).filter(
    a => normalizeName(a.package?.name ?? '') === normalizeName(pkg.name)
  );
  for (const range of entries.flatMap(a => a.ranges ?? [])) {
    if (range.type === 'GIT') continue;
    let introduced: string | undefined;
    for (const event of range.events ?? []) {
      if (event.introduced !== undefined) {
        introduced = event.introduced;
      } else if (event.fixed && introduced !== undefined) {
        const afterStart = introduced === '0' || compareVersions(pkg.version, introduced) >= 0;
        if (afterStart && compareVersions(pkg.version, event.fixed) < 0) return event.fixed;
        introduced = undefined;
      }
    }
  }
  return undefined;
}

/**
 * OSV (Open Source Vulnerability) Scanner Adapter
 * Implements the ScannerAdapter interface to query OSV's vulnerability database.
 *
 * All failures throw: a scan that could not run must not look like a clean scan.
 */
export class OsvAdapter implements ScannerAdapter {
  private readonly apiUrl = 'https://api.osv.dev/v1';

  async scan(packages: DetectedPackage[]): Promise<OsvVulnerability[]> {
    if (!packages || packages.length === 0) {
      return [];
    }

    // querybatch returns only IDs; the full records are fetched separately
    const idsPerPackage = await this.queryIds(packages);
    const records = await this.fetchRecords([...new Set(idsPerPackage.flat())]);

    return packages.flatMap((pkg, i) =>
      this.toVulnerabilities(idsPerPackage[i].map(id => records.get(id)!), pkg)
    );
  }

  private async request(path: string, body?: unknown): Promise<unknown> {
    const response = await globalThis.fetch(`${this.apiUrl}/${path}`, {
      ...(body ? {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      } : {}),
      signal: AbortSignal.timeout(15_000),
    });
    if (!response.ok) {
      throw new Error(`OSV API error: ${response.status} ${response.statusText}`);
    }
    return response.json();
  }

  /** Returns the vulnerability IDs for each package, in input order, following pagination. */
  private async queryIds(packages: DetectedPackage[]): Promise<string[][]> {
    const CHUNK_SIZE = 100;
    const ids: string[][] = packages.map(() => []);
    let pending: Array<{ index: number; page_token?: string }> = packages.map((_, index) => ({ index }));

    while (pending.length > 0) {
      const chunk = pending.slice(0, CHUNK_SIZE);
      pending = pending.slice(CHUNK_SIZE);

      const queries = chunk.map(({ index, page_token }) => ({
        package: {
          name: packages[index].name,
          ecosystem: this.mapEcosystem(packages[index].ecosystem),
        },
        version: packages[index].version,
        ...(page_token ? { page_token } : {}),
      }));

      const { results } = OsvBatchResponseSchema.parse(await this.request('querybatch', { queries }));
      if (results.length !== chunk.length) {
        throw new Error(`OSV returned ${results.length} results for ${chunk.length} queries`);
      }

      results.forEach((result, i) => {
        const { index } = chunk[i];
        ids[index].push(...(result.vulns ?? []).map(v => v.id));
        if (result.next_page_token) {
          pending.push({ index, page_token: result.next_page_token });
        }
      });
    }

    return ids;
  }

  private async fetchRecords(ids: string[]): Promise<Map<string, OsvRecord>> {
    const CONCURRENCY = 10;
    const records = new Map<string, OsvRecord>();
    for (let i = 0; i < ids.length; i += CONCURRENCY) {
      await Promise.all(ids.slice(i, i + CONCURRENCY).map(async id => {
        const raw = await this.request(`vulns/${encodeURIComponent(id)}`);
        records.set(id, OsvRecordSchema.parse(raw));
      }));
    }
    return records;
  }

  /**
   * Maps ecosystem names from DetectedPackage to OSV ecosystem format
   */
  private mapEcosystem(ecosystem: string): string {
    return ecosystem === 'Cargo' ? 'crates.io' : ecosystem;
  }

  /** Merges records that describe the same vulnerability into one entry each. */
  private toVulnerabilities(records: OsvRecord[], pkg: DetectedPackage): OsvVulnerability[] {
    const groups = new Map<string, OsvRecord[]>();
    for (const record of records) {
      if (record.withdrawn) continue;
      const id = canonicalId(record);
      groups.set(id, [...(groups.get(id) ?? []), record]);
    }

    return [...groups].map(([id, group]) => {
      // GitHub-reviewed records carry the most complete metadata
      group.sort((a, b) => Number(b.id.startsWith('GHSA-')) - Number(a.id.startsWith('GHSA-')));
      const rated = group.find(r => statedSeverity(r));
      const cweIds = [...new Set(group.flatMap(r => extractCweIds(r.database_specific)))];

      // Malware advisories: OSV's MAL- records, or CWE-506 (embedded malicious code)
      const malicious = cweIds.includes('CWE-506')
        || group.some(r => [r.id, ...(r.aliases ?? [])].some(x => x.startsWith('MAL-')));

      return {
        id,
        ...(malicious ? { malicious } : {}),
        summary: group.find(r => r.summary)?.summary ?? '',
        details: group.find(r => r.details)?.details ?? '',
        // An unrated vulnerability is treated as high so it cannot slip under the thresholds
        severity: malicious ? 'critical' : (rated && statedSeverity(rated)) ?? 'high',
        affected_versions: group[0].affected?.map(a => (a.versions || []).join(', ')).filter(Boolean) || [],
        cvss_score: rated && cvssScoreOf(rated),
        package_name: pkg.name,
        installed_version: pkg.version,
        fixed_version: group.map(r => extractFixedVersion(r, pkg)).find(Boolean),
        vulnerable_function: undefined,
        cwe_ids: cweIds.length > 0 ? cweIds : undefined,
      };
    });
  }
}

/**
 * OSV API Response types and validation schemas
 */
const OsvRecordSchema = z.object({
  id: z.string(),
  aliases: z.array(z.string()).optional(),
  summary: z.string().optional(),
  details: z.string().optional(),
  withdrawn: z.string().optional(),
  severity: z.array(z.object({ type: z.string(), score: z.string() })).optional(),
  database_specific: z.record(z.unknown()).optional(),
  affected: z.array(z.object({
    package: z.object({
      ecosystem: z.string().optional(),
      name: z.string().optional(),
    }).optional(),
    versions: z.array(z.string()).optional(),
    database_specific: z.record(z.unknown()).optional(),
    ranges: z.array(z.object({
      type: z.string().optional(),
      events: z.array(z.object({
        introduced: z.string().optional(),
        fixed: z.string().optional(),
      })).optional(),
    })).optional(),
  })).optional(),
});

const OsvBatchResponseSchema = z.object({
  results: z.array(z.object({
    vulns: z.array(z.object({ id: z.string() })).optional(),
    next_page_token: z.string().optional(),
  })),
});

type OsvRecord = z.infer<typeof OsvRecordSchema>;
