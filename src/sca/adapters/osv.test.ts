import { describe, it, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { OsvAdapter, cvss3BaseScore } from './osv.js';
import { DetectedPackage } from '../../types.js';

// Record shapes below are trimmed from real api.osv.dev responses.
// querybatch returns only IDs; severity and summary come from /v1/vulns/{id}.
const lodashRecord = {
  id: 'GHSA-35jh-r3h4-6jhm',
  summary: 'Command Injection in lodash',
  aliases: ['CVE-2021-23337'],
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
  database_specific: { severity: 'HIGH', cwe_ids: ['CWE-77', 'CWE-94'] },
  affected: [
    {
      package: { name: 'lodash-es', ecosystem: 'npm' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.9.9' }] }],
    },
    {
      package: { name: 'lodash', ecosystem: 'npm' },
      ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
    },
  ],
};

const lodash: DetectedPackage = { name: 'lodash', version: '4.17.15', ecosystem: 'npm' };

describe('OsvAdapter', () => {
  let originalFetch: typeof globalThis.fetch;
  let queries: any[];

  /** Serves querybatch from `idsByName` and /vulns/{id} from `records`. */
  function mockOsv(idsByName: Record<string, string[]>, records: Array<{ id: string }>) {
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/querybatch')) {
        const batch = JSON.parse(init!.body as string).queries;
        queries.push(...batch);
        const results = batch.map((q: any) => ({
          vulns: (idsByName[q.package.name] ?? []).map(id => ({ id, modified: '2026-01-01T00:00:00Z' })),
        }));
        return { ok: true, json: async () => ({ results }) };
      }
      const record = records.find(r => url.endsWith(`/vulns/${r.id}`));
      return { ok: !!record, status: 404, statusText: 'Not Found', json: async () => record };
    }) as typeof globalThis.fetch;
  }

  /** Scans one package against the given records. */
  function scanRecords(...records: any[]) {
    mockOsv({ lodash: records.map(r => r.id) }, records);
    return new OsvAdapter().scan([lodash]);
  }

  beforeEach(() => {
    originalFetch = globalThis.fetch;
    queries = [];
  });

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it('returns empty array for empty packages', async () => {
    assert.deepEqual(await new OsvAdapter().scan([]), []);
  });

  it('returns empty array when no vulnerabilities found', async () => {
    mockOsv({}, []);
    assert.deepEqual(await new OsvAdapter().scan([lodash]), []);
  });

  it('fills in details from the full record', async () => {
    const [vuln] = await scanRecords(lodashRecord);
    assert.equal(vuln.id, 'CVE-2021-23337');
    assert.equal(vuln.summary, 'Command Injection in lodash');
    assert.equal(vuln.severity, 'high');
    assert.equal(vuln.cvss_score, 7.2);
    assert.equal(vuln.fixed_version, '4.17.21');
    assert.equal(vuln.package_name, 'lodash');
    assert.equal(vuln.installed_version, '4.17.15');
    assert.deepEqual(vuln.cwe_ids, ['CWE-77', 'CWE-94']);
  });

  it('picks the fix for the installed release branch', async () => {
    const [vuln] = await scanRecords({
      id: 'GHSA-aaaa',
      affected: [{
        package: { name: 'lodash' },
        ranges: [
          { type: 'SEMVER', events: [{ introduced: '2.0.0' }, { fixed: '3.0.1' }] },
          { type: 'SEMVER', events: [{ introduced: '4.0.0' }, { fixed: '4.17.19' }] },
        ],
      }],
    });
    assert.equal(vuln.fixed_version, '4.17.19');
  });

  it('merges records that share a CVE', async () => {
    const vulns = await scanRecords(
      { id: 'RUSTSEC-2021-0001', aliases: ['CVE-2021-23337'] },
      lodashRecord
    );
    assert.equal(vulns.length, 1);
    assert.equal(vulns[0].severity, 'high');
  });

  it('prefers CVE, then GHSA, then the record ID', async () => {
    const vulns = await scanRecords(
      { id: 'PYSEC-1', aliases: ['GHSA-bbbb'] },
      { id: 'OSV-2' }
    );
    assert.deepEqual(vulns.map(v => v.id), ['GHSA-bbbb', 'OSV-2']);
  });

  it('skips withdrawn records', async () => {
    assert.deepEqual(await scanRecords({ ...lodashRecord, withdrawn: '2026-01-01T00:00:00Z' }), []);
  });

  it('treats an unrated vulnerability as high', async () => {
    const [vuln] = await scanRecords({ id: 'GO-2021-0001' });
    assert.equal(vuln.severity, 'high');
  });

  it('treats an informational advisory as low', async () => {
    const [vuln] = await scanRecords({
      id: 'RUSTSEC-2021-0002',
      affected: [{ database_specific: { informational: 'unmaintained' } }],
    });
    assert.equal(vuln.severity, 'low');
  });

  it('rates malicious packages critical and flags them, even when merged', async () => {
    const [byId] = await scanRecords({ id: 'MAL-2025-1' });
    const [byAlias] = await scanRecords({ id: 'GHSA-m', aliases: ['MAL-2025-2'], database_specific: { severity: 'LOW' } });
    const [byCwe] = await scanRecords({ id: 'GHSA-n', database_specific: { cwe_ids: ['CWE-506'] } });
    for (const vuln of [byId, byAlias, byCwe]) {
      assert.equal(vuln.malicious, true);
      assert.equal(vuln.severity, 'critical');
    }
  });

  it('falls back to database_specific severity', async () => {
    const [vuln] = await scanRecords({ id: 'GHSA-cccc', database_specific: { severity: 'MODERATE' } });
    assert.equal(vuln.severity, 'medium');
  });

  it('computes CVSS 3.x base scores', () => {
    assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
    assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10);
    assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L'), 5.3);
    assert.equal(cvss3BaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
    assert.equal(cvss3BaseScore('CVSS:4.0/AV:N'), undefined);
  });

  // Real vectors scoring exactly on each side of every severity boundary
  for (const [score, severity, metrics] of [
    [9.0, 'critical', 'AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H'],
    [8.9, 'high', 'AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:L'],
    [7.0, 'high', 'AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:L'],
    [6.9, 'medium', 'AV:N/AC:L/PR:H/UI:R/S:C/C:H/I:L/A:N'],
    [4.0, 'medium', 'AV:N/AC:H/PR:N/UI:N/S:C/C:L/I:N/A:N'],
    [3.9, 'low', 'AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L'],
  ] as const) {
    it(`maps a ${score} score to ${severity}`, async () => {
      const [vuln] = await scanRecords({ id: 'GHSA-s', severity: [{ type: 'CVSS_V3', score: `CVSS:3.1/${metrics}` }] });
      assert.equal(vuln.cvss_score, score);
      assert.equal(vuln.severity, severity);
    });
  }

  it('keeps results attached to the right package', async () => {
    mockOsv({ express: [lodashRecord.id] }, [lodashRecord]);
    const vulns = await new OsvAdapter().scan([lodash, { name: 'express', version: '4.18.1', ecosystem: 'npm' }]);
    assert.deepEqual(vulns.map(v => v.package_name), ['express']);
  });

  it('uses the OSV ecosystem name for Cargo', async () => {
    mockOsv({}, []);
    await new OsvAdapter().scan([{ name: 'time', version: '0.1.0', ecosystem: 'Cargo' }]);
    assert.equal(queries[0].package.ecosystem, 'crates.io');
  });

  it('follows pagination', async () => {
    globalThis.fetch = (async (url: string, init?: RequestInit) => {
      if (url.endsWith('/querybatch')) {
        const [q] = JSON.parse(init!.body as string).queries;
        const result = q.page_token
          ? { vulns: [{ id: 'B' }] }
          : { vulns: [{ id: 'A' }], next_page_token: 'next' };
        return { ok: true, json: async () => ({ results: [result] }) };
      }
      return { ok: true, json: async () => ({ id: url.split('/').pop() }) };
    }) as typeof globalThis.fetch;

    const vulns = await new OsvAdapter().scan([lodash]);
    assert.deepEqual(vulns.map(v => v.id), ['A', 'B']);
  });

  it('throws on network error', async () => {
    globalThis.fetch = async () => { throw new Error('Network error'); };
    await assert.rejects(new OsvAdapter().scan([lodash]), /Network error/);
  });

  it('throws on non-ok HTTP response', async () => {
    globalThis.fetch = (async () => ({ ok: false, status: 500, statusText: 'Internal Server Error' })) as any;
    await assert.rejects(new OsvAdapter().scan([lodash]), /500/);
  });

  it('throws on an unexpected response shape', async () => {
    globalThis.fetch = (async () => ({ ok: true, json: async () => ({}) })) as any;
    await assert.rejects(new OsvAdapter().scan([lodash]));
  });

  it('throws when a record cannot be fetched', async () => {
    mockOsv({ lodash: ['GHSA-missing'] }, []);
    await assert.rejects(new OsvAdapter().scan([lodash]), /404/);
  });
});
