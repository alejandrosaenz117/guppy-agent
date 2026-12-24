import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { planScaComments, scaMarker } from './comments.js';
import { isBlockingScaFinding } from './policy.js';
import { locatePackage } from './locate.js';
import { ScaAuditor } from './index.js';
import { ScaHunter } from './hunter.js';
import { Guppy } from '../guppy.js';
import type { ScaFinding, OsvVulnerability } from '../types.js';

const finding = (over: Partial<ScaFinding> = {}, id = 'CVE-2021-23337'): ScaFinding => ({
  package: { name: 'lodash', version: '4.17.15', ecosystem: 'npm' },
  vulnerability: { id, summary: '', details: '', severity: 'high', affected_versions: [] },
  file: 'web/package-lock.json',
  line: 3,
  ...over,
});

const comment = (f: ScaFinding, id = 1) => ({ id, path: f.file!, body: `⚠️ text\n\n${scaMarker(f)}` });

describe('planScaComments', () => {
  it('updates the comment for a finding already reported', () => {
    const plan = planScaComments([comment(finding())], [finding()]);
    assert.equal(plan.update.length, 1);
    assert.deepEqual([plan.create, plan.stale], [[], []]);
  });

  it('keeps separate findings on the same package apart', () => {
    const plan = planScaComments([comment(finding())], [finding(), finding({}, 'CVE-2020-8203')]);
    assert.equal(plan.update.length, 1);
    assert.equal(plan.create.length, 1);
  });

  it('marks a comment stale once its finding is gone', () => {
    assert.equal(planScaComments([comment(finding())], []).stale.length, 1);
  });

  it('leaves comments without a marker alone', () => {
    const old = { id: 1, path: 'package-lock.json', body: '⚠️ older comment' };
    assert.deepEqual(planScaComments([old], []).stale, []);
  });
});

describe('isBlockingScaFinding', () => {
  const blocks = (over: Partial<ScaFinding>) => isBlockingScaFinding(finding(over), 3, 2);

  it('blocks reachable, unknown and unanalyzed findings', () => {
    assert.ok(blocks({ reachability: 'reachable', confidence: 1 }));
    assert.ok(blocks({ reachability: 'unknown', confidence: 1 }));
    assert.ok(blocks({}));
  });

  it('clears only a confident unreachable verdict', () => {
    assert.ok(!blocks({ reachability: 'unreachable', confidence: 2 }));
    assert.ok(blocks({ reachability: 'unreachable', confidence: 1 }));
  });

  it('never clears a malicious package', () => {
    const f = finding({ reachability: 'unreachable', confidence: 3 });
    f.vulnerability.malicious = true;
    assert.ok(isBlockingScaFinding(f, 3, 2));
  });

  it('respects the severity threshold', () => {
    assert.ok(!isBlockingScaFinding(finding(), 4, 2));
    assert.ok(!isBlockingScaFinding(finding(), 0, 2));
  });
});

const lockDiff = [
  'diff --git a/web/@app/package-lock.json b/web/@app/package-lock.json',
  '--- a/web/@app/package-lock.json',
  '+++ b/web/@app/package-lock.json',
  '@@ -10,3 +10,3 @@',
  '     "node_modules/lodash.debounce": {',
  '+      "version": "4.17.15",',
  '@@ -40,3 +40,3 @@',
  '     "node_modules/lodash": {',
  '-      "version": "4.17.21",',
  '+      "version": "4.17.15",',
  '',
].join('\n');

describe('comment locations', () => {
  it('finds the line that adds this package, not a similarly named one', () => {
    assert.equal(locatePackage(lockDiff.split('\n'), 'lodash', '4.17.15'), 41);
  });

  it('keeps the exact lockfile path and line on findings', async () => {
    const adapter = { scan: async () => [{ ...finding().vulnerability, package_name: 'lodash', installed_version: '4.17.15' }] };
    const [result] = await new ScaAuditor(adapter, null).audit(lockDiff);
    assert.equal(result.file, 'web/@app/package-lock.json');
    assert.equal(result.line, 41);
  });
});

/** A model that answers each call with the next verdict list, recording prompts. */
function scriptedModel(prompts: string[], ...answers: object[][]): any {
  return {
    specificationVersion: 'v2',
    provider: 'test',
    modelId: 'test-model',
    doGenerate: async (options: any) => {
      prompts.push(JSON.stringify(options.prompt));
      return {
        content: [{ type: 'text', text: JSON.stringify({ findings: answers[prompts.length - 1] }) }],
        finishReason: 'stop',
        usage: { inputTokens: 1, outputTokens: 1 },
      };
    },
  };
}

const vuln: OsvVulnerability = { ...finding().vulnerability, package_name: 'lodash', installed_version: '4.17.15' };
const verdict = (reachability: string, reachability_confidence: number) =>
  ({ package_name: 'lodash', reachability, reachability_confidence, reachability_reasoning: '' });

describe('ScaHunter', () => {
  it('sends package names to the model', async () => {
    const prompts: string[] = [];
    await new ScaHunter(scriptedModel(prompts, [], [])).analyze([vuln], 'diff');
    assert.ok(prompts[0].includes('lodash'));
    assert.ok(!prompts[0].includes('[object Object]'));
  });

  it('does not let phase 2 clear a package phase 1 could not see', async () => {
    const model = scriptedModel([], [verdict('unknown', 1)], [verdict('unreachable', 2)]);
    const [result] = await new ScaHunter(model).analyze([vuln], 'diff');
    assert.equal(result.reachability, 'unknown');
  });

  it('gives each vulnerability in a package its own verdict', async () => {
    const other = { ...vuln, id: 'CVE-2020-8203' };
    const model = scriptedModel([], [verdict('reachable', 2)], [
      { ...verdict('reachable', 3), vulnerability_id: vuln.id },
      { ...verdict('unreachable', 2), vulnerability_id: other.id },
    ]);
    const results = await new ScaHunter(model).analyze([vuln, other], 'diff');
    assert.deepEqual(results.map(r => r.reachability), ['reachable', 'unreachable']);
  });

  it('keeps a finding the model left out of its answer', async () => {
    const [result] = await new ScaHunter(scriptedModel([], [], [])).analyze([vuln], 'diff');
    assert.equal(result.reachability, 'unknown');
  });
});

describe('Guppy with SCA enabled', () => {
  const systemPrompt = async (scaEnabled: boolean) => {
    const prompts: string[] = [];
    await new Guppy(scriptedModel(prompts, []), false, scaEnabled).audit('diff');
    return prompts[0];
  };

  it('drops only vulnerable-version findings on lockfiles', async () => {
    const report = (file: string, cwe_id: string) =>
      ({ file, line: 1, severity: 'high', type: cwe_id, message: 'm', fix: 'f', cwe_id });
    const reported = [
      report('web/package-lock.json', 'CWE-1395'),
      report('yarn.lock', '1104'),
      report('package-lock.json', 'CWE-829'),
      report('src/a.js', 'CWE-1395'),
    ];
    const kept = async (scaEnabled: boolean) =>
      (await new Guppy(scriptedModel([], reported), false, scaEnabled).audit('diff')).map(f => `${f.file} ${f.type}`);

    assert.deepEqual(await kept(true), ['package-lock.json CWE-829', 'src/a.js CWE-1395']);
    assert.equal((await kept(false)).length, 4);
  });

  it('leaves vulnerable versions to the dependency scanner', async () => {
    assert.ok((await systemPrompt(true)).includes('DEPENDENCY VULNERABILITIES'));
    assert.ok(!(await systemPrompt(false)).includes('DEPENDENCY VULNERABILITIES'));
  });
});

describe('large dependency changes', () => {
  it('scans every package, however many there are', async () => {
    const packages = Array.from({ length: 501 }, (_, i) => ({ name: `p${i}`, version: '1.0.0', ecosystem: 'npm' }));
    let scanned = 0;
    const adapter = { scan: async (p: unknown[]) => { scanned = p.length; return []; } };
    await new ScaAuditor(adapter, null, packages).audit('');
    assert.equal(scanned, 501);
  });
});
