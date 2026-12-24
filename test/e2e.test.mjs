// Runs the bundled action against local fakes of GitHub, the LLM and OSV.
// Bundle under test: GUPPY_BUNDLE, else out/e2e/index.js (built by `npm test`).
import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const bundle = path.resolve(root, process.env.GUPPY_BUNDLE ?? 'out/e2e/index.js');
const preload = pathToFileURL(path.join(root, 'test/e2e-fetch.mjs')).href;

const advisory = {
  id: 'GHSA-35jh-r3h4-6jhm',
  summary: 'Command Injection in lodash',
  aliases: ['CVE-2021-23337'],
  database_specific: { severity: 'HIGH' },
  affected: [{
    package: { name: 'lodash', ecosystem: 'npm' },
    ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }],
  }],
};

const lockDiff = (version) => [
  'diff --git a/web/package-lock.json b/web/package-lock.json',
  '--- a/web/package-lock.json',
  '+++ b/web/package-lock.json',
  '@@ -10,3 +10,3 @@',
  '     "node_modules/lodash": {',
  '-      "version": "0.0.1",',
  `+      "version": "${version}",`,
  '',
].join('\n');

const VULNERABLE = lockDiff('4.17.15');
const FIXED = lockDiff('4.17.21');

let server, url, tmp, state;

function freshState() {
  return { diff: FIXED, comments: [], calls: [], llmDown: false, osvDown: false, sast: [], reachability: [] };
}

function handle(req, body, send) {
  if (req.url.startsWith('/osv/')) {
    if (state.osvDown) return send(503, {});
    if (req.url === '/osv/v1/querybatch') {
      const results = JSON.parse(body).queries.map(q => ({
        vulns: q.package.name === 'lodash' && q.version === '4.17.15' ? [{ id: advisory.id }] : [],
      }));
      return send(200, { results });
    }
    return send(200, advisory);
  }

  if (req.url.endsWith('/chat/completions')) {
    if (state.llmDown) return send(401, { error: { message: 'bad key', type: 'auth' } });
    const findings = body.includes('reachability analysis expert') ? state.reachability : state.sast;
    return send(200, {
      id: 'x', object: 'chat.completion', created: 0, model: 'm',
      choices: [{ index: 0, message: { role: 'assistant', content: JSON.stringify({ findings }) }, finish_reason: 'stop' }],
      usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 },
    });
  }

  const route = req.url.split('?')[0];
  if (req.method === 'GET' && route.endsWith('/pulls/1')) return send(200, state.diff, 'text/plain');
  if (req.method === 'GET' && route.endsWith('/pulls/1/comments')) return send(200, state.comments);
  if (req.method === 'POST' && route.endsWith('/pulls/1/comments')) {
    const { path, line, body: text } = JSON.parse(body);
    state.comments.push({ id: state.comments.length + 1, path, line, body: text, user: { login: 'github-actions[bot]' } });
    state.calls.push('create');
    return send(201, {});
  }
  if (req.method === 'PATCH') {
    const comment = state.comments.find(c => c.id === Number(route.split('/').pop()));
    comment.body = JSON.parse(body).body;
    state.calls.push(comment.body.startsWith('_(') ? 'resolve' : 'update');
    return send(200, {});
  }
  send(404, {});
}

async function runAction(inputs = {}) {
  state.calls = [];
  const file = (name, content = '') => {
    const p = path.join(tmp, name);
    fs.writeFileSync(p, content);
    return p;
  };
  const env = {
    PATH: process.env.PATH,
    SystemRoot: process.env.SystemRoot,
    FAKE_SERVICES_URL: url,
    LLM_API_KEY: 'dummy',
    GITHUB_TOKEN: 'dummy',
    GITHUB_API_URL: url,
    GITHUB_REPOSITORY: 'o/r',
    GITHUB_EVENT_PATH: file('event.json', JSON.stringify({ pull_request: { number: 1, head: { sha: 'a'.repeat(40) } } })),
    GITHUB_STEP_SUMMARY: file('summary.md'),
    GITHUB_OUTPUT: file('output'),
  };
  const all = {
    provider: 'openai-compatible', base_url: `${url}/v1`, model: 'm',
    skeptic_pass: 'false', post_comments: 'true', upload_sarif: 'false',
    sca_enabled: 'true', sca_reachability: 'true',
    ...inputs,
  };
  for (const [key, value] of Object.entries(all)) env[`INPUT_${key.toUpperCase()}`] = value;

  const child = spawn(process.execPath, ['--import', preload, bundle], { env, timeout: 60_000 });
  let log = '';
  child.stdout.on('data', d => (log += d));
  child.stderr.on('data', d => (log += d));
  const code = await new Promise(resolve => child.on('close', resolve));

  const outputs = {};
  for (const [, key, , value] of fs.readFileSync(env.GITHUB_OUTPUT, 'utf8').matchAll(/^(\w+)<<(\S+)\r?\n(.*?)\r?\n\2/gms)) {
    outputs[key] = value;
  }
  return { code, log, outputs };
}

describe('action end to end', () => {
  before(async () => {
    assert.ok(fs.existsSync(bundle), `bundle not found: ${bundle}`);
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'guppy-e2e-'));
    server = http.createServer((req, res) => {
      let body = '';
      req.on('data', d => (body += d));
      req.on('end', () => handle(req, body, (status, data, type = 'application/json') => {
        res.writeHead(status, { 'content-type': type });
        res.end(typeof data === 'string' ? data : JSON.stringify(data));
      }));
    });
    await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
    url = `http://127.0.0.1:${server.address().port}`;
  });

  after(() => {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  });

  beforeEach(() => {
    state = freshState();
  });

  it('fails the build when the LLM call fails', async () => {
    state.llmDown = true;
    const run = await runAction();
    assert.equal(run.code, 1);
    assert.match(run.log, /Hunter pass failed/);
  });

  it('fails the build when OSV is unavailable', async () => {
    state.osvDown = true;
    state.diff = VULNERABLE;
    const run = await runAction();
    assert.equal(run.code, 1);
    assert.match(run.log, /OSV API error: 503/);
  });

  it('passes a clean PR and sets outputs', async () => {
    const run = await runAction();
    assert.equal(run.code, 0, run.log);
    assert.equal(run.outputs.findings_count, '0');
    assert.equal(run.outputs.sca_findings_count, '0');
  });

  it('blocks, comments once, updates on rerun and resolves after the upgrade', async () => {
    state.diff = VULNERABLE;
    const first = await runAction();
    assert.equal(first.code, 1, first.log);
    assert.equal(first.outputs.sca_blocking_count, '1');
    assert.deepEqual(state.calls, ['create']);
    assert.equal(state.comments[0].path, 'web/package-lock.json');
    assert.equal(state.comments[0].line, 11);

    await runAction();
    assert.deepEqual(state.calls, ['update']);

    state.diff = FIXED;
    const fixed = await runAction();
    assert.equal(fixed.code, 0, fixed.log);
    assert.deepEqual(state.calls, ['resolve']);
  });

  it('fails an oversized diff, and still scans dependencies past the limit', async () => {
    state.diff = `diff --git a/big.txt b/big.txt\n@@ -0,0 +1 @@\n+${'x '.repeat(260_000)}\n${VULNERABLE}`;
    const run = await runAction();
    assert.equal(run.code, 1, run.log);
    assert.match(run.log, /over 500KB/);
    assert.equal(run.outputs.sca_blocking_count, '1');
    assert.equal(state.comments[0].line, 11);
  });

  it('passes when reachability confidently clears a finding', async () => {
    state.diff = VULNERABLE;
    state.reachability = [{
      package_name: 'lodash', reachability: 'unreachable',
      reachability_confidence: 3, reachability_reasoning: 'import removed',
    }];
    const run = await runAction();
    assert.equal(run.code, 0, run.log);
    assert.equal(run.outputs.sca_findings_count, '1');
    assert.equal(run.outputs.sca_blocking_count, '0');
  });

  it('still blocks on a medium-confidence unreachable verdict by default', async () => {
    state.diff = VULNERABLE;
    state.reachability = [{
      package_name: 'lodash', reachability: 'unreachable',
      reachability_confidence: 2, reachability_reasoning: 'not called in the diff',
    }];
    assert.equal((await runAction()).outputs.sca_blocking_count, '1');
    assert.equal((await runAction({ sca_reachability_confidence_threshold: '2' })).outputs.sca_blocking_count, '0');
  });

  it('blocks on a code finding', async () => {
    state.sast = [{ file: 'src/a.js', line: 1, severity: 'critical', type: 'SQL Injection', message: 'm', fix: 'f' }];
    // Comments stay off: enriching them downloads the CWE list from the network
    const run = await runAction({ post_comments: 'false' });
    assert.equal(run.code, 1, run.log);
    assert.equal(run.outputs.blocking_count, '1');
  });
});
