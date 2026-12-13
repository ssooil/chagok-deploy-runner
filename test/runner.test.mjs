import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { cloudflareClient, extractArchive, readPrivateCandidate } from '../src/clients.mjs';
import { runRelease } from '../src/runner.mjs';
import { selectAutomaticRelease, verifyFreeStaging } from '../src/automatic.mjs';
import { fingerprintForProfile, profileFrom, reviewCommitment, sha256 } from '../src/security.mjs';

const fixture = 'SYNTHETIC_NONPUBLIC_CANARY_97f';
const sha = 'd'.repeat(40);
const runnerSha = 'c'.repeat(40);
const now = Date.parse('2030-01-01T12:00:00.000Z');
const db = '12345678-1234-1234-1234-123456789012';
const ledger = '23456789-1234-1234-1234-123456789012';
const names = ['findIdentity', 'createIdentity', 'seedIdentity', 'readIdentity', 'createLedger', 'claim', 'complete', 'readClaim'];
const profile = {
  nonce: '9'.repeat(64),
  source: { repository: 'example-owner/example-project', repositoryId: '101', workflowId: '102', branch: 'review/staging' },
  target: {
    fingerprint: 'f'.repeat(64), account: '1'.repeat(32), approvedAccount: '1'.repeat(32),
    database: db, approvedDatabase: db, ledger, approvedLedger: ledger,
    worker: 'sample-staging', databaseName: 'sample-data', ledgerName: 'sample-ledger',
    origin: 'https://sample-staging.synthetic.workers.dev', issuer: 'https://synthetic.cloudflareaccess.com',
    audience: 'a'.repeat(64), app: '34567890-1234-1234-1234-123456789012', tester: 'synthetic@example.test',
    googleClient: '1000-staging.apps.googleusercontent.com', compatibilityDate: '2030-01-01',
    runtimeBindings: { origin: 'STAGING_URL', issuer: 'ISSUER', audience: 'AUD', database: 'D1_ID', googleClient: 'OAUTH_CLIENT' },
  },
  blocked: {
    account: '2'.repeat(32), databases: ['45678901-1234-1234-1234-123456789012'],
    googleClient: '2000-baseline.apps.googleusercontent.com',
  },
  control: Object.fromEntries(names.map(name => [name, name])),
};
profile.target.fingerprint = fingerprintForProfile(profile);
const request = { runId: '103', artifactId: '104' };
const release = {
  schema: 1, sha, worker: 'throw new Error("' + fixture + '");',
  migrations: [{ name: '0000_fixture.sql', sql: fixture }],
};

function candidate(override = {}, contents = release) {
  const releaseBytes = Buffer.from(JSON.stringify(contents));
  const manifestBytes = Buffer.from(JSON.stringify({
    schema: 1, sourceSha: sha, releaseSha256: sha256(releaseBytes), runnerSha,
    targetFingerprint: profile.target.fingerprint, nonce: 'e'.repeat(64),
    issuedAt: '2030-01-01T11:00:00.000Z', expiresAt: '2030-01-01T13:00:00.000Z', ...override,
  }));
  return { manifestBytes, releaseBytes, sourceSha: sha };
}

function environment(role, bytes, overrides = {}) {
  const env = {
    GITHUB_ACTIONS: 'true', GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REF: 'refs/heads/runner-release',
    GITHUB_ACTOR: 'example-owner', GITHUB_REPOSITORY_OWNER: 'example-owner',
    GITHUB_REF_PROTECTED: 'true', GITHUB_RUN_ATTEMPT: '1', GITHUB_RUN_ID: '9876',
    GITHUB_WORKFLOW_SHA: runnerSha, RUNNER_APPROVED_SHA: runnerSha, FREE_CAPACITY_CONFIRMED: 'true',
    SOURCE_RUN_ID: request.runId, ARTIFACT_ID: request.artifactId,
    CANDIDATE_COMMITMENT: reviewCommitment(request, bytes.manifestBytes),
    RUNNER_PROFILE_B64: Buffer.from(JSON.stringify(profile)).toString('base64url'),
    ARTIFACT_READ_TOKEN: fixture + '-actions', CF_READ_TOKEN: fixture + '-read',
  };
  if (role) env['CF_' + role.toUpperCase() + '_TOKEN'] = fixture + '-' + role;
  return { ...env, ...overrides };
}

function mockCloud(options = {}) {
  const claims = new Map();
  const operations = [];
  let marker;
  const target = profile.target;
  const cloud = {
    verifyToken: async token => ({ id: token, status: 'active' }),
    subdomain: async () => ({ enabled: true, previews_enabled: Boolean(options.preview) }),
    database: async (_token, useLedger) => useLedger ? { uuid: ledger, name: target.ledgerName } :
      { uuid: db, name: target.databaseName },
    accessApp: async () => ({
      id: target.app, type: 'self_hosted', aud: target.audience, domain: new URL(target.origin).hostname,
    }),
    accessPolicies: async () => ({ result: [{ decision: 'allow', include: [{ email: { email: target.tester } }] }] }),
    ingress: async () => true,
    privateMealPhotoBucket: async () => options.photoPrivate,
    async query(token, useLedger, command, args = []) {
      if (command.startsWith('SELECT digest, commitment, run_id, sha, state FROM release_claims')) {
        assert.equal(useLedger, true);
        assert.equal(token, fixture + '-read');
        return claims.has(args[0]) ? [claims.get(args[0])] : [];
      }
      const mustUseLedger = ['createLedger', 'claim', 'complete', 'readClaim'].includes(command);
      assert.equal(useLedger, mustUseLedger);
      if (['findIdentity', 'readIdentity', 'readClaim'].includes(command)) assert.equal(token, fixture + '-read');
      else assert.equal(token, fixture + '-migrate');
      operations.push(command);

      const [digest, commitment, run_id, sha] = args;
      const stored = claims.get(digest);
      switch (command) {
        case 'findIdentity': return marker ? [{ name: 'marker' }] : [];
        case 'seedIdentity': marker ??= args[0]; return [];
        case 'readIdentity': return marker ? [{ database_id: marker }] : [];
        case 'claim':
          if (stored || [...claims.values()].some(row => row.state === 'running' ||
            row.commitment === commitment || row.run_id === run_id)) return [];
          claims.set(digest, { digest, commitment, run_id, sha, state: 'running' });
          return [claims.get(digest)];
        case 'complete':
          if (stored?.state !== 'running') return [];
          stored.state = 'completed';
          return [stored];
        case 'readClaim':
          return stored?.run_id === run_id && stored.commitment === commitment && stored.sha === sha ? [stored] : [];
        default: return [];
      }
    },
    async upload(token, artifact, digest) {
      assert.equal(token, fixture + '-deploy');
      assert.equal(artifact.worker, release.worker);
      assert.equal(digest, sha256(Buffer.from(JSON.stringify(artifact))));
      operations.push('upload');
    },
  };
  return { cloud, operations };
}

function helpers(bytes, cloud, migrate = async () => {}) {
  return { readCandidate: async () => bytes, createClient: () => cloud, migrate, clock: () => now };
}

test('only an approved invite profile with a verified invite gateway can use the invite policy', async () => {
  const invited = structuredClone(profile);
  invited.target.inviteHash = '9'.repeat(64);
  invited.target.fingerprint = fingerprintForProfile(invited);
  const artifact = candidate({ targetFingerprint: invited.target.fingerprint });
  const env = environment('migrate', artifact, { RUNNER_PROFILE_B64: Buffer.from(JSON.stringify(invited)).toString('base64url') });
  const invitePolicy = { decision: 'bypass', include: [{ everyone: {} }] };
  const { cloud, operations } = mockCloud();
  cloud.accessPolicies = async () => ({ result: [invitePolicy] });
  cloud.ingress = async mode => { assert.equal(mode, true); return false; };
  await assert.rejects(runRelease('migrate', env, helpers(artifact, cloud)), { message: 'TARGET' });
  assert.deepEqual(operations, []);
  await assert.rejects(runRelease('migrate', environment('migrate', candidate()), helpers(candidate(), cloud)), { message: 'TARGET' });
  cloud.ingress = async mode => mode;
  await runRelease('migrate', env, helpers(artifact, cloud));
  assert.ok(operations.includes('complete'));

  const fetcher = async url => {
    if (url === invited.target.origin + '/') return new Response(null, { status: 403 });
    assert.equal(url, invited.target.origin + '/staging/join');
    return new Response(null, { status: 200, headers: { 'X-Chagok-Staging-Invite': '1' } });
  };
  assert.equal(await cloudflareClient(invited.target, fetcher).ingress(true), true);
  assert.equal(await cloudflareClient(invited.target, fetcher).ingress(), false);
});

test('unprotected ref, retry, absent native environment credential, and mixed roles stop before network', async () => {
  const artifact = candidate();
  const cases = [
    ['migrate', { GITHUB_REF_PROTECTED: 'false' }, 'CONTEXT'],
    ['migrate', { GITHUB_RUN_ATTEMPT: '2' }, 'CONTEXT'],
    ['migrate', { RUNNER_APPROVED_SHA: '0'.repeat(40) }, 'CONTEXT'],
    ['migrate', { RUNNER_DEBUG: '1' }, 'CONTEXT'],
    [null, {}, 'CREDENTIAL'],
    ['migrate', { CF_DEPLOY_TOKEN: fixture + '-deploy' }, 'CREDENTIAL'],
    ['deploy', { CF_MIGRATE_TOKEN: fixture + '-migrate' }, 'CREDENTIAL'],
    ['deploy', { CF_DEPLOY_TOKEN: fixture + '-read' }, 'CREDENTIAL'],
    ['deploy', { FREE_CAPACITY_CONFIRMED: 'false' }, 'REQUEST'],
  ];
  for (const [role, overrides, message] of cases) {
    await assert.rejects(runRelease(role ?? 'migrate', environment(role, artifact, overrides), {
      readCandidate: async () => assert.fail('Unexpected private request'),
    }), { message });
  }
});

test('wrong provenance SHA, changed digest, manifest mismatch, stale artifact and bad paths fail before Cloudflare', async () => {
  const scenarios = [
    [candidate({ sourceSha: '8'.repeat(40) }), {}, 'APPROVAL'],
    [candidate({ runnerSha: '8'.repeat(40) }), {}, 'APPROVAL'],
    [candidate({ targetFingerprint: '8'.repeat(64) }), {}, 'APPROVAL'],
    [candidate({ releaseSha256: '8'.repeat(64) }), {}, 'RELEASE'],
    [candidate(), { CANDIDATE_COMMITMENT: '8'.repeat(64) }, 'APPROVAL'],
    [candidate({ expiresAt: '2030-01-01T11:59:59.000Z' }), {}, 'EXPIRED'],
    [candidate({ expiresAt: '2030-01-03T00:00:00.000Z' }), {}, 'EXPIRED'],
    [candidate({}, { ...release, migrations: [{ name: '../fixture.sql', sql: fixture }] }), {}, 'RELEASE'],
  ];
  for (const [bytes, overrides, message] of scenarios) {
    await assert.rejects(runRelease('migrate', environment('migrate', bytes, overrides), {
      readCandidate: async () => bytes, createClient: () => assert.fail('Unexpected Cloudflare request'), clock: () => now,
    }), { message });
  }
});

test('a denied target or a different privileged token identity cannot reach a write', async () => {
  const artifact = candidate();
  const { cloud, operations } = mockCloud({ preview: true });
  await assert.rejects(runRelease('migrate', environment('migrate', artifact), helpers(artifact, cloud)), { message: 'TARGET' });
  const bad = structuredClone(profile);
  bad.target.approvedAccount = bad.blocked.account;
  bad.target.account = bad.blocked.account;
  await assert.rejects(runRelease('migrate', environment('migrate', artifact, {
    RUNNER_PROFILE_B64: Buffer.from(JSON.stringify(bad)).toString('base64url'),
  }), { readCandidate: async () => assert.fail('Unexpected private request') }), { message: 'PROFILE' });
  const changed = structuredClone(profile);
  changed.control.readClaim = 'different';
  await assert.rejects(runRelease('migrate', environment('migrate', artifact, {
    RUNNER_PROFILE_B64: Buffer.from(JSON.stringify(changed)).toString('base64url'),
  }), { readCandidate: async () => assert.fail('Unexpected private request') }), { message: 'PROFILE' });
  cloud.verifyToken = async () => ({ id: 'one-token', status: 'active' });
  await assert.rejects(runRelease('migrate', environment('migrate', artifact), helpers(artifact, cloud)), { message: 'CREDENTIAL' });
  assert.deepEqual(operations, []);
});

test('one concurrent migration claims the release, exact completed run can upload, replays and other runs stop', async () => {
  const artifact = candidate();
  const { cloud, operations } = mockCloud();
  let invoked = 0;
  const migrated = async ({ target, migrations, token }) => {
    assert.equal(target.database, db);
    assert.deepEqual(migrations, release.migrations);
    assert.equal(token, fixture + '-migrate');
    invoked++;
  };
  const dep = helpers(artifact, cloud, migrated);
  await assert.rejects(runRelease('deploy', environment('deploy', artifact), dep), { message: 'STATE' });
  const attempts = await Promise.allSettled([1, 2].map(() => runRelease('migrate', environment('migrate', artifact), dep)));
  assert.equal(attempts.filter(result => result.status === 'fulfilled').length, 1);
  assert.equal(attempts.find(result => result.status === 'rejected').reason.message, 'REUSE');
  assert.equal(invoked, 1);

  const shifted = candidate({ nonce: '0'.repeat(64) });
  await assert.rejects(runRelease('migrate', environment('migrate', shifted, { GITHUB_RUN_ID: '9877' }),
    helpers(shifted, cloud, migrated)), { message: 'REUSE' });
  await assert.rejects(runRelease('deploy', environment('deploy', artifact, { GITHUB_RUN_ID: '9877' }), dep), { message: 'STATE' });
  await assert.rejects(runRelease('deploy', environment('deploy', artifact, { GITHUB_RUN_ATTEMPT: '2' }), dep), { message: 'CONTEXT' });
  await runRelease('deploy', environment('deploy', artifact), dep);
  assert.equal(operations.filter(name => name === 'upload').length, 1);
});

test('a failed migration leaves its candidate reserved and cannot authorize upload', async () => {
  const artifact = candidate();
  const { cloud, operations } = mockCloud();
  const dep = helpers(artifact, cloud, async () => { throw Error(fixture); });
  await assert.rejects(runRelease('migrate', environment('migrate', artifact), dep));
  await assert.rejects(runRelease('migrate', environment('migrate', artifact), dep), { message: 'REUSE' });
  const fresh = candidate({}, { ...release, worker: release.worker + '\n' });
  await assert.rejects(runRelease('migrate', environment('migrate', fresh, { GITHUB_RUN_ID: '9877' }),
    helpers(fresh, cloud)), { message: 'REUSE' });
  await assert.rejects(runRelease('deploy', environment('deploy', artifact), dep), { message: 'STATE' });
  assert.ok(!operations.includes('upload') && !operations.includes('complete'));
});

function zip(entries) {
  const python = [
    'import io, json, sys, zipfile',
    'output = io.BytesIO()',
    'with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as bundle:',
    '    for name, content in json.load(sys.stdin):',
    '        bundle.writestr(name, content)',
    'sys.stdout.buffer.write(output.getvalue())',
  ].join('\n');
  const result = spawnSync('/usr/bin/python3', ['-I', '-c', python], { input: JSON.stringify(entries) });
  assert.equal(result.status, 0);
  return result.stdout;
}

const archiveEntries = artifact => [
  ['manifest.json', artifact.manifestBytes.toString()],
  ['staging-release.json', artifact.releaseBytes.toString()],
];

test('ZIP accepts exactly two regular files and rejects duplicates, paths, unexpected files and size overflows', () => {
  const artifact = candidate();
  assert.deepEqual(extractArchive(zip(archiveEntries(artifact))), {
    manifestBytes: artifact.manifestBytes, releaseBytes: artifact.releaseBytes,
  });
  for (const entries of [
    [['manifest.json', '{}'], ['manifest.json', '{}']],
    [['../manifest.json', '{}'], ['staging-release.json', '{}']],
    [...archiveEntries(artifact), ['other', fixture]],
    [['manifest.json', 'x'.repeat(4097)], ['staging-release.json', '{}']],
  ]) assert.throws(() => extractArchive(zip(entries)), { message: 'ARCHIVE' });
});

test('private run and archive provenance are checked before downloading, and bearer never reaches the blob', async () => {
  const artifact = candidate();
  const archive = zip(archiveEntries(artifact));
  const blob = 'https://example.blob.core.windows.net/sample?signature=' + fixture;
  const link = { id: 103, repository_id: 101, head_repository_id: 101, head_branch: 'review/staging', head_sha: sha };
  const metadata = {
    id: 104, name: 'staging-release', expired: false, size_in_bytes: archive.length,
    digest: 'sha256:' + sha256(archive), workflow_run: link,
  };
  let attempts = 0;
  function fetchFor(overrides = {}, location = blob, bytes = archive, runOverrides = {}) {
    return async (url, options) => {
      if (String(url) === blob) {
        attempts++;
        assert.equal(options.headers, undefined);
        assert.equal(options.redirect, 'error');
        return new Response(bytes);
      }
      assert.ok(String(url).startsWith('https://api.github.com/'));
      assert.equal(options.headers.Authorization, 'Bearer ' + fixture + '-actions');
      if (String(url).endsWith('example-project')) return Response.json({ id: 101, private: true });
      if (String(url).endsWith('/runs/103')) return Response.json({
        id: 103, workflow_id: 102, repository: { id: 101 }, head_repository: { id: 101 },
        event: 'push', head_branch: link.head_branch, head_sha: sha,
        status: 'completed', conclusion: 'success', run_attempt: 1, ...runOverrides,
      });
      if (String(url).endsWith('/artifacts/104')) return Response.json({ ...metadata, ...overrides });
      assert.equal(options.redirect, 'manual');
      return new Response(null, { status: 302, headers: { location } });
    };
  }

  const read = (fetcher, automatic = false) =>
    readPrivateCandidate(profile.source, request, fixture + '-actions', { fetcher, automatic });
  assert.deepEqual(await read(fetchFor()), artifact);
  await assert.rejects(read(fetchFor(), true), { message: 'SOURCE' });
  for (const overrides of [{ expired: true }, { workflow_run: { ...link, head_sha: 'a'.repeat(40) } }, { digest: null }]) {
    await assert.rejects(read(fetchFor(overrides)), { message: 'SOURCE' });
  }
  await assert.rejects(read(fetchFor({}, blob, archive, {
    workflow_id: 999,
  })), { message: 'SOURCE' });
  await assert.rejects(read(
    fetchFor({}, 'https://outside.example.test/' + fixture)), { message: 'DOWNLOAD' });
  assert.equal(attempts, 1);
  await assert.rejects(read(
    fetchFor({}, blob, Buffer.from(fixture))), { message: 'DOWNLOAD' });
  assert.equal(attempts, 2);
  assert.deepEqual(await read(fetchFor({ name: 'staging-release-automatic' }), true), artifact);
});

test('Worker bytes are sent only as data and application binding excludes the ledger', async () => {
  const client = cloudflareClient(profile.target, async (url, options) => {
    assert.ok(url.startsWith('https://api.cloudflare.com/'));
    assert.equal(options.method, 'PUT');
    assert.equal(options.redirect, 'error');
    const metadata = JSON.parse(await options.body.get('metadata').text());
    assert.deepEqual(metadata.bindings.filter(binding => binding.type === 'd1'), [{ type: 'd1', name: 'DB', database_id: db }]);
    assert.ok(!JSON.stringify(metadata).includes(ledger));
    assert.equal(await options.body.get('release.mjs').text(), release.worker);
    return Response.json({ success: true, result: {} });
  });
  await client.upload(fixture + '-deploy', release, 'a'.repeat(64));
});

test('public CLI omits unexpected errors, malformed inputs, HTTP bodies and summary data', t => {
  const directory = mkdtempSync(join(tmpdir(), 'runner-cli-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const artifact = candidate();
  const eventPath = join(directory, 'event.json');
  const failure = 'data:text/javascript,' + encodeURIComponent('globalThis.fetch = async () => new Response("' + fixture + '", {status: 403});');
  const unexpected = 'data:text/javascript,' + encodeURIComponent('globalThis.fetch = async () => { throw Error("' + fixture + '"); };');
  const summary = join(directory, 'summary');
  const event = {
    inputs: { source_run_id: request.runId, artifact_id: request.artifactId,
      candidate_commitment: reviewCommitment(request, artifact.manifestBytes), free_capacity_confirmed: true },
  };
  writeFileSync(eventPath, JSON.stringify(event));
  for (const shim of [failure, unexpected]) {
    const result = spawnSync(process.execPath, ['--import', shim, 'src/cli.mjs', 'migrate'], {
      env: { ...environment('migrate', artifact), GITHUB_EVENT_PATH: eventPath, GITHUB_STEP_SUMMARY: summary },
      encoding: 'utf8',
    });
    assert.equal(result.status, 1);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, 'STAGING_SOURCE: The private build or artifact provenance did not pass.\n');
  }
  event.inputs.candidate_commitment = fixture;
  writeFileSync(eventPath, JSON.stringify(event));
  const rejected = spawnSync(process.execPath, ['src/cli.mjs', 'request'], {
    env: { GITHUB_EVENT_PATH: eventPath, GITHUB_STEP_SUMMARY: summary }, encoding: 'utf8',
  });
  assert.equal(rejected.status, 1);
  assert.ok(!rejected.stdout.includes(fixture) && !rejected.stderr.includes(fixture));
  assert.throws(() => readFileSync(summary), { code: 'ENOENT' });
});

test('Wrangler subprocess output, failure diagnostics, credentials and temporary files stay contained', t => {
  const directory = mkdtempSync(join(tmpdir(), 'runner-child-test-'));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const fake = join(directory, 'migration.mjs');
  writeFileSync(fake, [
    'import { readFileSync, writeFileSync } from "node:fs";',
    'const content = readFileSync("migrations/0000_fixture.sql", "utf8");',
    'if (process.env.CF_DEPLOY_TOKEN || process.env.ARTIFACT_READ_TOKEN || process.env.CF_READ_TOKEN) process.exit(77);',
    'if (process.env.CLOUDFLARE_API_TOKEN !== content) process.exit(78);',
    'writeFileSync(new URL("./child-entered", import.meta.url), "role-isolated");',
    'console.log(content); console.error(content);',
    'writeFileSync(process.env.WRANGLER_LOG_PATH, content);',
    'process.exit(5);',
  ].join('\n'));

  const invoke = [
    'import { applyMigrations } from "./src/wrangler.mjs";',
    'try { applyMigrations({cli:process.argv[1],target:JSON.parse(process.argv[2]),migrations:JSON.parse(process.argv[3]),token:process.env.FIXTURE}); }',
    'catch (e) { if(e.message === "MIGRATION") console.log("MIGRATION"); else process.exit(42); }',
  ].join('\n');
  const result = spawnSync(process.execPath, ['--input-type=module', '-e', invoke, fake,
    JSON.stringify(profile.target), JSON.stringify(release.migrations)], {
    env: { FIXTURE: fixture, TMPDIR: directory, ARTIFACT_READ_TOKEN: fixture, CF_DEPLOY_TOKEN: fixture, CF_READ_TOKEN: fixture },
    encoding: 'utf8',
  });
  assert.equal(result.status, 0);
  assert.equal(result.stderr, '');
  assert.equal(result.stdout, 'MIGRATION\n');
  assert.equal(readFileSync(join(directory, 'child-entered'), 'utf8'), 'role-isolated');
  assert.deepEqual(readdirSync(directory).sort(), ['child-entered', 'migration.mjs']);
});

const automaticEnv = (role, artifact, overrides = {}) => environment(role, artifact, {
  GITHUB_EVENT_NAME:'schedule', RUNNER_AUTO_DEPLOY:'true', CF_USAGE_TOKEN:fixture+'-usage', ...overrides,
});
const latest = {
  id:Number(request.runId), workflow_id:Number(profile.source.workflowId),
  repository:{id:Number(profile.source.repositoryId)}, actor:{login:'example-owner'},
  head_sha:sha, event:'push', head_branch:profile.source.branch, status:'completed', conclusion:'success',
  run_attempt:1, created_at:'2030-01-01T11:00:00.000Z',
};

test('automatic selection skips unfinished, non-owner and deployed candidates', async () => {
  const bytes = candidate();
  let candidateReads = 0;
  let capacityChecks = 0;
  const fake = {
    find:async()=>latest,
    artifact:async()=>({id:Number(request.artifactId)}),
    read:async()=>{candidateReads++;return bytes;},
    cloud:()=>({activeRelease:async()=>({'workers/tag':'a'.repeat(40)})}),
    checkUsage:async()=>{capacityChecks++;},
    clock:()=>now,
  };
  await assert.rejects(selectAutomaticRelease(automaticEnv(null,bytes,{RUNNER_AUTO_DEPLOY:'false'}),fake),{message:'CONTEXT'});
  assert.equal(await selectAutomaticRelease(automaticEnv(null,bytes),{
    ...fake,find:async()=>({...latest,actor:{login:'different-user'}}),
  }),null);
  assert.equal(await selectAutomaticRelease(automaticEnv(null,bytes),{
    ...fake,find:async()=>({...latest,status:'in_progress'}),
  }),null);
  assert.equal(candidateReads,0);
  const approved = await selectAutomaticRelease(automaticEnv(null,bytes),fake);
  assert.deepEqual(approved,{...request,commitment:reviewCommitment(request,bytes.manifestBytes)});
  assert.equal(capacityChecks,1);
  const active = {'workers/tag':sha,'workers/message':'SHA-256 '+sha256(bytes.releaseBytes)};
  assert.equal(await selectAutomaticRelease(automaticEnv(null,bytes),{
    ...fake,cloud:()=>({activeRelease:async()=>active}),
  }),null);
  assert.equal(capacityChecks,1);
  await assert.rejects(selectAutomaticRelease(automaticEnv(null,bytes),{
    ...fake,checkUsage:async()=>{throw Error('CAPACITY');}
  }),{message:'CAPACITY'});
});

test('automatic deploy resumes only the exact completed migration and rechecks the latest build', async () => {
  const bytes = candidate();
  const {cloud,operations} = mockCloud();
  let migrations = 0;
  const dependencies = {...helpers(bytes,cloud,async()=>{migrations++;}),latestBuild:async()=>latest};
  await runRelease('migrate',automaticEnv('migrate',bytes),dependencies);
  await runRelease('migrate',automaticEnv('migrate',bytes,{GITHUB_RUN_ID:'9877'}),dependencies);
  assert.equal(migrations,1);
  await assert.rejects(runRelease('deploy',automaticEnv('deploy',bytes,{GITHUB_RUN_ID:'9877'}),{
    ...dependencies,latestBuild:async()=>({...latest,id:999}),
  }),{message:'SOURCE'});
  assert.ok(!operations.includes('upload'));
  await runRelease('deploy',automaticEnv('deploy',bytes,{GITHUB_RUN_ID:'9877'}),dependencies);
  assert.equal(operations.filter(item=>item==='upload').length,1);
});

test('automatic capacity check requires a verified Free subscription and available quotas', async () => {
  const paid = {state:'Paid',price:5,rate_plan:{id:'workers_paid'}};
  const free = {state:'Provisioned',price:0,rate_plan:{id:'teams_free'}};
  const call = (plan, requests) => verifyFreeStaging(profile.target,fixture+'-usage',{now,fetcher:async(url,options)=>{
    assert.ok(url.startsWith('https://api.cloudflare.com/client/v4/'));
    assert.equal(options.redirect,'error');
    return Response.json(options.body ? {data:{viewer:{accounts:[{
      workersInvocationsAdaptive:[{sum:{requests}}],
      d1AnalyticsAdaptiveGroups:[{sum:{rowsRead:30,rowsWritten:7}}],
    }]}}} : {success:true,result:[plan],result_info:{total_count:1}});
  }});
  await call(free,1);
  await assert.rejects(call(paid,1),{message:'CAPACITY'});
  await assert.rejects(call(free,100000),{message:'CAPACITY'});
});

test('optional meal photo binding is fingerprinted and requires a private bucket', async () => {
  const bucketName=profile.target.worker+'-meal-photos';
  const configured=structuredClone(profile);
  configured.target.mealPhotoBucket=bucketName;
  configured.target.fingerprint=fingerprintForProfile(configured);
  const bytes=candidate({targetFingerprint:configured.target.fingerprint});
  const encoded=value=>Buffer.from(JSON.stringify(value)).toString('base64url');
  const env=environment('migrate',bytes,{RUNNER_PROFILE_B64:encoded(configured)});
  assert.equal(profileFrom(env).target.mealPhotoBucket,bucketName);
  const other=structuredClone(configured);
  other.target.mealPhotoBucket='another-target-meal-photos';
  other.target.fingerprint=fingerprintForProfile(other);
  assert.throws(()=>profileFrom({...env,RUNNER_PROFILE_B64:encoded(other)}),/PROFILE/);

  const denied=mockCloud({photoPrivate:false});
  await assert.rejects(runRelease('migrate',env,{
    readCandidate:async()=>bytes,createClient:()=>denied.cloud,
    migrate:async()=>assert.fail('migration started with a public bucket'), clock:()=>now,
  }),/TARGET/);
  assert.deepEqual(denied.operations,[]);

  const paths=[];
  const cloud=cloudflareClient(configured.target,async (url,options)=>{
    const path=new URL(url).pathname;
    paths.push(path);
    let result={name:bucketName,storage_class:'Standard'};
    if(path.endsWith('/managed'))result={enabled:false};
    if(path.endsWith('/custom'))result={domains:[]};
    if(options.method==='PUT'){
      const metadata=JSON.parse(await options.body.get('metadata').text());
      assert.deepEqual(metadata.bindings.filter(binding=>binding.type==='r2_bucket'),
        [{type:'r2_bucket',name:'MEAL_PHOTOS',bucket_name:bucketName}]);
    }
    return Response.json({success:true,result});
  });
  assert.equal(await cloud.privateMealPhotoBucket(fixture),true);
  assert.equal(paths.length,3);
  assert.ok(paths.every(path=>path.startsWith('/client/v4/accounts/'+profile.target.account+'/r2/buckets/'+bucketName)));
  await cloud.upload(fixture,release,'f'.repeat(64));
});

test('R2 capacity uses the active billing period and checks both request classes and storage', async () => {
  const r2 = {state:'Paid',price:0,rate_plan:{id:'r2_paid'},
    current_period_start:'2029-12-15T00:00:00Z',current_period_end:'2030-01-15T00:00:00Z'};
  const rows=(actionType,requests)=>({dimensions:{actionType},sum:{requests}});
  const usage=({operations=[],bytes=200,storageClass='Standard',subscription=r2,error=false}={})=>
    verifyFreeStaging(profile.target,fixture+'-usage',{now,fetcher:async(_url,options)=>{
      if(!options.body)return Response.json({success:true,result:[subscription],result_info:{total_count:1}});
      const {query}=JSON.parse(options.body);
      if(query.includes('r2OperationsAdaptiveGroups')){
        assert.ok(query.includes('2029-12-15T00:00:00.000Z'));
        if(error)return Response.json({errors:[{message:'not available'}]});
        return Response.json({data:{viewer:{accounts:[{
          r2OperationsAdaptiveGroups:operations,
          r2StorageAdaptiveGroups:[{dimensions:{storageClass},max:{payloadSize:bytes,metadataSize:0}}],
        }]}}});
      }
      return Response.json({data:{viewer:{accounts:[{
        workersInvocationsAdaptive:[],d1AnalyticsAdaptiveGroups:[],
      }]}}});
    }});
  await usage({operations:[rows('PutObject',10),rows('GetObject',2_000_000),rows('DeleteObject',12_000_000)]});
  await assert.rejects(usage({operations:[rows('PutObject',1_000_000)]}),/CAPACITY/);
  await assert.rejects(usage({operations:[rows('GetObject',10_000_000)]}),/CAPACITY/);
  await assert.rejects(usage({operations:[rows('UnknownOperation',1_000_000)]}),/CAPACITY/);
  await assert.rejects(usage({bytes:10_000_000_000}),/CAPACITY/);
  await assert.rejects(usage({storageClass:'InfrequentAccess'}),/CAPACITY/);
  await assert.rejects(usage({error:true}),/CAPACITY/);
  await assert.rejects(usage({subscription:{...r2,current_period_end:'2029-12-31T00:00:00Z'}}),/CAPACITY/);
});
