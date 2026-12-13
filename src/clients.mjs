import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, readJson, requireThat, sha256, Stop } from './security.mjs';

const archiveLimit = 10 * 1024 * 1024;
const jsonLimit = 1024 * 1024;
const pythonScript = fileURLToPath(new URL('./read_archive.py', import.meta.url));

async function readBounded(response, max, code) {
  const reader = response.body?.getReader();
  requireThat(reader, code);
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      requireThat(size <= max, code);
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  return Buffer.concat(chunks, size);
}

function fetchOptions() {
  return { redirect: 'error', signal: AbortSignal.timeout(20000) };
}

function isApiId(apiValue, expected) {
  return Number.isSafeInteger(apiValue) && String(apiValue) === expected;
}

function approvedBlobUrl(location) {
  try {
    const url = new URL(location);
    if (url.protocol === 'https:' && !url.username && !url.password && !url.port &&
      (/^[a-z0-9-]+\.blob\.core\.windows\.net$/.test(url.hostname) ||
       /^[a-z0-9-]+\.actions\.githubusercontent\.com$/.test(url.hostname) ||
       /^github-[a-z0-9-]+\.s3\.amazonaws\.com$/.test(url.hostname))) return url;
  } catch {
    // The caller publishes a fixed status code.
  }
  throw new Stop('DOWNLOAD');
}

export function extractArchive(zip) {
  try {
    const buffer = execFileSync('/usr/bin/python3', ['-I', pythonScript], {
      input: zip,
      env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' },
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: 15000,
      maxBuffer: MAX_ARTIFACT_BYTES + MAX_MANIFEST_BYTES + 8,
    });
    const size = buffer.readUInt32BE(0);
    const releaseOffset = 4 + size;
    const releaseSize = buffer.readUInt32BE(releaseOffset);
    requireThat(size <= MAX_MANIFEST_BYTES && releaseSize <= MAX_ARTIFACT_BYTES &&
      buffer.length === releaseOffset + 4 + releaseSize, 'ARCHIVE');
    return { manifestBytes: buffer.subarray(4, releaseOffset), releaseBytes: buffer.subarray(releaseOffset + 4) };
  } catch {
    throw new Stop('ARCHIVE');
  }
}

function githubApi(source, token, fetcher) {
  const repo = 'https://api.github.com/repos/' + source.repository;
  const headers = {
    Authorization: 'Bearer ' + token,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
  };
  const api = async path => {
    try {
      const response = await fetcher(repo + path, { ...fetchOptions(), headers });
      requireThat(response.ok, 'SOURCE');
      return readJson(await readBounded(response, jsonLimit, 'SOURCE'), 'SOURCE');
    } catch {
      throw new Stop('SOURCE');
    }
  };
  return { repo, headers, api };
}

export async function latestPrivateBuild(source, token, fetcher = fetch) {
  const { api } = githubApi(source, token, fetcher);
  const query = new URLSearchParams({branch: source.branch, event: 'push', per_page: '1'});
  const payload = await api('/actions/workflows/' + source.workflowId + '/runs?' + query);
  requireThat(Array.isArray(payload.workflow_runs), 'SOURCE');
  return payload.workflow_runs[0] ?? null;
}

const automaticArtifact = 'staging-release-automatic';
const manualArtifact = 'staging-release';

export async function artifactForBuild(source, runId, token, fetcher = fetch) {
  const { api } = githubApi(source, token, fetcher);
  const payload = await api('/actions/runs/' + runId + '/artifacts?name=' + automaticArtifact + '&per_page=2');
  requireThat(Array.isArray(payload.artifacts), 'SOURCE');
  const artifacts = payload.artifacts.filter(item => item.name === automaticArtifact && item.expired === false);
  requireThat(artifacts.length <= 1, 'SOURCE');
  return artifacts[0] ?? null;
}

export async function readPrivateCandidate(source, request, token, { automatic = false, fetcher = fetch } = {}) {
  const { repo, headers, api } = githubApi(source, token, fetcher);
  const artifactUrl = repo + '/actions/artifacts/' + request.artifactId;
  const [repoInfo, run, artifact] = await Promise.all([
    api(''),
    api('/actions/runs/' + request.runId),
    api('/actions/artifacts/' + request.artifactId),
  ]);
  requireThat(repoInfo?.private === true && isApiId(repoInfo.id, source.repositoryId) &&
    isApiId(run?.id, request.runId) && isApiId(run.workflow_id, source.workflowId) &&
    isApiId(run.repository?.id, source.repositoryId) && isApiId(run.head_repository?.id, source.repositoryId) &&
    run.event === 'push' && run.head_branch === source.branch && run.status === 'completed' &&
    run.conclusion === 'success' && run.run_attempt === 1 && typeof run.head_sha === 'string' &&
    /^[a-f0-9]{40}$/.test(run.head_sha) && isApiId(artifact?.id, request.artifactId) &&
    (artifact.name === automaticArtifact || (!automatic && artifact.name === manualArtifact)) &&
    artifact.expired === false &&
    isApiId(artifact.workflow_run?.id, request.runId) &&
    isApiId(artifact.workflow_run?.repository_id, source.repositoryId) &&
    isApiId(artifact.workflow_run?.head_repository_id, source.repositoryId) &&
    artifact.workflow_run?.head_branch === source.branch && artifact.workflow_run.head_sha === run.head_sha &&
    Number.isSafeInteger(artifact.size_in_bytes) && artifact.size_in_bytes > 0 &&
    artifact.size_in_bytes <= archiveLimit && typeof artifact.digest === 'string' &&
    /^sha256:[a-f0-9]{64}$/.test(artifact.digest), 'SOURCE');

  let zip;
  try {
    const redirect = await fetcher(artifactUrl + '/zip', { ...fetchOptions(), headers, redirect: 'manual' });
    requireThat(redirect.status === 302, 'DOWNLOAD');
    const url = approvedBlobUrl(redirect.headers.get('location'));
    if (redirect.body) await redirect.body.cancel();
    const response = await fetcher(url, fetchOptions());
    requireThat(response.status === 200, 'DOWNLOAD');
    zip = await readBounded(response, archiveLimit, 'DOWNLOAD');
    requireThat('sha256:' + sha256(zip) === artifact.digest, 'DOWNLOAD');
  } catch {
    throw new Stop('DOWNLOAD');
  }
  return { ...extractArchive(zip), sourceSha: run.head_sha };
}

export function cloudflareClient(target, fetcher = fetch) {
  const base = '/client/v4/accounts/' + target.account;
  const worker = '/workers/scripts/' + target.worker;
  const application = '/access/apps/' + target.app;
  const database = id => '/d1/database/' + id;

  async function api(path, token, method = 'GET', body) {
    try {
      const headers = { Authorization: 'Bearer ' + token };
      if (body && !(body instanceof FormData)) {
        headers['Content-Type'] = 'application/json';
        body = JSON.stringify(body);
      }
      const response = await fetcher('https://api.cloudflare.com' + base + path, {
        ...fetchOptions(), method, headers, body,
      });
      requireThat(response.ok, 'CLOUDFLARE');
      const payload = readJson(await readBounded(response, jsonLimit, 'CLOUDFLARE'), 'CLOUDFLARE');
      requireThat(payload?.success === true, 'CLOUDFLARE');
      return payload;
    } catch {
      throw new Stop('CLOUDFLARE');
    }
  }

  return {
    verifyToken: async token => (await api('/tokens/verify', token)).result,
    subdomain: async token => (await api(worker + '/subdomain', token)).result,
    database: async (token, ledger) => (await api(database(ledger ? target.ledger : target.database), token)).result,
    async privateMealPhotoBucket(token) {
      const path = '/r2/buckets/' + encodeURIComponent(target.mealPhotoBucket);
      const [bucket, managed, custom] = await Promise.all([
        api(path, token), api(path + '/domains/managed', token), api(path + '/domains/custom', token),
      ]);
      return bucket.result?.name === target.mealPhotoBucket && bucket.result?.storage_class === 'Standard' &&
        managed.result?.enabled === false && Array.isArray(custom.result?.domains) && custom.result.domains.length === 0;
    },
    accessApp: async token => (await api(application, token)).result,
    accessPolicies: token => api(application + '/policies?per_page=50', token),
    async activeRelease(token) {
      const {result} = await api(worker + '/deployments', token);
      const deployments = result?.deployments ?? result;
      requireThat(Array.isArray(deployments) && deployments.length > 0, 'TARGET');
      const versions = deployments[0].versions;
      requireThat(Array.isArray(versions) && versions.length === 1 && versions[0].percentage === 100 &&
        /^[a-f0-9-]{36}$/.test(versions[0].version_id ?? ''), 'TARGET');
      return (await api(worker + '/versions/' + versions[0].version_id, token)).result?.annotations;
    },
    async ingress(invitePolicy = false) {
      try {
        const response = await fetcher(target.origin + '/', { ...fetchOptions(), redirect: 'manual' });
        const status = response.status;
        const location = new URL(response.headers.get('location') ?? '/', target.origin);
        if (response.body) await response.body.cancel();
        if (invitePolicy) {
          if (!target.inviteHash || status !== 403 || response.headers.has('location')) return false;
          const join = await fetcher(target.origin + '/staging/join', { ...fetchOptions(), redirect: 'manual' });
          if (join.body) await join.body.cancel();
          return join.status === 200 && join.headers.get('X-Chagok-Staging-Invite') === '1';
        }
        return status === 302 && location.origin === target.issuer &&
          location.pathname === '/cdn-cgi/access/login/' + new URL(target.origin).hostname;
      } catch {
        return false;
      }
    },
    async query(token, ledger, sql, params = []) {
      const data = await api(database(ledger ? target.ledger : target.database) + '/query', token, 'POST', { sql, params });
      requireThat(Array.isArray(data.result) && data.result.length === 1 &&
        data.result[0].success === true && Array.isArray(data.result[0].results), 'CLOUDFLARE');
      return data.result[0].results;
    },
    async upload(token, release, digest) {
      const cfg = {
        main_module: 'release.mjs',
        compatibility_date: target.compatibilityDate,
        annotations: { 'workers/tag': release.sha, 'workers/message': 'SHA-256 ' + digest },
        bindings: [{ type: 'd1', name: 'DB', database_id: target.database },
          ...(target.mealPhotoBucket ? [{ type: 'r2_bucket', name: 'MEAL_PHOTOS', bucket_name: target.mealPhotoBucket }] : []),
          ...(target.inviteHash ? [{ type: 'plain_text', name: 'CHAGOK_STAGING_INVITE_HASH', text: target.inviteHash }] : []),
          ...Object.entries(target.runtimeBindings).map(([key, name]) => ({
            type: 'plain_text', name, text: target[key],
          }))],
      };
      const form = new FormData();
      form.append('metadata', new Blob([JSON.stringify(cfg)], { type: 'application/json' }), 'metadata.json');
      form.append('release.mjs', new Blob([release.worker], { type: 'application/javascript+module' }), 'release.mjs');
      await api(worker, token, 'PUT', form);
    },
  };
}
