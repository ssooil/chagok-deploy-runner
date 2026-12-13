import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';

export const MAX_ARTIFACT_BYTES = 8 * 1024 * 1024;
export const MAX_MANIFEST_BYTES = 4096;
const TIME_LIMIT = 24 * 60 * 60 * 1000;
const id = /^[1-9]\d{0,15}$/;
const sha = /^[a-f0-9]{40}$/;
const digest = /^[a-f0-9]{64}$/;
const accountId = /^[a-f0-9]{32}$/;
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const resourceName = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const token = /^[!-~]{20,512}$/;
const email = /^[^\s,@]+@[^\s,@]+\.[^\s,@]+$/;
const repository = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*\/[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;
const branch = /^[a-zA-Z0-9][a-zA-Z0-9/_-]{0,79}$/;

export const messages = Object.freeze({
  CONTEXT: 'The trusted workflow context did not pass.',
  REQUEST: 'The request fields did not pass validation.',
  PROFILE: 'The private runner profile did not pass validation.',
  CREDENTIAL: 'The credential set did not match the job role.',
  SOURCE: 'The private build or artifact provenance did not pass.',
  DOWNLOAD: 'The private artifact could not be downloaded safely.',
  ARCHIVE: 'The artifact archive did not pass validation.',
  APPROVAL: 'The candidate did not match the reviewed commitment.',
  EXPIRED: 'The candidate is outside its approved time window.',
  RELEASE: 'The release bytes or structure did not pass validation.',
  CAPACITY: 'Free Staging capacity could not be confirmed.',
  CLOUDFLARE: 'The Cloudflare operation did not confirm success.',
  TARGET: 'The staging environment did not pass its live target checks.',
  REUSE: 'The release or run was already claimed.',
  MIGRATION: 'The migration did not confirm success. Reconcile in the private environment.',
  STATE: 'The migration record did not authorize this deployment.',
  INTERNAL: 'The job stopped without publishing private diagnostics.',
});

export class Stop extends Error {}
export function requireThat(condition, code) {
  if (!condition) throw new Stop(code);
}

export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exactKeys = (value, keys) => object(value) && Object.keys(value).length === keys.length &&
  keys.every(key => Object.hasOwn(value, key));
const matches = (format, value) => typeof value === 'string' && format.test(value);
const distinct = values => new Set(values).size === values.length;

export function readJson(bytes, code) {
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    throw new Stop(code);
  }
}

export function guardContext(env) {
  const ownerDispatch = env.GITHUB_EVENT_NAME === 'workflow_dispatch' &&
    Boolean(env.GITHUB_REPOSITORY_OWNER) && env.GITHUB_ACTOR === env.GITHUB_REPOSITORY_OWNER;
  const allowedEvent = ownerDispatch ||
    (env.GITHUB_EVENT_NAME === 'schedule' && env.RUNNER_AUTO_DEPLOY === 'true');
  requireThat(env.GITHUB_ACTIONS === 'true' && allowedEvent &&
    env.GITHUB_REF === 'refs/heads/runner-release' && env.GITHUB_RUN_ATTEMPT === '1' &&
    env.RUNNER_DEBUG !== '1' && env.ACTIONS_STEP_DEBUG !== 'true' &&
    env.ACTIONS_RUNNER_DEBUG !== 'true' && env.GITHUB_REF_PROTECTED === 'true' &&
    matches(id, env.GITHUB_RUN_ID) && matches(sha, env.GITHUB_WORKFLOW_SHA) &&
    env.RUNNER_APPROVED_SHA === env.GITHUB_WORKFLOW_SHA, 'CONTEXT');
  return { runId: env.GITHUB_RUN_ID, runnerSha: env.GITHUB_WORKFLOW_SHA };
}

export function requestFrom(env) {
  const { SOURCE_RUN_ID: runId, ARTIFACT_ID: artifactId, CANDIDATE_COMMITMENT: commitment } = env;
  requireThat(matches(id, runId) && Number.isSafeInteger(Number(runId)) &&
    matches(id, artifactId) && Number.isSafeInteger(Number(artifactId)) &&
    matches(digest, commitment) && env.FREE_CAPACITY_CONFIRMED === 'true', 'REQUEST');
  return { runId, artifactId, commitment };
}

function decodeProfile(encoded) {
  requireThat(matches(/^[A-Za-z0-9_-]{1,48000}$/, encoded), 'PROFILE');
  return readJson(Buffer.from(encoded, 'base64url'), 'PROFILE');
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!object(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map(key => [key, canonical(value[key])]));
}

export function fingerprintForProfile(profile) {
  const { fingerprint, ...target } = profile.target;
  return sha256('staging-profile-v1\n' + JSON.stringify(canonical({ ...profile, target })));
}

export function profileFrom(env) {
  const profile = decodeProfile(env.RUNNER_PROFILE_B64);
  const { source, target, blocked, control } = profile ?? {};
  requireThat(exactKeys(profile, ['nonce', 'source', 'target', 'blocked', 'control']) &&
    matches(digest, profile.nonce) &&
    exactKeys(source, ['repository', 'repositoryId', 'workflowId', 'branch']) &&
    matches(repository, source.repository) && matches(id, source.repositoryId) &&
    matches(id, source.workflowId) && matches(branch, source.branch), 'PROFILE');

  const photoBucketKeys = target && Object.hasOwn(target, 'mealPhotoBucket') ? ['mealPhotoBucket'] : [];
  const inviteKeys = target && Object.hasOwn(target, 'inviteHash') ? ['inviteHash'] : [];
  requireThat(exactKeys(target, ['fingerprint', 'account', 'approvedAccount', 'database', 'approvedDatabase',
    'ledger', 'approvedLedger', 'worker', 'databaseName', 'ledgerName', 'origin', 'issuer', 'audience',
    'app', 'tester', 'googleClient', 'compatibilityDate', 'runtimeBindings', ...photoBucketKeys, ...inviteKeys]) &&
    (!inviteKeys.length || matches(digest, target.inviteHash)) &&
    (!photoBucketKeys.length || (matches(/^[a-z0-9][a-z0-9-]{2,62}$/, target.mealPhotoBucket)
      && target.mealPhotoBucket === target.worker + '-meal-photos')) &&
    exactKeys(blocked, ['account', 'databases', 'googleClient']) &&
    matches(digest, target.fingerprint) && matches(accountId, target.account) &&
    target.account === target.approvedAccount && matches(accountId, blocked.account) &&
    target.account !== blocked.account && matches(uuid, target.database) && matches(uuid, target.ledger) &&
    target.database === target.approvedDatabase && target.ledger === target.approvedLedger &&
    Array.isArray(blocked.databases) && blocked.databases.length > 0 &&
    blocked.databases.every(value => matches(uuid, value)) &&
    distinct([target.database, target.ledger]) &&
    !blocked.databases.includes(target.database) && !blocked.databases.includes(target.ledger) &&
    [target.worker, target.databaseName, target.ledgerName].every(value => matches(resourceName, value)) &&
    target.databaseName !== target.ledgerName && matches(uuid, target.app) &&
    matches(email, target.tester) && matches(digest, target.audience) &&
    matches(/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/, target.compatibilityDate) &&
    [target.googleClient, blocked.googleClient].every(value =>
      matches(/^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$/, value)) &&
    target.googleClient !== blocked.googleClient, 'PROFILE');

  requireThat(matches(/^https:\/\/[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev$/, target.origin) &&
    new URL(target.origin).hostname.split('.')[0] === target.worker &&
    matches(/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/, target.issuer), 'PROFILE');
  const roles = ['origin', 'issuer', 'audience', 'database', 'googleClient'];
  requireThat(exactKeys(target.runtimeBindings, roles) &&
    Object.values(target.runtimeBindings).every(value => matches(/^[A-Z][A-Z0-9_]{0,63}$/, value)) &&
    distinct(['DB', 'MEAL_PHOTOS', 'CHAGOK_STAGING_INVITE_HASH', ...Object.values(target.runtimeBindings)]), 'PROFILE');

  const statements = ['findIdentity', 'createIdentity', 'seedIdentity', 'readIdentity', 'createLedger', 'claim', 'complete', 'readClaim'];
  requireThat(exactKeys(control, statements) && statements.every(key =>
    typeof control[key] === 'string' && control[key].length > 0 && control[key].length <= 4096), 'PROFILE');
  requireThat(target.fingerprint === fingerprintForProfile(profile), 'PROFILE');
  return profile;
}

export function credentialsFor(role, env) {
  requireThat(role === 'migrate' || role === 'deploy', 'CREDENTIAL');
  const { ARTIFACT_READ_TOKEN: artifacts, CF_READ_TOKEN: read,
    CF_MIGRATE_TOKEN: migrate, CF_DEPLOY_TOKEN: deploy } = env;
  const write = role === 'migrate' ? migrate : deploy;
  requireThat([artifacts, read, write].every(value => matches(token, value)) &&
    distinct([artifacts, read, write]) && !(role === 'migrate' ? deploy : migrate) &&
    !env.CLOUDFLARE_API_TOKEN && !env.CLOUDFLARE_API_KEY && !env.CF_API_TOKEN, 'CREDENTIAL');
  return { artifacts, read, write };
}

export function assertFresh(manifest, now = Date.now()) {
  const issued = Date.parse(manifest.issuedAt);
  const expiry = Date.parse(manifest.expiresAt);
  requireThat(Number.isFinite(issued) && Number.isFinite(expiry) && issued < expiry &&
    expiry - issued <= TIME_LIMIT && now >= issued && now < expiry, 'EXPIRED');
}

export function reviewCommitment({ runId, artifactId }, manifestBytes) {
  const prefix = 'staging-release-v1\n' + runId + '\n' + artifactId + '\n';
  return createHash('sha256').update(prefix).update(manifestBytes).digest('hex');
}

export function verifyCandidate(bytes, request, context, sourceRunSha, fingerprint, now) {
  const { manifestBytes, releaseBytes } = bytes;
  requireThat(reviewCommitment(request, manifestBytes) === request.commitment, 'APPROVAL');

  const manifest = readJson(manifestBytes, 'APPROVAL');
  requireThat(exactKeys(manifest, ['schema', 'sourceSha', 'releaseSha256', 'runnerSha',
    'targetFingerprint', 'nonce', 'issuedAt', 'expiresAt']) && manifest.schema === 1 &&
    matches(sha, manifest.sourceSha) && manifest.sourceSha === sourceRunSha &&
    matches(digest, manifest.releaseSha256) && manifest.runnerSha === context.runnerSha &&
    manifest.targetFingerprint === fingerprint && matches(digest, manifest.nonce) &&
    [manifest.issuedAt, manifest.expiresAt].every(value =>
      matches(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/, value)), 'APPROVAL');
  assertFresh(manifest, now);

  requireThat(releaseBytes.length <= MAX_ARTIFACT_BYTES &&
    sha256(releaseBytes) === manifest.releaseSha256, 'RELEASE');
  const release = readJson(releaseBytes, 'RELEASE');
  requireThat(exactKeys(release, ['schema', 'sha', 'worker', 'migrations']) &&
    release.schema === 1 && release.sha === manifest.sourceSha &&
    typeof release.worker === 'string' && release.worker.trim() &&
    Array.isArray(release.migrations) && release.migrations.length > 0 && release.migrations.length <= 100,
  'RELEASE');

  let previous = '';
  for (const entry of release.migrations) {
    requireThat(exactKeys(entry, ['name', 'sql']) &&
      matches(/^\d{4}_[a-z0-9_]{1,96}\.sql$/, entry.name) && entry.name > previous &&
      typeof entry.sql === 'string' && entry.sql.trim() && !entry.sql.includes('\0'), 'RELEASE');
    previous = entry.name;
  }

  return { release, manifest, claim: [manifest.releaseSha256, request.commitment, context.runId, manifest.sourceSha] };
}
