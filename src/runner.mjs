import { cloudflareClient, latestPrivateBuild, readPrivateCandidate } from './clients.mjs';
import { assertFresh, credentialsFor, guardContext, profileFrom, requestFrom, requireThat, verifyCandidate } from './security.mjs';
import { applyMigrations } from './wrangler.mjs';

async function verifyLiveTarget(cloud, target, credentials) {
  const { read, write } = credentials;
  const [reader, writer, subdomain, appDb, ledgerDb, app, policies, photoBucket] = await Promise.all([
    cloud.verifyToken(read), cloud.verifyToken(write), cloud.subdomain(read), cloud.database(read, false),
    cloud.database(read, true), cloud.accessApp(read), cloud.accessPolicies(read),
    target.mealPhotoBucket ? cloud.privateMealPhotoBucket(read) : true,
  ]);
  requireThat(reader?.status === 'active' && writer?.status === 'active' &&
    typeof reader.id === 'string' && reader.id && typeof writer.id === 'string' && writer.id &&
    reader.id !== writer.id, 'CREDENTIAL');

  const hostname = new URL(target.origin).hostname;
  const domains = [app?.domain, ...(app?.self_hosted_domains ?? [])].filter(Boolean);
  const destinations = app?.destinations ?? [];
  const policy = policies?.result?.[0];
  const inclusion = policy?.include?.[0];
  const allowTester = policy?.decision === 'allow' && inclusion?.email && Object.keys(inclusion.email).length === 1 &&
    typeof inclusion.email.email === 'string' && inclusion.email.email.toLowerCase() === target.tester.toLowerCase();
  const invitePolicy = Boolean(target.inviteHash && policy?.decision === 'bypass' &&
    inclusion?.everyone && Object.keys(inclusion.everyone).length === 0);
  requireThat(subdomain?.enabled === true && subdomain.previews_enabled === false &&
    appDb?.uuid === target.database && appDb.name === target.databaseName &&
    ledgerDb?.uuid === target.ledger && ledgerDb.name === target.ledgerName && photoBucket === true &&
    app?.id === target.app && app.type === 'self_hosted' && app.aud === target.audience &&
    Array.isArray(destinations) && domains.length + destinations.length > 0 &&
    domains.every(domain => domain === hostname) &&
    destinations.every(destination => destination?.type === 'public' && destination.uri === hostname) &&
    Array.isArray(policies?.result) && policies.result.length === 1 &&
    (policies.result_info?.total_count ?? 1) === 1 && (policies.result_info?.total_pages ?? 1) <= 1 &&
    [policy.exclude, policy.require].every(rules => rules == null || (Array.isArray(rules) && rules.length === 0)) &&
    Array.isArray(policy.include) && policy.include.length === 1 &&
    inclusion && Object.keys(inclusion).length === 1 && (allowTester || invitePolicy),
  'TARGET');
  requireThat(await cloud.ingress(invitePolicy) === true, 'TARGET');
}

function matchedClaim(rows, claim, state) {
  const [digest, commitment, runId, sha] = claim;
  return rows.length === 1 && rows[0].digest === digest && rows[0].commitment === commitment &&
    rows[0].run_id === runId && rows[0].sha === sha && rows[0].state === state;
}

export async function runRelease(role, env, {
  readCandidate = readPrivateCandidate,
  latestBuild = latestPrivateBuild,
  createClient = cloudflareClient,
  migrate = applyMigrations,
  clock = Date.now,
} = {}) {
  const context = guardContext(env);
  const automatic = env.GITHUB_EVENT_NAME === 'schedule';
  const request = requestFrom(env);
  const { source, target, control } = profileFrom(env);
  const credentials = credentialsFor(role, env);
  const bytes = await readCandidate(source, request, credentials.artifacts, { automatic });
  const { release, manifest, claim } = verifyCandidate(bytes, request, context, bytes.sourceSha, target.fingerprint, clock());

  const cloud = createClient(target);
  await verifyLiveTarget(cloud, target, credentials);
  const { read, write } = credentials;
  const checkIdentity = async () => {
    const rows = await cloud.query(read, false, control.readIdentity);
    requireThat(rows.length === 1 && rows[0].database_id === target.database, 'STATE');
  };

  async function requireLatest() {
    if (!automatic) return;
    const latest = await latestBuild(source, credentials.artifacts);
    requireThat(String(latest?.id) === request.runId && latest.head_sha === release.sha &&
      latest.status === 'completed' && latest.conclusion === 'success' && latest.run_attempt === 1 &&
      latest.actor?.login?.toLowerCase() === source.repository.split('/')[0].toLowerCase(), 'SOURCE');
  }

  const priorCompleted = async () => {
    const [digest, commitment, , sha] = claim;
    const rows = await cloud.query(read,true,
      'SELECT digest, commitment, run_id, sha, state FROM release_claims WHERE digest=? LIMIT 1', [digest]);
    if (!rows.length) return null;
    const row = rows[0];
    const originalClaim = [digest,commitment,row.run_id,sha];
    requireThat(typeof row.run_id === 'string' && /^[1-9][0-9]{0,15}$/.test(row.run_id) &&
      matchedClaim(rows,originalClaim,'completed'), 'STATE');
    return originalClaim;
  };

  if (role === 'migrate') {
    const marker = await cloud.query(read, false, control.findIdentity);
    if (marker.length) await checkIdentity();
    await requireLatest();
    assertFresh(manifest, clock());
    await cloud.query(write, true, control.createLedger);
    if (automatic && await priorCompleted()) {
      await checkIdentity();
      return;
    }
    assertFresh(manifest, clock());
    const reserved = await cloud.query(write, true, control.claim, claim);
    requireThat(matchedClaim(reserved, claim, 'running'), 'REUSE');
    assertFresh(manifest, clock());
    await migrate({ target, migrations: release.migrations, token: write });
    await cloud.query(write, false, control.createIdentity);
    await cloud.query(write, false, control.seedIdentity, [target.database]);
    await checkIdentity();
    const completed = await cloud.query(write, true, control.complete, claim);
    requireThat(matchedClaim(completed, claim, 'completed'), 'STATE');
    return;
  }

  await checkIdentity();
  const approvedClaim = automatic ? await priorCompleted() : claim;
  requireThat(approvedClaim, 'STATE');
  const completed = await cloud.query(read, true, control.readClaim, approvedClaim);
  requireThat(matchedClaim(completed, approvedClaim, 'completed'), 'STATE');
  await requireLatest();
  assertFresh(manifest, clock());
  await cloud.upload(write, release, manifest.releaseSha256);
}
