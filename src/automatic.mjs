import { appendFileSync } from 'node:fs';
import { artifactForBuild, cloudflareClient, latestPrivateBuild, readPrivateCandidate } from './clients.mjs';
import { guardContext, profileFrom, readJson, requireThat, reviewCommitment, verifyCandidate } from './security.mjs';

const validId = value => Number.isSafeInteger(value) && value > 0;
const validToken = value => typeof value === 'string' && /^[!-~]{20,512}$/.test(value);

export function eligibleBuild(run, source, now) {
  const owner = source.repository.split('/')[0].toLowerCase();
  const created = Date.parse(run?.created_at);
  return run?.status === 'completed' && run.conclusion === 'success' && run.run_attempt === 1 &&
    run.event === 'push' && run.head_branch === source.branch &&
    String(run.workflow_id) === source.workflowId &&
    String(run.repository?.id) === source.repositoryId &&
    run.actor?.login?.toLowerCase() === owner && validId(run.id) &&
    created <= now && now - created < 12 * 3600_000;
}

export async function verifyFreeStaging(target, token, { fetcher = fetch, now = Date.now() } = {}) {
  requireThat(validToken(token), 'CAPACITY');
  const api = async (path, query) => {
    const response = await fetcher('https://api.cloudflare.com/client/v4/' + path, {
      method: query ? 'POST' : 'GET', redirect: 'error', signal: AbortSignal.timeout(12000),
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: query && JSON.stringify({query}),
    });
    requireThat(response.ok, 'CAPACITY');
    return response.json();
  };
  const day = new Date(now).toISOString().slice(0,10);
  const start = day + 'T00:00:00.000Z';
  const end = new Date(now).toISOString();
  const query = dataset => `query { viewer { accounts(filter:{accountTag:"${target.account}"}) { ${dataset} } } }`;
  const [plan, usage] = await Promise.all([
    api('accounts/' + target.account + '/subscriptions'),
    api('graphql', query(`
      workersInvocationsAdaptive(limit:1,filter:{datetime_geq:"${start}",datetime_leq:"${end}"}) { sum { requests } }
      d1AnalyticsAdaptiveGroups(limit:1,filter:{date_geq:"${day}",date_leq:"${day}"}) { sum { rowsRead rowsWritten } }
    `)),
  ]);
  requireThat(plan.success === true && Array.isArray(plan.result) &&
    plan.result_info?.total_count === plan.result.length, 'CAPACITY');
  const active = plan.result.filter(item=>!['Cancelled','Failed','Expired'].includes(item.state));
  requireThat(active.every(item=>['Paid','Provisioned'].includes(item.state) && item.price === 0 &&
    [item.rate_plan?.id,item.rate_plan?.public_name].some(name=>/^(?:workers[ _-]+free|teams_free)$/i.test(name ?? ''))), 'CAPACITY');
  const accounts = usage.data?.viewer?.accounts;
  requireThat(!usage.errors?.length && Array.isArray(accounts) && accounts.length === 1, 'CAPACITY');
  const [account] = accounts;
  const below = (groups, field, limit) => Array.isArray(groups) && groups.length < 2 &&
    (!groups.length || (Number.isFinite(groups[0]?.sum?.[field]) && groups[0].sum[field] >= 0 && groups[0].sum[field] < limit));
  requireThat(below(account.workersInvocationsAdaptive,'requests',100000) &&
    below(account.d1AnalyticsAdaptiveGroups,'rowsRead',5000000) &&
    below(account.d1AnalyticsAdaptiveGroups,'rowsWritten',100000), 'CAPACITY');
}

export async function selectAutomaticRelease(env, {
  find = latestPrivateBuild, artifact = artifactForBuild, read = readPrivateCandidate,
  cloud = cloudflareClient, checkUsage = verifyFreeStaging, clock = Date.now,
} = {}) {
  const context = guardContext(env);
  requireThat(env.GITHUB_EVENT_NAME === 'schedule' && validToken(env.ARTIFACT_READ_TOKEN) &&
    validToken(env.CF_READ_TOKEN), 'CONTEXT');
  const {source,target} = profileFrom(env);
  const run = await find(source,env.ARTIFACT_READ_TOKEN);
  if (!eligibleBuild(run,source,clock())) return null;
  const archive = await artifact(source,String(run.id),env.ARTIFACT_READ_TOKEN);
  if (!archive || !validId(archive.id)) return null;
  const request = {runId:String(run.id),artifactId:String(archive.id)};
  const bytes = await read(source,request,env.ARTIFACT_READ_TOKEN,{automatic:true});
  const manifest = readJson(bytes.manifestBytes,'APPROVAL');
  if (manifest.runnerSha !== context.runnerSha) return null;
  request.commitment = reviewCommitment(request,bytes.manifestBytes);
  const approved = verifyCandidate(bytes,request,context,bytes.sourceSha,target.fingerprint,clock());
  const active = await cloud(target).activeRelease(env.CF_READ_TOKEN);
  if (active?.['workers/tag'] === approved.release.sha &&
    active?.['workers/message'] === 'SHA-256 ' + approved.manifest.releaseSha256) return null;
  await checkUsage(target,env.CF_USAGE_TOKEN,{now:clock()});
  return request;
}

export function writeAutomaticOutputs(env, request) {
  requireThat(typeof env.GITHUB_OUTPUT === 'string' && env.GITHUB_OUTPUT.startsWith('/'), 'CONTEXT');
  if (!request) {
    appendFileSync(env.GITHUB_OUTPUT,'ready=false\n');
    return;
  }
  appendFileSync(env.GITHUB_OUTPUT,
    `ready=true\nsource_run_id=${request.runId}\nartifact_id=${request.artifactId}\ncandidate_commitment=${request.commitment}\n`);
}
