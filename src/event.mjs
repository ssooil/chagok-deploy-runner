import { readFileSync } from 'node:fs';
import { readJson, requestFrom, requireThat } from './security.mjs';

export function releaseRequestEnv(env) {
  if (env.GITHUB_EVENT_NAME === 'schedule') {
    return {
      SOURCE_RUN_ID: env.AUTO_SOURCE_RUN_ID,
      ARTIFACT_ID: env.AUTO_ARTIFACT_ID,
      CANDIDATE_COMMITMENT: env.AUTO_CANDIDATE_COMMITMENT,
      FREE_CAPACITY_CONFIRMED: 'true',
    };
  }
  requireThat(typeof env.GITHUB_EVENT_PATH === 'string' && env.GITHUB_EVENT_PATH.startsWith('/'), 'REQUEST');
  const event = readJson(readFileSync(env.GITHUB_EVENT_PATH), 'REQUEST');
  const inputs = event?.inputs ?? {};
  return {
    SOURCE_RUN_ID: inputs.source_run_id,
    ARTIFACT_ID: inputs.artifact_id,
    CANDIDATE_COMMITMENT: inputs.candidate_commitment,
    FREE_CAPACITY_CONFIRMED: String(inputs.free_capacity_confirmed),
  };
}

// Only publish a syntactically valid, public commitment from the dispatch payload.
export function printCommitment(env) {
  const { commitment } = requestFrom(releaseRequestEnv(env));
  process.stdout.write('Candidate commitment ' + commitment + '\n');
}
