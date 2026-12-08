import { messages, Stop } from './security.mjs';
import { runRelease } from './runner.mjs';
import { printCommitment, releaseRequestEnv } from './event.mjs';

try {
  const role = process.argv[2];
  if (role === 'request') {
    printCommitment(process.env);
  } else {
    await runRelease(role, { ...process.env, ...releaseRequestEnv(process.env) });
    process.stdout.write('APPROVED_STAGE_OK\n');
  }
} catch (error) {
  const code = error instanceof Stop && Object.hasOwn(messages, error.message) ? error.message : 'INTERNAL';
  process.stderr.write('STAGING_' + code + ': ' + messages[code] + '\n');
  process.exitCode = 1;
}
