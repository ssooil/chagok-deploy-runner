import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { requireThat } from './security.mjs';

const executable = fileURLToPath(new URL('../node_modules/wrangler/bin/wrangler.js', import.meta.url));

export function applyMigrations({ target, migrations, token, cli = executable }) {
  const directory = mkdtempSync(join(tmpdir(), 'approved-staging-'));
  try {
    mkdirSync(join(directory, 'migrations'), { mode: 0o700 });
    for (const { name, sql } of migrations) {
      writeFileSync(join(directory, 'migrations', name), sql, { mode: 0o600, flag: 'wx' });
    }
    const config = join(directory, 'wrangler.json');
    writeFileSync(config, JSON.stringify({
      account_id: target.account,
      d1_databases: [{
        binding: 'DB', database_id: target.database, database_name: target.databaseName,
        migrations_dir: 'migrations',
      }],
    }), { mode: 0o600, flag: 'wx' });

    const result = spawnSync(process.execPath, [cli, 'd1', 'migrations', 'apply', 'DB', '--remote', '--config', config], {
      cwd: directory,
      env: {
        PATH: '/usr/bin:/bin',
        XDG_CONFIG_HOME: directory,
        WRANGLER_LOG_PATH: join(directory, 'wrangler.log'),
        WRANGLER_SEND_METRICS: 'false',
        CI: 'true',
        CLOUDFLARE_ACCOUNT_ID: target.account,
        CLOUDFLARE_API_TOKEN: token,
      },
      stdio: 'ignore',
      timeout: 240000,
      killSignal: 'SIGKILL',
    });
    requireThat(!result.error && result.status === 0 && !result.signal, 'MIGRATION');
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}
