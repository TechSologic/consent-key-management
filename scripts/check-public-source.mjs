import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const repository = 'TechSologic/consent-key-management';
const commitPattern = /^[0-9a-f]{40}$/i;

/** Verify that anonymous readers can fetch the exact source commit before npm publication. */
export async function checkPublicSource(version, env = process.env, request = fetch) {
  const tag = `v${version}`;
  if (env.GITHUB_REPOSITORY !== repository || env.GITHUB_REF_TYPE !== 'tag' ||
      env.GITHUB_REF_NAME !== tag || !commitPattern.test(env.GITHUB_SHA ?? '')) {
    throw new Error('Public source check requires the official version tag and commit SHA.');
  }
  const url = `https://api.github.com/repos/${repository}/commits/${encodeURIComponent(tag)}`;
  const response = await request(url, {
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'consent-key-management-release' },
    redirect: 'error',
    signal: AbortSignal.timeout(15_000),
  });
  if (response.status !== 200) throw new Error(`Source tag is not publicly available (HTTP ${response.status}).`);
  const source = await response.json();
  if (source?.sha !== env.GITHUB_SHA) throw new Error('Public source tag does not match this release commit.');
  return url;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const manifest = JSON.parse(readFileSync('package.json', 'utf8'));
    const url = await checkPublicSource(manifest.version);
    console.log(`Verified anonymous source access at ${url}.`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
