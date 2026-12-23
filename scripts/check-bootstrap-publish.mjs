import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { releaseMetadata } from './check-release.mjs';

/** The temporary token path may authorize only the first reviewed beta tag. */
export function requireBootstrapPublish(manifest, lock, env) {
  const metadata = releaseMetadata(manifest, lock, env);
  if (!metadata.publish || !metadata.bootstrap || metadata.version !== '0.2.0-beta.1' ||
      metadata.dist_tag !== 'next' || env.NPM_DIST_TAG !== 'next') {
    throw new Error('Token bootstrap is limited to the first beta tag on the next channel.');
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const manifest = JSON.parse(readFileSync('package.json', 'utf8'));
    const lock = JSON.parse(readFileSync('package-lock.json', 'utf8'));
    requireBootstrapPublish(manifest, lock, process.env);
    console.log('Validated one-time first beta token publishing gate.');
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
