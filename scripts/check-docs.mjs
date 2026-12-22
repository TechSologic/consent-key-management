// Run via npm run check:docs after building the public declarations.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempDisposableSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const read = path => readFileSync(path, 'utf8');
const pkg = JSON.parse(read('package.json'));
const [archive] = JSON.parse(execFileSync(process.execPath, [
  process.env.npm_execpath, 'pack', '--dry-run', '--ignore-scripts', '--json',
], { encoding: 'utf8' }));
const packed = new Set(archive.files.map(file => file.path));
const guides = ['README.md', ...pkg.files.filter(file => file.endsWith('.md'))];
const docs = new Map(guides.map(file => [file, read(file)]));

for (const [entry, targets] of Object.entries(pkg.exports)) {
  const suffix = entry.slice(1);
  assert(docs.get('README.md').includes('| `' + suffix + '` |'), 'Undocumented export ' + suffix);
  for (const target of Object.values(targets)) {
    assert(packed.has(target.slice(2)), 'Missing export in archive: ' + target);
  }
}

// Guides use flat relative links and simple Markdown headings.
function headings(source) {
  return new Set([...source.matchAll(/^#+ (.+)$/gm)].map(([, title]) =>
    title.toLowerCase().replace(/[^\w -]/g, '').replaceAll(' ', '-')));
}

const temp = mkdtempDisposableSync('docs-check-');
const examples = [];
let links = 0;
try {
  for (const [file, source] of docs) {
    assert(packed.has(file), 'Missing guide in archive: ' + file);
    for (const [, href] of source.matchAll(/\]\(([^)]+)\)/g)) {
      if (href.startsWith('https://') || href.startsWith('mailto:')) continue;
      const [path, fragment] = href.split('#');
      const target = path || file;
      assert(packed.has(target), file + ' links to missing file ' + target);
      if (fragment) assert(headings(docs.get(target)).has(fragment), file + ' has broken link ' + href);
      links++;
    }
    for (const match of source.matchAll(/^```ts\r?\n([\s\S]*?)^```\s*$/gm)) {
      const line = source.slice(0, match.index).split('\n').length;
      const path = join(temp.path, file + '-' + line + '.ts');
      writeFileSync(path, match[1]);
      examples.push(path);
    }
  }
  assert(examples.length, 'No TypeScript examples found');
  execFileSync(process.execPath, [
    'node_modules/typescript/bin/tsc', '--strict', '--exactOptionalPropertyTypes',
    '--target', 'es2022', '--module', 'nodenext', '--noEmit', '--skipLibCheck', ...examples,
  ], { stdio: 'inherit' });
  console.log(`Checked ${docs.size} guides, ${links} local links and ${examples.length} TypeScript examples.`);
} finally {
  temp.remove();
}
