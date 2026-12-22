import assert from 'node:assert/strict';
import { test } from 'node:test';
import ts from 'typescript';
import pkg from '../package.json' with { type: 'json' };

// Check the declarations that ship to consumers, including their transitive imports.
// Each program gets only the ambient types available on that platform.
function checkDeclarations(entries, lib, types) {
  const program = ts.createProgram(entries.map(entry => pkg.exports[entry].types), {
    module: ts.ModuleKind.NodeNext,
    target: ts.ScriptTarget.ES2022,
    noEmit: true,
    strict: true,
    exactOptionalPropertyTypes: true,
    skipLibCheck: false,
    lib,
    types,
  });
  const diagnostics = ts.getPreEmitDiagnostics(program);
  assert.equal(diagnostics.length, 0, ts.formatDiagnostics(diagnostics, {
    getCurrentDirectory: ts.sys.getCurrentDirectory,
    getCanonicalFileName: name => name,
    getNewLine: () => ts.sys.newLine,
  }));
}

test('browser declarations compile without Node globals', () => {
  checkDeclarations(
    ['./client', './adapters', './device', './keyring', './callbacks', './grant', './handoff'],
    ['lib.es2022.d.ts', 'lib.dom.d.ts'], [],
  );
});

test('server declarations compile without the DOM library', () => {
  checkDeclarations(
    ['./server', './webauthn', './callbacks', './grant'],
    ['lib.es2022.d.ts'], ['node'],
  );
});
