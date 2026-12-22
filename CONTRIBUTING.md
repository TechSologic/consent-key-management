# Contributing

[Documentation](README.md) · [Architecture](ARCHITECTURE.md) · [Security](SECURITY.md)

You can build, test and review the standalone library from this checkout. Use synthetic data throughout.

Describe the current contract and how to verify it. Keep implementation history,
prior review decisions and superseded APIs in version control. Document each
supported data format and its acceptance rules in [Compatibility](COMPATIBILITY.md).
See the [implementation map](IMPLEMENTATION.md) and [dependency policy](SECURITY.md#dependency-updates).

## First run

Use a current Node.js 24.x release with npm. The documentation and host checks use the disposable temporary directory API. Run the commands in [Run locally](README.md#run-locally) to install the locked dependencies, install the matching Chromium headless shell and exercise the sample document. Then run the following checks.

```sh
npm test
npm run check:docs
```

| Command | What it covers | Requirements |
| --- | --- | --- |
| `npm run build` | Compiles the library and declarations into `dist/`. | Locked development dependencies |
| `npm test` | Builds, checks the public declarations in separate browser and Node.js environments, and runs the local test suites. | Chromium headless shell for virtual WebAuthn |
| `npm run check:docs` | Checks the planned archive, local guide links, export inventory and TypeScript examples. | Node and npm, no browser |
| `npm run demo` | Enrolls a virtual device, opens a session, encrypts and reopens a sample, and verifies closure. | Chromium headless shell |
| `npm run test:hosts` | Runs the optional [UnoLock integration example](HOST-INTEGRATION.md#local-package) against synthetic devices. | Optional sibling checkouts with dependencies installed |

The demo runs a browser and a synthetic service in one process. Its transport intercepts the example origin. The fixture supplies a browser global for the SDK, fixed test data, a synthetic PIN pad and in-memory repositories. Do not copy its transcript capture, prompt logic or persistence into an application.

### Trace your first change

1. Start in `demo/run.mjs`. Notice that application code receives a session and calls `keys.encrypt` and `keys.decrypt`. An object ID is authenticated public context. Keep secrets out of it.
2. Open `demo/fixture.mjs`. Follow `connect`, `exchange` and `authorizeAndRelease`. The fixture's synchronous storage section models one decision in one process. Production storage has to enforce its own atomicity.
3. Compare the [architecture walkthrough](ARCHITECTURE.md#sign-in) with `src/runtime.ts` and `src/server.ts`. Find the point at which the wrapped CDMK first appears on the channel.
4. Run a focused test. The following example exercises the final decision and stale bindings. Rebuild after any source change because the tests load the compiled package.

```sh
npm run build
node --test --test-name-pattern="final denial|live binding" test/consent.test.mjs
```

## Change checklist

- **Public interface.** Keep application code independent of native or database details. Review `package.json` exports, `test/examples.ts` and `test/boundaries.ts`. Include new exports in the appropriate platform checks in `test/consumer-types.test.mjs`. Keep browser and server imports separate.
- **Authorization.** Include a test for the intended success and the relevant refusal or cancellation. For any release change inspect the full synthetic transcript. A failed session alone cannot prove that the key was withheld.
- **Asynchronous work.** Exercise replacement, expiry and late completion. Prove the previous login cannot clear or publish a newer login's resources.
- **Stored formats.** Use synthetic fixtures. Check supported old readers, new writes, reopening and rollback. Update [compatibility](COMPATIBILITY.md) for any change to encodings or migration rules.
- **Protocol.** Document message order, fields, version behavior and rejection paths. The standalone protocol and the host callback envelope have separate compatibility requirements.
- **Documentation.** Update the relevant guide and render changed Mermaid diagrams in a Markdown viewer. Each fenced TypeScript example is compiled independently. Keep links relative to files that ship in the archive.

In a change description, state the behavior before and after, identify the affected trust boundary, list compatibility consequences and report the checks actually run. Call out missing hardware, storage or host coverage. Keep private reports and sensitive evidence out of public issues. See [reporting guidance](SECURITY.md#diagnostics-and-reporting).

## Inspect or consume a local build

```sh
npm pack --dry-run
npm pack
```

The second command writes a local archive. Install that file from a separate ESM project with `npm install /path/to/archive.tgz`, substituting its actual path. Import through the [listed subpaths](README.md#public-exports). The demo, tests and source checkout are separate from the installed archive. Do not commit local build outputs.

Use a distinct package version when distributing a changed archive. Install the same archive on the client and service. The [integration example](HOST-INTEGRATION.md#local-package) describes the optional host comparison suite.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Playwright cannot find the browser executable | Run `npx playwright-core install chromium --only-shell` from this checkout after installing the lockfile. |
| A focused test cannot resolve a package subpath | Run `npm run build` and check the import against the export table. |
| Host checks cannot find an adapter or TypeScript loader | Check sibling directory names and installed dependencies. The standalone checks remain available. |
| The demo passes but an application cannot finish opening | Check the configured origin and RP, channel binding, policy outcome and worker readiness. Use sanitized phases only. See [failure cases](ARCHITECTURE.md#failure-cases). |
