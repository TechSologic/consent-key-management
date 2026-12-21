import { chromium } from 'playwright-core';

// Only for local tests. Intercept the synthetic origin in-process.
export async function virtualDevice() {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    await page.route('**/*', route => route.fulfill({ contentType: 'text/html', body: '<title>Local test</title>' }));
    await page.goto('https://app.example/');
    const cdp = await page.context().newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    } });
    return {
      create: options => page.evaluate(async options => {
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
        publicKey.timeout = 5000;
        return (await navigator.credentials.create({ publicKey })).toJSON();
      }, options),
      get: options => page.evaluate(async options => {
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
        publicKey.timeout = 5000;
        return (await navigator.credentials.get({ publicKey })).toJSON();
      }, options),
      close: () => browser.close(),
    };
  } catch (error) { await browser.close(); throw error; }
}
