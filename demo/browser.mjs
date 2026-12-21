// The browser encryption SDK looks up Web Crypto on self during module initialization.
globalThis.self ??= globalThis;
