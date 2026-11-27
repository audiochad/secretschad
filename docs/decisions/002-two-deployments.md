# 002 Two deployments, the separate web host by default

> **Summary:** why secretschad supports two deployments, and why the default serves the web app from a host other than the API server.\
> **Key terms:** web origin, API origin, single origin, discovery, CSP, web bundle.\
> **Related:** [Operation](../wiki/operation.md#two-deployments) · [Self-host](../recipes/self-host.md) · [Concepts](../wiki/concepts.md#what-the-server-sees)

**Date:** 2026-11-23, changed 2026-11-26. **State:** in force ([spec §4.3](../spec.md#43-deployments)).

## Decided

- The web app is a generic static bundle. A deployment adds `config.json`, the discovery document and the CSP
  `connect-src` value.
- **Default: separate web host.** A static host or CDN serves the web app at the web origin. The server publishes its
  public listener at a separate API origin.
- **Supported: single origin.** One reverse proxy serves the web app and passes `/v1/`, `/oauth/` and
  `/.well-known/secrets-server` to the server, on one host name. The server serving the bundle itself
  (`serve_web_bundle`) is planned.
- Both deployments are documented in the self-host recipe and the operation page.
- The bundle has no inline scripts and no third-party code, and every release publishes it with its SHA-256.

## Why the default is the separate web host

Every person opens the web app: to sign up, and to approve each new device. Whoever can change its files can steal the
keys of people who use it during that time. With a separate host:

1. Root on the API host cannot change the code that runs in browsers.
2. The API host stays a store with no influence over key handling.
3. The API host cannot serve pages on the web app's origin, so it cannot read what the web app stored in the browser.

## Why the single origin is supported

A server for one person or a small team often runs on one machine with one host name. That operator already controls
the machine, and one certificate and one proxy are easier to run. The cost is the protection above: the machine that
serves the web app can change it.

## Refused

| Refused | Reason |
|---|---|
| Server-side rendering of the web app | The server would produce the code that handles keys |
| Third-party scripts, fonts or analytics | Each is code that runs with the keys in reach |
