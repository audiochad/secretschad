# 002 Three deployments, a hardened one by default

> **Summary:** why secretschad supports three deployments, and why the default keeps the web app out of the API server's control.\
> **Key terms:** web origin, API origin, single origin, edge proxy, sandbox, discovery, CSP, web bundle.\
> **Related:** [Operation](../wiki/operation.md#three-deployments) · [Self-host](../recipes/self-host.md) · [Concepts](../wiki/concepts.md#what-the-server-sees)

**Date:** 2026-11-23, changed 2026-11-26 and 2026-11-27. **State:** in force ([spec §4.3](../spec.md#43-deployments)).

## Decided

- The web app is a generic static bundle. A deployment adds `config.json`, the discovery document and the CSP
  `connect-src` value.
- **Default: separate web host.** A static host or CDN serves the web app at the web origin. The server publishes its
  public listener at a separate API origin.
- **Supported, hardened: edge single origin.** An edge proxy serves the web app from its own storage and passes the
  API paths to the server, on one host name. It filters every server response by the edge proxy rules of spec §4.3.
- **Supported: server single origin.** One reverse proxy on the server machine serves the web app and passes the API
  paths to the server, on one host name. The server serving the bundle itself (`serve_web_bundle`) is planned.
- All three deployments are documented in the self-host recipe and the operation page.
- The bundle has no inline scripts and no third-party code, and every release publishes it with its SHA-256.

## Why the default is hardened

Every person opens the web app: to sign up, and to approve each new device. Whoever can change its files can steal the
keys of people who use it during that time. Whoever can run code on its origin can read what it stored in the
browser. With a separate host:

1. Root on the API host cannot change the code that runs in browsers.
2. The API host stays a store with no influence over key handling.
3. The API host cannot serve pages on the web app's origin, so it cannot read what the web app stored in the browser.

## Why the edge single origin is hardened

A server response is the only thing the server can put on the shared origin. The edge proxy lets through only JSON or
an empty body, drops every header outside a short list, and adds a sandbox policy and `nosniff`. A page from the server
cannot run script, and its JSON cannot load as a script. It cannot set cookies or clear the stored pins, and nothing it
returns can register a service worker. The web app paths never reach the server. The tunnel token on the server machine
cannot change the edge proxy or the DNS record.

## Why the server single origin is supported

A server for one person or a small team often runs on one machine with one host name. That operator already controls
the machine, and one certificate and one proxy are easier to run. The cost is the protection above: the machine that
serves the web app can change it.

## Refused

| Refused | Reason |
|---|---|
| Server-side rendering of the web app | The server would produce the code that handles keys |
| Third-party scripts, fonts or analytics | Each is code that runs with the keys in reach |
