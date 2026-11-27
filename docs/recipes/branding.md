# Brand your server

> **Summary:** show your own product name, logo and colors in the web app and in the mails, with `secrets-server setup` options or by hand.\
> **Key terms:** brand, wordmark, accent, color token, `config.json`, `brand.css`, `[brand]`, logo check.\
> **Related:** [Self-host](self-host.md) · [Operation](../wiki/operation.md#branding) · [Spec §12.4](../spec.md#124-branding) · [Spec §14.7](../spec.md#147-setup)

A self-hosted server can show its own product name, logo and accent color. The web app reads its brand from
`config.json` and an optional `brand.css`. The mails read theirs from the `[brand]` section of `server.toml`. Without
these settings, both show secretschad. The examples use the name `Example Vault` and the domain `secrets.example.com`.

## Brand a new deployment with setup

Give the brand options to `secrets-server setup` with the other options:

```sh
./secrets-server setup --deployment edge --domain secrets.example.com --out secrets-setup \
  --brand-name "Example Vault" --logo example-logo.svg --accent '#ffcc00' --dry-run
```

| Option | Web app | Mails |
|---|---|---|
| `--brand-name NAME` | `brand.name` in `web/config.json`: the title and the header wordmark | `name` in `[brand]` |
| `--accent '#rrggbb'` | `web/brand.css` with the accent as `--lime`, and `brand.css: true` in `web/config.json` | `lime` in `[brand]`: the box of a mailed code |
| `--logo FILE` | A copy in `web/brand/logo.svg` or `web/brand/logo.png`, and `brand.logo` in `web/config.json` | None: a mail has a text wordmark only |

Remove `--dry-run` to write the files. Setup never overwrites a file, so the brand files stay when you extract the
generic bundle into `secrets-setup/web` afterwards. The accent is the color of the primary buttons and of the code
boxes; their text is `--ink`, so choose a light accent.

## Logo rules

The logo is a `.svg` or `.png` file of at most 100 KiB. Setup checks it and refuses a file that breaks a rule. It never
changes the file.

- A PNG file must start with the PNG signature.
- An SVG file must be UTF-8 and plain. It must not have a script, an event handler (`onload=` and others), a link or a
  `url(` outside the file, a `data:` URL, a doctype or entity, a foreign object, an embedded frame or object, a style
  sheet import or a numeric character reference. Export the SVG again without these, or use a PNG.

The page shows the logo in an `<img>` element. A browser runs no script in an SVG image and loads nothing else for it,
and the CSP allows images from the web app's origin only. The check is a second protection for the case where someone
opens the logo file directly.

## Brand an existing deployment by hand

1. Add a `brand` object to `config.json` in the web files. Every field is optional:

   ```json
   { "api_base": "https://secrets.example.com/v1", "auth_path": "/v1/auth", "issuer": "https://secrets.example.com",
     "brand": { "name": "Example Vault", "dot": false, "logo": "/brand/logo.png", "css": true } }
   ```

   `dot: false` removes the dot after the wordmark. The page ignores the whole `brand` object when a field breaks its
   rule or is unknown.

2. With `css: true`, add `brand.css` next to `style.css`. It sets color tokens on `:root` and nothing else:

   ```css
   :root {
     --lime: #ffcc00;
     --blue: #2b6cb0;
     --dot: #2b6cb0;
   }
   ```

   The tokens are `--ink`, `--cream`, `--lime`, `--coral`, `--blue`, `--page`, `--card`, `--field`, `--text`, `--soft`,
   `--line`, `--edge`, `--dash` and `--dot`. The dark theme sets some tokens again; [spec §12.4](../spec.md#124-branding)
   lists them and the selectors to repeat.

3. Add `[brand]` to `server.toml` and restart the server:

   ```toml
   [brand]
   name = "Example Vault"
   dot  = false
   lime = "#ffcc00"
   blue = "#2b6cb0"
   ```

   The color keys are `ink`, `cream`, `page`, `soft`, `dash`, `lime`, `coral` and `blue`, each `#rrggbb`. The server
   refuses to start with a bad name or color and names the problem on stderr.

4. Publish the web files again as your deployment does: upload them to the static host, run `npx wrangler deploy`, or
   copy them to `serve_web_bundle` and restart the server.

## Security

The brand files are files of the web bundle. In the two hardened deployments, root on the server machine cannot change
them, as it cannot change the rest of the page. A brand must not make the page look like another service; that is the
operator's responsibility.
