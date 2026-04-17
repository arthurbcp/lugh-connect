# lugh-connect

Browser OAuth2 client (`authorization_code` + PKCE) for **"Sign in with Lugh"**.
Drops a "Sign in" button into your page, handles the full redirect/callback
dance, persists tokens in `sessionStorage`, and refreshes them automatically.

No dependencies. Ships as ESM + TypeScript types.

## Install

```bash
npm install lugh-connect
```

## Quick start

```ts
import { LughAuth } from "lugh-connect";

const auth = await LughAuth.init({
  clientId: "my-app-ccb3y7",
  // lughApiUrl defaults to https://app.lugh.digital
  // redirectUri defaults to window.location.origin + pathname
});

if (auth.isSignedIn) {
  console.log("signed in as", auth.user?.sub);
} else {
  auth.mountButton("#login");
}
```

`LughAuth.init()` is the factory you should use — it constructs the instance,
processes the `?code=...` callback if the current URL is a redirect target,
and schedules the refresh timer before resolving. When the promise settles you
already know whether the user is signed in.

## How it works

1. **`signIn()`** generates a PKCE verifier + `state`, stashes them in
   `sessionStorage`, and redirects the browser to
   `${lughApiUrl}/api/oauth/authorize` — the spec-standard OAuth entry point.
   The Lugh app then bounces the user to its first-party consent UI
   (`/{locale}/oauth/continue`) and, on approval, redirects back to your
   `redirectUri` with `?code=...&state=...`.
2. On the next page load, `LughAuth.init()` detects the callback URL, validates
   `state`, exchanges the code at `/api/oauth/token`, stores the tokens under
   `lugh:tokens` in `sessionStorage`, and cleans the query string with
   `history.replaceState`.
3. A `setTimeout` is armed to refresh the access token
   `refreshSkewSeconds` (default: 60s) before it expires.

Concurrent callback exchanges (e.g. React Strict Mode double-mounts firing
`init` twice on the same `?code`) are coalesced into a single `/api/oauth/token`
POST via a module-level in-flight promise — otherwise the second call would
fail with `invalid_grant: PKCE not found`.

## API

### `LughAuth.init(options): Promise<LughAuth>`

| Option                | Type                  | Default                                        | Notes                                                                       |
| --------------------- | --------------------- | ---------------------------------------------- | --------------------------------------------------------------------------- |
| `clientId`            | `string`              | **required**                                   | OAuth client ID registered on `Lugh app`.                                   |
| `lughApiUrl`          | `string`              | `"https://app.lugh.digital"`                   | Base URL of the Lugh app authorization server (no trailing slash).          |
| `redirectUri`         | `string`              | `window.location.origin + window.location.pathname` | Must match the registered redirect URI byte-for-byte.                       |
| `scope`               | `string`              | `"openid profile offline_access"`              | Space-separated scopes. Keep `offline_access` to get a refresh token.       |
| `refreshSkewSeconds`  | `number`              | `60`                                           | How many seconds before `exp` to trigger the refresh.                       |
| `language`            | `"pt" \| "en" \| "es"` | `"en"`                                        | Language used for the mounted button label.                                 |
| `theme`               | `"light" \| "dark"`   | follows `prefers-color-scheme`                 | Applied via `data-lugh-theme` on a `.lugh-root` wrapper.                    |
| `primaryColor`        | `string`              | `#5d3fd3`                                      | Overrides the button primary color (accepts any CSS color).                 |
| `buttonText`          | `string`              | localized "Sign in with Lugh"                  | Overrides the default translated label.                                     |

### Instance

```ts
auth.isSignedIn         // boolean
auth.accessToken        // string | null
auth.user               // decoded JWT claims, or null
auth.getTokens()        // full token bundle { access_token, refresh_token?, expires_at, ... }
auth.bootstrapError     // Error captured during init's callback exchange, if any

await auth.signIn()                      // redirects to /oauth/continue
await auth.signOut({ revoke: true })     // revokes + clears local tokens
await auth.refresh()                     // forces a refresh now (concurrent calls share one POST)

const mounted = auth.mountButton("#login", {
  text: "Continue with Lugh",   // overrides button label
  gradient: true,               // gradient CTA variant
  showIcon: true,               // default true
  className: "my-extra-class",  // appended to the default class list
  classOverride: "my-own",      // replaces the default class list entirely
  onSuccess: (tokens) => { /* ... */ },
  onError: (err) => { /* ... */ },
});
// mounted.element — the underlying <button>
// mounted.destroy() — remove the button and unregister its listeners

auth.on("signin",  (tokens) => { /* ... */ });
auth.on("refresh", (tokens) => { /* ... */ });
auth.on("signout", () => { /* ... */ });
auth.on("error",   (err) => { /* ... */ });
auth.off("signin", handler);

auth.setLanguage("pt");  // swap language at runtime; re-render any mounted button
```

## The sign-in button

`mountButton(target)` injects a `<button>` into the element (CSS selector or
`HTMLElement`) and a `<style id="lugh-connect-styles">` tag into `<head>` the
first time it's called. Click handlers call `signIn()` for you.

You can skip the button entirely and wire up your own UI:

```ts
document.querySelector("#my-button")!.addEventListener("click", () => {
  void auth.signIn();
});
```

### Theming

The CSS exposes variables on `.lugh-root`:

```css
.lugh-root {
  --lugh-primary: #5d3fd3;
  --lugh-primary-hover: #4e33b8;
  --lugh-primary-foreground: #ffffff;
  --lugh-radius: 0.5rem;
  --lugh-font: system-ui, sans-serif;
}
```

Override them globally, pass `theme: "light" | "dark"`, or set `primaryColor`
in the options to get a different palette without touching CSS.

## Token storage

Tokens live in `sessionStorage` under these keys:

- `lugh:tokens` — `{ access_token, refresh_token?, expires_in, expires_at, ... }`
- `lugh:pkce_verifier` — cleared after the callback exchange
- `lugh:oauth_state` — cleared after the callback exchange

`sessionStorage` is tab-scoped and cleared when the tab closes — pick a
different storage layer only if you understand the XSS tradeoffs.


## Requirements

- Browser environment — `LughAuth` throws if instantiated outside `window`.
- `crypto.subtle` (any modern browser).
- A `lugh-app` instance exposing `/api/oauth/authorize`, `/api/oauth/token`,
  and `/api/oauth/revoke`, with your `clientId` and `redirectUri` registered.

## Security notes

- Tokens live in `sessionStorage`, which is vulnerable to XSS. If your app
  renders untrusted HTML, assume tokens can be exfiltrated — keep your CSP
  strict and sanitize rendered content.
- `auth.user` decodes the access token's JWT payload **without verifying its
  signature or issuer**. Use it for UI display only — always re-validate
  claims on your backend against the `Lugh app` JWKS before trusting them.
- `signOut({ revoke: true })` (default) revokes both the access and refresh
  tokens server-side in parallel, then clears local state. Pass
  `{ revoke: false }` to skip the network call if you only need a local
  sign-out.
