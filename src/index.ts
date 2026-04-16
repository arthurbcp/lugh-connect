/**
 * lugh-connect — OAuth2 client (authorization_code + PKCE) for lugh-api.
 *
 * Minimal integration:
 *
 * ```ts
 * import { LughAuth } from "lugh-connect";
 *
 * const auth = await LughAuth.init({
 *   clientId: "my-app-ccb3y7",
 * });
 *
 * if (auth.isSignedIn) {
 *   console.log("signed in as", auth.user?.sub);
 * } else {
 *   auth.mountButton("#login");
 * }
 *
 * // Typed calls to lugh-api (refresh-on-401 included):
 * const { balance } = await auth.api.credits.balance();
 * ```
 */

import {
  DEFAULT_LUGH_LANGUAGE,
  getLughMessages,
  type LughLanguage,
  type LughMessages,
} from "./i18n.js";

export {
  SUPPORTED_LUGH_LANGUAGES,
  DEFAULT_LUGH_LANGUAGE,
  getLughMessages,
  isSupportedLughLanguage,
  type LughLanguage,
  type LughMessages,
} from "./i18n.js";

export type LughTheme = "light" | "dark";

export const DEFAULT_LUGH_API_URL = "https://api.lugh.digital";

export type LughEnvironment = "production" | "sandbox";

export interface LughAuthOptions {
  /** OAuth client ID registered on lugh-api. */
  clientId: string;
  /**
   * Base URL of the lugh-api authorization server (no trailing slash).
   * Default: `https://api.lugh.digital`.
   */
  lughApiUrl?: string;
  /**
   * OAuth redirect URI. Must match the value registered on the lugh-api
   * client byte-for-byte. Default: the current page (origin + pathname).
   */
  redirectUri?: string;
  /** Space-separated scopes. Default: `"openid profile offline_access"`. */
  /** Seconds before `exp` to trigger the preventive refresh. Default: 60. */
  refreshSkewSeconds?: number;
  /** UI language for the mounted button (pt/en/es). Default: `"en"`. */
  language?: LughLanguage;
  /** Visual theme applied via `data-lugh-theme`. Default: follows the system. */
  theme?: LughTheme;
  /** Overrides the design system primary color (e.g. `"#5d3fd3"`). */
  primaryColor?: string;
  /** Button label — overrides the default translation. */
  buttonText?: string;
  env?: LughEnvironment;
}

export interface LughTokens {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
  token_type: string;
  expires_at?: number;
}

export interface LughUserClaims {
  sub: string;
  iss: string;
  exp: number;
  iat?: number;
  client_id?: string;
  [key: string]: unknown;
}

export type LughAuthEvent = "signin" | "signout" | "refresh" | "error";

export interface LughAuthEventMap {
  signin: (tokens: LughTokens) => void;
  signout: () => void;
  refresh: (tokens: LughTokens) => void;
  error: (err: Error) => void;
}

export interface LughMountButtonOptions {
  text?: string;
  /** Appended to the default class list. */
  className?: string;
  /** Replaces the default class list entirely — for full custom styling. */
  classOverride?: string;
  /** Show the Lugh icon before the label. Default: true. */
  showIcon?: boolean;
  /** Use the gradient variant (call-to-action style). */
  gradient?: boolean;
  onSuccess?: (tokens: LughTokens) => void;
  onError?: (err: Error) => void;
}

export interface LughMountedButton {
  element: HTMLButtonElement;
  /** Removes the button from the DOM and unregisters its listeners. */
  destroy(): void;
}

// ----------------------------------------------------------- lugh-api shapes

/** A single active credit block held by the user. */
export interface LughCreditBlock {
  id: string;
  plan: string | null;
  amount: number;
  used: number;
  remaining: number;
  startedAt: number;
  expiresAt: number;
}

/** Aggregated credit position returned by `GET /credits/breakdown`. */
export interface LughCreditsBreakdown {
  blocks: LughCreditBlock[];
  subscription: number;
  packs: number;
  total: number;
  sandbox: number;
}

/** Response shape of `GET /credits`. */
export interface LughCreditsBalance {
  balance: number;
}

/**
 * Typed SDK surface exposed on `auth.api`. All methods go through the same
 * `ensureFreshToken` → `Bearer` → refresh-on-401 pipeline used internally.
 *
 * Note: `/credits/consume` is intentionally **not** exposed here. Consuming
 * credits requires an app's private key (`X-Lugh-App-Secret`), which must
 * never ship in browser-side code. Apps must call `/credits/consume` from
 * their own backend, server-to-server.
 */
export interface LughApiNamespace {
  credits: {
    /** `GET /credits` — returns the authenticated user's credit balance. */
    balance(): Promise<LughCreditsBalance>;
    /** `GET /credits/breakdown` — active blocks + aggregated totals, or `null`. */
    breakdown(): Promise<LughCreditsBreakdown | null>;
  };
}

/**
 * Thrown by `auth.api.*` methods on non-2xx responses from lugh-api. Carries
 * the HTTP status and the raw response body so callers can branch on it
 * (e.g. `err.status === 402` for insufficient credits).
 */
export class LughApiError extends Error {
  readonly status: number;
  readonly body: string;
  constructor(method: string, path: string, status: number, body: string) {
    super(`${method} ${path} ${status}${body ? `: ${body}` : ""}`);
    this.name = "LughApiError";
    this.status = status;
    this.body = body;
  }
}

const STORAGE_KEYS = {
  verifier: "lugh:pkce_verifier",
  state: "lugh:oauth_state",
  tokens: "lugh:tokens",
} as const;

const DEFAULTS = {
  lughApiUrl: DEFAULT_LUGH_API_URL,
  scope: "openid profile offline_access",
  refreshSkewSeconds: 60,
  language: DEFAULT_LUGH_LANGUAGE,
} as const;

type Listeners = {
  [K in LughAuthEvent]: Array<LughAuthEventMap[K]>;
};

// Coalesces concurrent callback exchanges. React Strict Mode (and any
// double-mount pattern) fires `LughAuth.init` twice on the same `?code`
// URL; the first /token POST succeeds and the server drops the PKCE
// session, so the second POST fails with `invalid_grant ... PKCE not
// found`. Shared promise ensures a single network exchange per `?code`.
let inflightCallback: Promise<LughTokens> | null = null;

interface ResolvedOptions {
  clientId: string;
  lughApiUrl: string;
  redirectUri: string;
  scope: string;
  refreshSkewSeconds: number;
  language: LughLanguage;
  theme: LughTheme | undefined;
  primaryColor: string | undefined;
  buttonText: string | undefined;
  env: LughEnvironment | undefined;
}

export class LughAuth {
  private readonly options: ResolvedOptions;
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;
  private inflightRefresh: Promise<LughTokens> | null = null;
  private listeners: Listeners = {
    signin: [],
    signout: [],
    refresh: [],
    error: [],
  };

  /**
   * If bootstrap (exchanging the code for tokens, or an error returned by the
   * authorize server) fails, it is stored here for the caller to inspect
   * after `init` resolves.
   */
  bootstrapError: Error | null = null;

  /**
   * Creates the instance, processes the callback if the current URL contains
   * `?code`, and schedules the auto-refresh. Prefer this factory over
   * `new LughAuth(...)` — it awaits the bootstrap before resolving, so on the
   * next tick you already know whether the user is signed in.
   */
  static async init(options: LughAuthOptions): Promise<LughAuth> {
    const instance = new LughAuth(options);
    await instance.bootstrap();
    return instance;
  }

  private constructor(options: LughAuthOptions) {
    if (typeof window === "undefined") {
      throw new Error("LughAuth can only run in the browser");
    }
    if (!options?.clientId) {
      throw new Error("LughAuth: clientId is required");
    }

    const lughApiUrl = (options.lughApiUrl ?? DEFAULTS.lughApiUrl).replace(/\/+$/, "");

    this.options = {
      clientId: options.clientId,
      lughApiUrl,
      redirectUri: options.redirectUri ?? window.location.origin + window.location.pathname,
      scope: DEFAULTS.scope,
      refreshSkewSeconds: options.refreshSkewSeconds ?? DEFAULTS.refreshSkewSeconds,
      language: options.language ?? DEFAULTS.language,
      theme: options.theme,
      primaryColor: options.primaryColor,
      buttonText: options.buttonText,
      env: options.env,
    };
  }

  /** Base URL of the lugh-api authorization server this instance targets. */
  get lughApiUrl(): string {
    return this.options.lughApiUrl;
  }

  // -------------------------------------------------------------- language

  /** Current language used by the button UI. */
  get language(): LughLanguage {
    return this.options.language;
  }

  /** Swap the language at runtime. Already-mounted buttons must be re-rendered. */
  setLanguage(language: LughLanguage): void {
    this.options.language = language;
  }

  /** Localized messages for the current language. */
  get messages(): LughMessages {
    return getLughMessages(this.options.language);
  }

  // ---------------------------------------------------------------- bootstrap

  private async bootstrap(): Promise<void> {
    if (this.isCallbackUrl()) {
      try {
        if (!inflightCallback) {
          inflightCallback = this.handleCallback().finally(() => {
            inflightCallback = null;
          });
        }
        await inflightCallback;
      } catch (err) {
        // If a concurrent bootstrap already stored tokens, the second
        // instance should reflect the signed-in state instead of the
        // stale error (sessionStorage is the source of truth).
        if (this.isSignedIn) {
          this.scheduleRefresh();
          return;
        }
        const e = toError(err);
        this.bootstrapError = e;
        this.emit("error", e);
      }
    }
    this.scheduleRefresh();
  }

  private isCallbackUrl(): boolean {
    const url = new URL(window.location.href);
    return url.searchParams.has("code") || url.searchParams.has("error");
  }

  // -------------------------------------------------------------------- state

  get isSignedIn(): boolean {
    const tokens = this.getTokens();
    if (!tokens?.access_token) return false;
    if (tokens.expires_at && tokens.expires_at <= Date.now()) return false;
    return true;
  }

  get accessToken(): string | null {
    return this.getTokens()?.access_token ?? null;
  }

  get user(): LughUserClaims | null {
    const token = this.accessToken;
    return token ? decodeJwt<LughUserClaims>(token) : null;
  }

  getTokens(): LughTokens | null {
    const raw = sessionStorage.getItem(STORAGE_KEYS.tokens);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as LughTokens;
    } catch {
      return null;
    }
  }

  // -------------------------------------------------------------- sign in/out

  async signIn(): Promise<void> {
    const verifier = randomString(64);
    const challenge = base64url(await sha256(verifier));
    const state = randomString(32);

    sessionStorage.setItem(STORAGE_KEYS.verifier, verifier);
    sessionStorage.setItem(STORAGE_KEYS.state, state);

    const params = new URLSearchParams({
      response_type: "code",
      client_id: this.options.clientId,
      redirect_uri: this.options.redirectUri,
      scope: this.options.scope,
      state,
      code_challenge: challenge,
      code_challenge_method: "S256",
    });

    window.location.assign(`${this.options.lughApiUrl}/oauth2/auth?${params.toString()}`);
  }

  async signOut({ revoke = true }: { revoke?: boolean } = {}): Promise<void> {
    this.clearRefreshTimer();
    const tokens = this.getTokens();
    if (revoke && tokens) {
      // Revoke both tokens so the server-side session is fully invalidated.
      // Best-effort: network errors here should never block sign-out.
      const targets: string[] = [];
      if (tokens.refresh_token) targets.push(tokens.refresh_token);
      if (tokens.access_token) targets.push(tokens.access_token);
      await Promise.all(
        targets.map((token) =>
          fetch(`${this.options.lughApiUrl}/oauth2/revoke`, {
            method: "POST",
            headers: { "Content-Type": "application/x-www-form-urlencoded" },
            body: new URLSearchParams({
              token,
              client_id: this.options.clientId,
            }),
          }).catch(() => {
            /* best-effort */
          }),
        ),
      );
    }
    sessionStorage.removeItem(STORAGE_KEYS.tokens);
    this.emit("signout");
  }

  async handleCallback(): Promise<LughTokens> {
    const url = new URL(window.location.href);
    const error = url.searchParams.get("error");
    if (error) {
      const desc = url.searchParams.get("error_description") ?? "";
      this.cleanUrl(url);
      throw new Error(`${error}: ${desc}`);
    }

    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (!code) throw new Error("no authorization code in URL");

    const expectedState = sessionStorage.getItem(STORAGE_KEYS.state);
    if (!expectedState || state !== expectedState) {
      throw new Error("state mismatch — possible CSRF");
    }
    const verifier = sessionStorage.getItem(STORAGE_KEYS.verifier);
    if (!verifier) throw new Error("missing PKCE verifier");

    const tokens = await this.exchange({
      grant_type: "authorization_code",
      client_id: this.options.clientId,
      code,
      redirect_uri: this.options.redirectUri,
      code_verifier: verifier,
    });

    sessionStorage.removeItem(STORAGE_KEYS.verifier);
    sessionStorage.removeItem(STORAGE_KEYS.state);
    this.cleanUrl(url);
    this.emit("signin", tokens);
    this.scheduleRefresh();
    return tokens;
  }

  // ------------------------------------------------------------------ refresh

  /**
   * Forces a refresh now. Concurrent callers share the same promise — calling
   * it multiple times will not result in multiple POSTs to the token endpoint.
   */
  refresh(): Promise<LughTokens> {
    if (this.inflightRefresh) return this.inflightRefresh;
    this.inflightRefresh = this.doRefresh().finally(() => {
      this.inflightRefresh = null;
    });
    return this.inflightRefresh;
  }

  private async doRefresh(): Promise<LughTokens> {
    const tokens = this.getTokens();
    if (!tokens?.refresh_token) throw new Error("no refresh_token available");

    try {
      const next = await this.exchange({
        grant_type: "refresh_token",
        client_id: this.options.clientId,
        refresh_token: tokens.refresh_token,
      });
      this.emit("refresh", next);
      this.scheduleRefresh();
      return next;
    } catch (err) {
      sessionStorage.removeItem(STORAGE_KEYS.tokens);
      this.clearRefreshTimer();
      this.emit("signout");
      throw toError(err);
    }
  }

  private scheduleRefresh(): void {
    this.clearRefreshTimer();
    const tokens = this.getTokens();
    if (!tokens?.refresh_token || !tokens.expires_at) return;

    const skewMs = this.options.refreshSkewSeconds * 1000;
    const delay = tokens.expires_at - Date.now() - skewMs;

    if (delay <= 0) {
      this.refresh().catch((err) => this.emit("error", toError(err)));
      return;
    }
    this.refreshTimer = setTimeout(() => {
      this.refresh().catch((err) => this.emit("error", toError(err)));
    }, delay);
  }

  private clearRefreshTimer(): void {
    if (this.refreshTimer !== null) {
      clearTimeout(this.refreshTimer);
      this.refreshTimer = null;
    }
  }

  // -------------------------------------------------------------- token utils

  private async exchange(params: Record<string, string>): Promise<LughTokens> {
    const res = await fetch(`${this.options.lughApiUrl}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(params),
    });
    if (!res.ok) {
      const detail = await res.text();
      throw new Error(`token endpoint ${res.status}: ${detail}`);
    }
    const raw = (await res.json()) as LughTokens;
    const enriched: LughTokens = {
      ...raw,
      expires_at: Date.now() + (raw.expires_in ?? 0) * 1000,
    };
    sessionStorage.setItem(STORAGE_KEYS.tokens, JSON.stringify(enriched));
    return enriched;
  }

  private cleanUrl(url: URL): void {
    url.searchParams.delete("code");
    url.searchParams.delete("state");
    url.searchParams.delete("error");
    url.searchParams.delete("error_description");
    const search = url.searchParams.toString();
    const next = url.pathname + (search ? `?${search}` : "") + url.hash;
    window.history.replaceState({}, "", next);
  }

  // ------------------------------------------------------------------- api

  /**
   * Typed SDK for the lugh-api endpoints that accept the access token issued
   * by this instance. Every call:
   * - ensures the access token is fresh (preventive refresh near `exp`),
   * - adds `Authorization: Bearer ...`,
   * - on a 401, performs one refresh + retry,
   * - throws `LughApiError` on non-2xx.
   */
  readonly api: LughApiNamespace = {
    credits: {
      balance: (): Promise<LughCreditsBalance> =>
        this.apiRequest<LughCreditsBalance>("GET", "/credits"),
      breakdown: (): Promise<LughCreditsBreakdown | null> =>
        this.apiRequest<LughCreditsBreakdown | null>("GET", "/credits/breakdown"),
    },
  };

  private async apiRequest<T>(method: string, path: string, body?: unknown): Promise<T> {
    await this.ensureFreshToken();

    const url = `${this.options.lughApiUrl}${path}`;
    const attempt = async (): Promise<Response> => {
      const token = this.accessToken;
      if (!token) throw new Error("not signed in");
      const headers = new Headers({
        Authorization: `Bearer ${token}`,
        "X-Lugh-Client-Id": this.options.clientId,
      });
      if (this.options.env) {
        headers.set("X-Lugh-Env", this.options.env);
      }
      const init: RequestInit = { method, headers };
      if (body !== undefined) {
        headers.set("Content-Type", "application/json");
        init.body = JSON.stringify(body);
      }
      return fetch(url, init);
    };

    let res = await attempt();
    if (res.status === 401) {
      try {
        await this.refresh();
        res = await attempt();
      } catch {
        /* fall through — the original 401 is surfaced below as LughApiError */
      }
    }

    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new LughApiError(method, path, res.status, text);
    }

    const raw = await res.text();
    if (!raw) return null as T;
    return JSON.parse(raw) as T;
  }

  private async ensureFreshToken(): Promise<void> {
    const tokens = this.getTokens();
    if (!tokens?.expires_at) return;
    const skewMs = this.options.refreshSkewSeconds * 1000;
    if (Date.now() < tokens.expires_at - skewMs) return;
    if (!tokens.refresh_token) return;
    try {
      await this.refresh();
    } catch {
      /* swallowed — the next fetch will surface a 401 */
    }
  }

  // ------------------------------------------------------------------- events

  on<K extends LughAuthEvent>(event: K, callback: LughAuthEventMap[K]): this {
    this.listeners[event].push(callback);
    return this;
  }

  off<K extends LughAuthEvent>(event: K, callback: LughAuthEventMap[K]): this {
    const arr = this.listeners[event] as Array<LughAuthEventMap[K]>;
    this.listeners[event] = arr.filter((cb) => cb !== callback) as Listeners[K];
    return this;
  }

  private emit<K extends LughAuthEvent>(event: K, ...args: Parameters<LughAuthEventMap[K]>): void {
    for (const cb of this.listeners[event]) {
      try {
        (cb as (...a: unknown[]) => void)(...args);
      } catch {
        /* listener errors are swallowed */
      }
    }
  }

  // -------------------------------------------------------------- button UI

  /**
   * Injects a pre-styled `<button>` into `target`. Click triggers `signIn`.
   * `target` accepts a CSS selector or an `HTMLElement`.
   *
   * The returned handle exposes `destroy()`, which removes the button from
   * the DOM and unregisters any `onSuccess`/`onError` listeners that were
   * wired through the options.
   */
  mountButton(target: string | HTMLElement, opts: LughMountButtonOptions = {}): LughMountedButton {
    const el = typeof target === "string" ? document.querySelector<HTMLElement>(target) : target;
    if (!el) throw new Error(`mountButton: target not found (${String(target)})`);

    injectStyles();
    this.applyThemeTo(el);

    const showIcon = opts.showIcon ?? true;
    const label = opts.text ?? this.options.buttonText ?? this.messages.signInWithLugh;

    const btn = document.createElement("button");
    btn.type = "button";
    if (opts.classOverride) {
      btn.className = opts.classOverride;
    } else {
      btn.className = ["lugh-btn", opts.gradient ? "lugh-btn--gradient" : "", opts.className ?? ""]
        .filter(Boolean)
        .join(" ");
    }
    btn.innerHTML = `${showIcon ? lughMark() : ""}<span>${escapeHtml(label)}</span>`;
    const onClick = (): void => {
      void this.signIn().catch((err) => this.emit("error", toError(err)));
    };
    btn.addEventListener("click", onClick);

    const onSuccess = opts.onSuccess;
    const onError = opts.onError;
    if (onSuccess) this.on("signin", onSuccess);
    if (onError) this.on("error", onError);

    el.appendChild(btn);

    return {
      element: btn,
      destroy: (): void => {
        btn.removeEventListener("click", onClick);
        if (onSuccess) this.off("signin", onSuccess);
        if (onError) this.off("error", onError);
        btn.remove();
      },
    };
  }

  private applyThemeTo(el: HTMLElement): void {
    const root = el.closest<HTMLElement>(".lugh-root") ?? el;
    root.classList.add("lugh-root");
    if (this.options.theme) {
      root.setAttribute("data-lugh-theme", this.options.theme);
    }
    if (this.options.primaryColor) {
      root.style.setProperty("--lugh-primary", this.options.primaryColor);
      root.style.setProperty("--lugh-primary-hover", this.options.primaryColor);
    }
    root.setAttribute("lang", this.options.language);
  }
}

/** Functional alias for `LughAuth.init`. */
export const lughConnect = (options: LughAuthOptions): Promise<LughAuth> => LughAuth.init(options);

// ---------------------------------------------------------------- util helpers

function randomString(len: number): string {
  const bytes = new Uint8Array(len);
  crypto.getRandomValues(bytes);
  return base64url(bytes).slice(0, len);
}

function base64url(bytes: Uint8Array | ArrayBuffer): string {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function sha256(input: string): Promise<Uint8Array> {
  const data = new TextEncoder().encode(input);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

function decodeJwt<T = Record<string, unknown>>(token: string): T | null {
  try {
    const parts = token.split(".");
    if (parts.length < 2 || !parts[1]) return null;
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64 + "===".slice((b64.length + 3) % 4);
    return JSON.parse(atob(pad)) as T;
  } catch {
    return null;
  }
}

function escapeHtml(s: string): string {
  const map: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  };
  return s.replace(/[&<>"']/g, (c) => map[c] ?? c);
}

function toError(err: unknown): Error {
  return err instanceof Error ? err : new Error(String(err));
}

function lughMark(): string {
  return `<svg class="lugh-btn__icon" viewBox="0 0 24 24" fill="none" aria-hidden="true">
    <circle cx="12" cy="12" r="10" stroke="currentColor" stroke-width="2"/>
    <path d="M8 8v8h8" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
  </svg>`;
}

function injectStyles(): void {
  if (document.getElementById("lugh-connect-styles")) return;
  const style = document.createElement("style");
  style.id = "lugh-connect-styles";
  style.textContent = LUGH_CSS;
  document.head.appendChild(style);
}

const LUGH_CSS = `
:root {
  --lugh-primary: #5d3fd3;
  --lugh-primary-hover: #4e33b8;
  --lugh-primary-foreground: #ffffff;
  --lugh-card: #ffffff;
  --lugh-foreground: #0f1930;
  --lugh-muted: #e4e7f5;
  --lugh-muted-foreground: #6d758c;
  --lugh-border: #d1d5e8;
  --lugh-accent: #ede9ff;
  --lugh-emerald: #10b981;
  --lugh-amber: #f59e0b;
  --lugh-radius: 0.5rem;
  --lugh-font: system-ui, -apple-system, "Segoe UI", sans-serif;
  --lugh-shadow: 0 4px 12px rgba(15, 25, 48, 0.08);
}
@media (prefers-color-scheme: dark) {
  :root {
    --lugh-primary: #a3a6ff;
    --lugh-primary-hover: #8b8fff;
    --lugh-primary-foreground: #0f00a4;
    --lugh-card: #0f1930;
    --lugh-foreground: #dee5ff;
    --lugh-muted: #091328;
    --lugh-muted-foreground: #a3aac4;
    --lugh-border: rgba(64, 72, 93, 0.4);
    --lugh-accent: rgba(163, 166, 255, 0.12);
    --lugh-shadow: 0 4px 12px rgba(0, 0, 0, 0.35);
  }
}
.lugh-root[data-lugh-theme="light"] {
  --lugh-primary: #5d3fd3;
  --lugh-primary-hover: #4e33b8;
  --lugh-primary-foreground: #ffffff;
  --lugh-card: #ffffff;
  --lugh-foreground: #0f1930;
  --lugh-muted: #e4e7f5;
  --lugh-muted-foreground: #6d758c;
  --lugh-border: #d1d5e8;
  --lugh-accent: #ede9ff;
  --lugh-shadow: 0 4px 12px rgba(15, 25, 48, 0.08);
}
.lugh-root[data-lugh-theme="dark"] {
  --lugh-primary: #a3a6ff;
  --lugh-primary-hover: #8b8fff;
  --lugh-primary-foreground: #0f00a4;
  --lugh-card: #0f1930;
  --lugh-foreground: #dee5ff;
  --lugh-muted: #091328;
  --lugh-muted-foreground: #a3aac4;
  --lugh-border: rgba(64, 72, 93, 0.4);
  --lugh-accent: rgba(163, 166, 255, 0.12);
  --lugh-shadow: 0 4px 12px rgba(0, 0, 0, 0.35);
}

.lugh-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 0.5rem;
  background: var(--lugh-primary);
  color: var(--lugh-primary-foreground);
  border: 0;
  padding: 0.625rem 1.125rem;
  border-radius: var(--lugh-radius);
  font: 600 0.9rem/1.25 var(--lugh-font);
  cursor: pointer;
  transition: background 120ms ease, opacity 120ms ease, transform 120ms ease;
  user-select: none;
  text-decoration: none;
}
.lugh-btn:hover:not(:disabled) { background: var(--lugh-primary-hover); }
.lugh-btn:active:not(:disabled) { transform: translateY(1px); }
.lugh-btn:focus-visible { outline: 2px solid var(--lugh-primary); outline-offset: 2px; }
.lugh-btn:disabled { opacity: 0.55; cursor: not-allowed; }
.lugh-btn--gradient {
  background: linear-gradient(135deg, var(--lugh-primary), color-mix(in srgb, var(--lugh-primary) 70%, #000));
  box-shadow: 0 4px 14px color-mix(in srgb, var(--lugh-primary) 35%, transparent);
}
.lugh-btn--gradient:hover:not(:disabled) {
  background: linear-gradient(135deg, var(--lugh-primary-hover), color-mix(in srgb, var(--lugh-primary-hover) 70%, #000));
}
.lugh-btn__icon { width: 1.05rem; height: 1.05rem; flex-shrink: 0; }
`;
