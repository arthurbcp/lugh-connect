/**
 * lugh-connect — cliente OAuth2 (authorization_code + PKCE) para o lugh-api.
 *
 * Integração mínima:
 *
 * ```ts
 * import { LughAuth } from "lugh-connect";
 *
 * const auth = await LughAuth.init({
 *   clientId: "meu-app-ccb3y7",
 * });
 *
 * if (auth.isSignedIn) {
 *   console.log("logado como", auth.user?.sub);
 * } else {
 *   auth.mountButton("#login");
 * }
 *
 * // Chamadas para sua API (refresh automático incluído):
 * const res = await auth.fetchWithAuth("/api/protected");
 * ```
 */

import {
  DEFAULT_LANGUAGE,
  getMessages,
  type LughLanguage,
  type LughMessages,
} from "./i18n.js";

export {
  SUPPORTED_LANGUAGES,
  DEFAULT_LANGUAGE,
  getMessages,
  isSupportedLanguage,
  type LughLanguage,
  type LughMessages,
} from "./i18n.js";

export type LughTheme = "light" | "dark";

export interface LughAuthOptions {
  /** ID do client OAuth registrado no lugh-api. */
  clientId: string;
  /**
   * URL de retorno do fluxo OAuth. Precisa estar registrada no client do
   * lugh-api byte-a-byte. Default: a URL da página atual (origin + pathname).
   */
  redirectUri?: string;
  /** Scopes separados por espaço. Default: "openid profile offline_access". */
  scope?: string;
  /** Quanto antes do `exp` (em segundos) o refresh é disparado. Default: 60. */
  refreshSkewSeconds?: number;
  /** Idioma da UI (pt/en/es). Default: "en". */
  language?: LughLanguage;
  /** Tema visual aplicado via `data-lugh-theme`. Default: segue o sistema. */
  theme?: LughTheme;
  /** Sobrescreve a cor primária do design system (ex: "#5d3fd3"). */
  primaryColor?: string;
  /** Texto do botão — sobrescreve a tradução padrão. */
  buttonText?: string;
}

export interface Tokens {
  access_token: string;
  refresh_token?: string;
  expires_in: number;
  token_type: string;
  scope?: string;
  /** Preenchido pela lib no momento do armazenamento (epoch ms). */
  expires_at?: number;
}

export interface UserClaims {
  sub: string;
  iss: string;
  exp: number;
  iat?: number;
  client_id?: string;
  scope?: string;
  [key: string]: unknown;
}

export type LughAuthEvent = "signin" | "signout" | "refresh" | "error";

export interface LughAuthEventMap {
  signin: (tokens: Tokens) => void;
  signout: () => void;
  refresh: (tokens: Tokens) => void;
  error: (err: Error) => void;
}

interface MountButtonOptions {
  text?: string;
  /** Adiciona classes extras ao botão padrão. */
  className?: string;
  /** Substitui totalmente a classe CSS — útil para estilos próprios. */
  classOverride?: string;
  /** Mostra o ícone do Lugh antes do texto. Default: true. */
  showIcon?: boolean;
  /** Usa o variant com gradiente (estilo "call to action"). */
  gradient?: boolean;
  onSuccess?: (tokens: Tokens) => void;
  onError?: (err: Error) => void;
}

const STORAGE_KEYS = {
  verifier: "lugh:pkce_verifier",
  state: "lugh:oauth_state",
  tokens: "lugh:tokens",
} as const;

const AUTH_BASE = "https://api.lugh.digital";

const DEFAULTS: Required<
  Omit<LughAuthOptions, "clientId" | "redirectUri" | "theme" | "primaryColor" | "buttonText">
> = {
  scope: "openid profile offline_access",
  refreshSkewSeconds: 60,
  language: DEFAULT_LANGUAGE,
};

type Listeners = {
  [K in LughAuthEvent]: Array<LughAuthEventMap[K]>;
};

// Coalesces concurrent callback exchanges. React Strict Mode (and any
// double-mount pattern) fires `LughAuth.init` twice on the same `?code`
// URL; the first /token POST succeeds and the server drops the PKCE
// session, so the second POST fails with `invalid_grant ... PKCE not
// found`. Shared promise ensures a single network exchange per `?code`.
let inflightCallback: Promise<Tokens> | null = null;

interface ResolvedOptions {
  clientId: string;
  redirectUri: string;
  scope: string;
  refreshSkewSeconds: number;
  language: LughLanguage;
  theme: LughTheme | undefined;
  primaryColor: string | undefined;
  buttonText: string | undefined;
}

export class LughAuth {
  private readonly options: ResolvedOptions;
  private refreshTimer: ReturnType<typeof setTimeout> | null = null;
  private inflightRefresh: Promise<Tokens> | null = null;
  private listeners: Listeners = {
    signin: [],
    signout: [],
    refresh: [],
    error: [],
  };

  /**
   * Se o bootstrap (troca do code por tokens ou erro vindo do authorize server)
   * falhou, fica guardado aqui para o consumidor inspecionar após `init`.
   */
  bootstrapError: Error | null = null;

  /**
   * Cria a instância, processa o callback se a URL tiver `?code`, e agenda o
   * auto-refresh. Use este factory em vez de `new LughAuth(...)` — ele espera
   * o bootstrap terminar antes de retornar, então no próximo tick você já sabe
   * se o usuário está logado.
   */
  static async init(options: LughAuthOptions): Promise<LughAuth> {
    const instance = new LughAuth(options);
    await instance.bootstrap();
    return instance;
  }

  private constructor(options: LughAuthOptions) {
    if (typeof window === "undefined") {
      throw new Error("LughAuth roda apenas no browser");
    }
    if (!options?.clientId) throw new Error("LughAuth: clientId é obrigatório");

    this.options = {
      clientId: options.clientId,
      redirectUri: options.redirectUri ?? window.location.origin + window.location.pathname,
      scope: options.scope ?? DEFAULTS.scope,
      refreshSkewSeconds: options.refreshSkewSeconds ?? DEFAULTS.refreshSkewSeconds,
      language: options.language ?? DEFAULTS.language,
      theme: options.theme,
      primaryColor: options.primaryColor,
      buttonText: options.buttonText,
    };
  }

  // -------------------------------------------------------------- language

  /** Idioma atual usado pela UI do botão. */
  get language(): LughLanguage {
    return this.options.language;
  }

  /** Troca o idioma em runtime. Botões já montados devem ser re-renderizados. */
  setLanguage(language: LughLanguage): void {
    this.options.language = language;
  }

  /** Mensagens traduzidas para o idioma atual. */
  get messages(): LughMessages {
    return getMessages(this.options.language);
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

  get user(): UserClaims | null {
    const token = this.accessToken;
    return token ? decodeJwt<UserClaims>(token) : null;
  }

  getTokens(): Tokens | null {
    const raw = sessionStorage.getItem(STORAGE_KEYS.tokens);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as Tokens;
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

    window.location.assign(`${AUTH_BASE}/oauth2/auth?${params.toString()}`);
  }

  async signOut({ revoke = true }: { revoke?: boolean } = {}): Promise<void> {
    this.clearRefreshTimer();
    const tokens = this.getTokens();
    if (revoke && tokens?.access_token) {
      try {
        const body = new URLSearchParams({
          token: tokens.access_token,
          client_id: this.options.clientId,
        });
        await fetch(`${AUTH_BASE}/oauth2/revoke`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body,
        });
      } catch {
        /* best-effort */
      }
    }
    sessionStorage.removeItem(STORAGE_KEYS.tokens);
    this.emit("signout");
  }

  async handleCallback(): Promise<Tokens> {
    const url = new URL(window.location.href);
    const error = url.searchParams.get("error");
    if (error) {
      const desc = url.searchParams.get("error_description") ?? "";
      this.cleanUrl(url);
      throw new Error(`${error}: ${desc}`);
    }

    const code = url.searchParams.get("code");
    const state = url.searchParams.get("state");
    if (!code) throw new Error("nenhum authorization code na URL");

    const expectedState = sessionStorage.getItem(STORAGE_KEYS.state);
    if (!expectedState || state !== expectedState) {
      throw new Error("state não confere — possível CSRF");
    }
    const verifier = sessionStorage.getItem(STORAGE_KEYS.verifier);
    if (!verifier) throw new Error("PKCE verifier ausente");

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
   * Força um refresh agora. Requests concorrentes compartilham a mesma Promise
   * — chamar várias vezes não vai disparar vários POSTs ao token endpoint.
   */
  refresh(): Promise<Tokens> {
    if (this.inflightRefresh) return this.inflightRefresh;
    this.inflightRefresh = this.doRefresh().finally(() => {
      this.inflightRefresh = null;
    });
    return this.inflightRefresh;
  }

  private async doRefresh(): Promise<Tokens> {
    const tokens = this.getTokens();
    if (!tokens?.refresh_token) throw new Error("sem refresh_token");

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

  private async exchange(params: Record<string, string>): Promise<Tokens> {
    const res = await fetch(`${AUTH_BASE}/oauth2/token`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams(params),
    });
    if (!res.ok) {
      const detail = await res.text();
      throw new Error(`token endpoint ${res.status}: ${detail}`);
    }
    const raw = (await res.json()) as Tokens;
    const enriched: Tokens = {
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

  // --------------------------------------------------------- protected fetch

  /**
   * Igual a `fetch`, mas:
   * - garante que o access token está fresco (refresh preventivo se perto do exp),
   * - adiciona `Authorization: Bearer ...`,
   * - em caso de 401, tenta um refresh e retenta uma vez.
   */
  async fetchWithAuth(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
    await this.ensureFreshToken();

    const attempt = async (): Promise<Response> => {
      const token = this.accessToken;
      if (!token) throw new Error("não autenticado");
      const headers = new Headers(init.headers);
      headers.set("Authorization", `Bearer ${token}`);
      return fetch(input, { ...init, headers });
    };

    const res = await attempt();
    if (res.status !== 401) return res;

    try {
      await this.refresh();
    } catch {
      return res;
    }
    return attempt();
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
      /* swallowed — próximo fetch reportará 401 */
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
        /* ignora erro de listener */
      }
    }
  }

  // -------------------------------------------------------------- button UI

  /**
   * Injeta um `<button>` pré-estilizado dentro do target. Click dispara `signIn`.
   * `target` aceita seletor CSS ou elemento.
   */
  mountButton(target: string | HTMLElement, opts: MountButtonOptions = {}): HTMLButtonElement {
    const el = typeof target === "string" ? document.querySelector<HTMLElement>(target) : target;
    if (!el) throw new Error(`mountButton: target não encontrado (${String(target)})`);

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
    btn.addEventListener("click", () => {
      void this.signIn().catch((err) => this.emit("error", toError(err)));
    });

    if (opts.onSuccess) this.on("signin", opts.onSuccess);
    if (opts.onError) this.on("error", opts.onError);

    el.appendChild(btn);
    return btn;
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

/** Alias funcional para `LughAuth.init`. */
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
