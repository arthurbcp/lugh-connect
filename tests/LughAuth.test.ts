import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_LUGH_API_URL,
  LughApiError,
  LughAuth,
  type Tokens,
} from "../src/index.js";

const CLIENT_ID = "my-app-test";
const REDIRECT = "https://app.example.com/callback";

function makeTokens(overrides: Partial<Tokens> = {}): Tokens {
  return {
    access_token: "access-1",
    refresh_token: "refresh-1",
    token_type: "Bearer",
    expires_in: 3600,
    scope: "openid profile offline_access",
    ...overrides,
  };
}

function tokenResponse(tokens: Tokens): Response {
  return new Response(JSON.stringify(tokens), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

type FetchMock = ReturnType<typeof vi.fn<typeof fetch>>;

function setUrl(href: string): void {
  // happy-dom allows assignment but we want to avoid navigation side effects,
  // so we drop the query/hash through history instead.
  const url = new URL(href, "https://app.example.com/callback");
  window.history.replaceState({}, "", url.pathname + url.search + url.hash);
}

beforeEach(() => {
  sessionStorage.clear();
  setUrl("/callback");
  // Stub navigation so signIn() doesn't actually reload happy-dom.
  vi.spyOn(window.location, "assign").mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

describe("constructor / options", () => {
  it("requires clientId", async () => {
    await expect(
      // @ts-expect-error intentional missing field
      LughAuth.init({ redirectUri: REDIRECT }),
    ).rejects.toThrow(/clientId is required/);
  });

  it("defaults lughApiUrl to https://api.lugh.digital", async () => {
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    expect(auth.lughApiUrl).toBe(DEFAULT_LUGH_API_URL);
  });

  it("strips trailing slash from lughApiUrl", async () => {
    const auth = await LughAuth.init({
      clientId: CLIENT_ID,
      redirectUri: REDIRECT,
      lughApiUrl: "https://api.staging.lugh.digital///",
    });
    expect(auth.lughApiUrl).toBe("https://api.staging.lugh.digital");
  });
});

describe("signIn", () => {
  it("stores PKCE verifier + state and redirects to /oauth2/auth", async () => {
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    await auth.signIn();

    expect(sessionStorage.getItem("lugh:pkce_verifier")).toBeTruthy();
    expect(sessionStorage.getItem("lugh:oauth_state")).toBeTruthy();

    const assign = window.location.assign as unknown as ReturnType<typeof vi.fn>;
    expect(assign).toHaveBeenCalledTimes(1);
    const url = new URL(assign.mock.calls[0]![0] as string);
    expect(url.origin + url.pathname).toBe(`${DEFAULT_LUGH_API_URL}/oauth2/auth`);
    expect(url.searchParams.get("client_id")).toBe(CLIENT_ID);
    expect(url.searchParams.get("redirect_uri")).toBe(REDIRECT);
    expect(url.searchParams.get("response_type")).toBe("code");
    expect(url.searchParams.get("code_challenge_method")).toBe("S256");
    expect(url.searchParams.get("code_challenge")).toBeTruthy();
    expect(url.searchParams.get("state")).toBe(sessionStorage.getItem("lugh:oauth_state"));
  });
});

describe("handleCallback (via init)", () => {
  it("exchanges code for tokens and stores them", async () => {
    sessionStorage.setItem("lugh:oauth_state", "state-xyz");
    sessionStorage.setItem("lugh:pkce_verifier", "verifier-xyz");
    setUrl("/callback?code=abc123&state=state-xyz");

    const fetchMock: FetchMock = vi.fn(async () => tokenResponse(makeTokens()));
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });

    expect(auth.bootstrapError).toBeNull();
    expect(auth.isSignedIn).toBe(true);
    expect(auth.accessToken).toBe("access-1");

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, req] = fetchMock.mock.calls[0]!;
    expect(url).toBe(`${DEFAULT_LUGH_API_URL}/oauth2/token`);
    const body = new URLSearchParams((req as RequestInit).body as string);
    expect(body.get("grant_type")).toBe("authorization_code");
    expect(body.get("code")).toBe("abc123");
    expect(body.get("code_verifier")).toBe("verifier-xyz");

    // Callback params stripped from the URL
    expect(window.location.search).toBe("");
    // One-shot PKCE material cleared
    expect(sessionStorage.getItem("lugh:pkce_verifier")).toBeNull();
    expect(sessionStorage.getItem("lugh:oauth_state")).toBeNull();
  });

  it("captures state mismatch as bootstrapError", async () => {
    sessionStorage.setItem("lugh:oauth_state", "state-xyz");
    sessionStorage.setItem("lugh:pkce_verifier", "verifier-xyz");
    setUrl("/callback?code=abc&state=WRONG");

    const fetchMock: FetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });

    expect(auth.bootstrapError?.message).toMatch(/state mismatch/);
    expect(auth.isSignedIn).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("captures missing PKCE verifier as bootstrapError", async () => {
    sessionStorage.setItem("lugh:oauth_state", "state-xyz");
    setUrl("/callback?code=abc&state=state-xyz");

    vi.stubGlobal("fetch", vi.fn());
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });

    expect(auth.bootstrapError?.message).toMatch(/missing PKCE verifier/);
    expect(auth.isSignedIn).toBe(false);
  });

  it("surfaces authorize server errors from the callback URL", async () => {
    setUrl("/callback?error=access_denied&error_description=user%20cancelled");
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    expect(auth.bootstrapError?.message).toMatch(/access_denied/);
    expect(auth.bootstrapError?.message).toMatch(/user cancelled/);
  });
});

describe("refresh", () => {
  it("coalesces concurrent refresh calls into a single token POST", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 10_000 }),
    );

    const fetchMock: FetchMock = vi.fn(
      async () => tokenResponse(makeTokens({ access_token: "access-2", refresh_token: "refresh-2" })),
    );
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });

    const [a, b, c] = await Promise.all([auth.refresh(), auth.refresh(), auth.refresh()]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(a.access_token).toBe("access-2");
    expect(b).toBe(a);
    expect(c).toBe(a);
  });

  it("clears tokens and emits signout when refresh fails", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 10_000 }),
    );

    const fetchMock: FetchMock = vi.fn(
      async () => new Response("nope", { status: 400 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    const signout = vi.fn();
    auth.on("signout", signout);

    await expect(auth.refresh()).rejects.toThrow(/token endpoint 400/);
    expect(auth.isSignedIn).toBe(false);
    expect(signout).toHaveBeenCalledTimes(1);
  });
});

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

describe("auth.api.credits", () => {
  it("GET /credits attaches the Authorization header and parses the balance", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );

    const fetchMock: FetchMock = vi.fn(async () => jsonResponse({ balance: 42 }));
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    const balance = await auth.api.credits.balance();

    expect(balance).toEqual({ balance: 42 });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe(`${DEFAULT_LUGH_API_URL}/credits`);
    expect((init as RequestInit).method).toBe("GET");
    const headers = new Headers((init as RequestInit).headers);
    expect(headers.get("Authorization")).toBe("Bearer access-1");
  });

  it("GET /credits/breakdown returns null when the server returns the literal null", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );

    const fetchMock: FetchMock = vi.fn(
      async () => new Response("null", { status: 200, headers: { "Content-Type": "application/json" } }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    const breakdown = await auth.api.credits.breakdown();
    expect(breakdown).toBeNull();
  });

  it("PUT /credits/consume serializes the body and sends JSON", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );

    const fetchMock: FetchMock = vi.fn(async () => jsonResponse({ ok: true }));
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    const result = await auth.api.credits.consume({
      amount: 5,
      action: "generate-image",
      publicToken: "pt-xyz",
    });

    expect(result).toEqual({ ok: true });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe(`${DEFAULT_LUGH_API_URL}/credits/consume`);
    expect((init as RequestInit).method).toBe("PUT");
    const headers = new Headers((init as RequestInit).headers);
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(headers.get("Authorization")).toBe("Bearer access-1");
    expect(JSON.parse((init as RequestInit).body as string)).toEqual({
      amount: 5,
      action: "generate-image",
      publicToken: "pt-xyz",
    });
  });

  it("refreshes once and retries on a 401", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );

    const fetchMock: FetchMock = vi.fn();
    // 1st call: GET /credits → 401
    // 2nd call: /oauth2/token refresh → rotated access token
    // 3rd call: retried GET /credits → 200
    fetchMock
      .mockResolvedValueOnce(new Response("unauth", { status: 401 }))
      .mockResolvedValueOnce(
        tokenResponse(makeTokens({ access_token: "access-rotated" })),
      )
      .mockResolvedValueOnce(jsonResponse({ balance: 7 }));
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    const balance = await auth.api.credits.balance();

    expect(balance).toEqual({ balance: 7 });
    expect(fetchMock).toHaveBeenCalledTimes(3);
    const finalHeaders = new Headers(
      (fetchMock.mock.calls[2]![1] as RequestInit).headers,
    );
    expect(finalHeaders.get("Authorization")).toBe("Bearer access-rotated");
  });

  it("throws LughApiError with the original 401 when the refresh fails", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );

    const fetchMock: FetchMock = vi.fn();
    fetchMock
      .mockResolvedValueOnce(new Response("unauth", { status: 401 }))
      .mockResolvedValueOnce(new Response("revoked", { status: 400 }));
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    await expect(auth.api.credits.balance()).rejects.toBeInstanceOf(LughApiError);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("throws LughApiError on non-2xx with the status and body attached", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );

    const fetchMock: FetchMock = vi.fn(
      async () => new Response("insufficient", { status: 402 }),
    );
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    const err = await auth.api.credits
      .consume({ amount: 1, action: "x", publicToken: "pt" })
      .then(
        () => null,
        (e: unknown) => e,
      );

    expect(err).toBeInstanceOf(LughApiError);
    expect((err as LughApiError).status).toBe(402);
    expect((err as LughApiError).body).toBe("insufficient");
  });
});

describe("signOut", () => {
  it("revokes both refresh and access tokens", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );

    const fetchMock: FetchMock = vi.fn(async () => new Response("", { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    await auth.signOut();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const revokedTokens = fetchMock.mock.calls.map((call) => {
      const init = call[1] as RequestInit;
      return new URLSearchParams(init.body as string).get("token");
    });
    expect(revokedTokens.sort()).toEqual(["access-1", "refresh-1"]);
    expect(auth.isSignedIn).toBe(false);
  });

  it("skips revoke when { revoke: false }", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );
    const fetchMock: FetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    await auth.signOut({ revoke: false });

    expect(fetchMock).not.toHaveBeenCalled();
    expect(auth.isSignedIn).toBe(false);
  });
});

describe("mountButton", () => {
  it("returns a handle with destroy() that removes the button and unregisters listeners", async () => {
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT });
    const container = document.createElement("div");
    container.id = "login";
    document.body.appendChild(container);

    const onSuccess = vi.fn();
    const onError = vi.fn();
    const mounted = auth.mountButton("#login", { onSuccess, onError });

    expect(mounted.element).toBeInstanceOf(HTMLButtonElement);
    expect(container.contains(mounted.element)).toBe(true);

    mounted.destroy();

    expect(container.contains(mounted.element)).toBe(false);
    // After destroy, emitting signin should not call the former onSuccess.
    (auth as unknown as {
      emit: (ev: string, ...args: unknown[]) => void;
    }).emit("signin", makeTokens());
    expect(onSuccess).not.toHaveBeenCalled();

    container.remove();
  });
});
