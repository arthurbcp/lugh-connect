import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  LughAuth,
  type LughTokens,
} from "../src/index.js";

const CLIENT_ID = "my-app-test";
const REDIRECT = "https://app.example.com/callback";
const LUGH_API_URL = "https://app.lugh.digital";

function makeTokens(overrides: Partial<LughTokens> = {}): LughTokens {
  return {
    access_token: "access-1",
    refresh_token: "refresh-1",
    token_type: "Bearer",
    expires_in: 3600,
    ...overrides,
  };
}

function tokenResponse(tokens: LughTokens): Response {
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
      LughAuth.init({ redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL }),
    ).rejects.toThrow(/clientId is required/);
  });

  it("requires lughApiUrl", async () => {
    await expect(
      // @ts-expect-error intentional missing field
      LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT }),
    ).rejects.toThrow(/lughApiUrl is required/);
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
  it("stores PKCE verifier + state and redirects to /api/oauth/authorize", async () => {
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });
    await auth.signIn();

    expect(sessionStorage.getItem("lugh:pkce_verifier")).toBeTruthy();
    expect(sessionStorage.getItem("lugh:oauth_state")).toBeTruthy();

    const assign = window.location.assign as unknown as ReturnType<typeof vi.fn>;
    expect(assign).toHaveBeenCalledTimes(1);
    const url = new URL(assign.mock.calls[0]![0] as string);
    expect(url.origin + url.pathname).toBe(`${LUGH_API_URL}/api/oauth/authorize`);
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

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });

    expect(auth.bootstrapError).toBeNull();
    expect(auth.isSignedIn).toBe(true);
    expect(auth.accessToken).toBe("access-1");

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, req] = fetchMock.mock.calls[0]!;
    expect(url).toBe(`${LUGH_API_URL}/api/oauth/token`);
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

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });

    expect(auth.bootstrapError?.message).toMatch(/state mismatch/);
    expect(auth.isSignedIn).toBe(false);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("captures missing PKCE verifier as bootstrapError", async () => {
    sessionStorage.setItem("lugh:oauth_state", "state-xyz");
    setUrl("/callback?code=abc&state=state-xyz");

    vi.stubGlobal("fetch", vi.fn());
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });

    expect(auth.bootstrapError?.message).toMatch(/missing PKCE verifier/);
    expect(auth.isSignedIn).toBe(false);
  });

  it("surfaces authorize server errors from the callback URL", async () => {
    setUrl("/callback?error=access_denied&error_description=user%20cancelled");
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });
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

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });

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

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });
    const signout = vi.fn();
    auth.on("signout", signout);

    await expect(auth.refresh()).rejects.toThrow(/token endpoint 400/);
    expect(auth.isSignedIn).toBe(false);
    expect(signout).toHaveBeenCalledTimes(1);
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

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });
    await auth.signOut();

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const revokedLughTokens = fetchMock.mock.calls.map((call) => {
      const init = call[1] as RequestInit;
      return new URLSearchParams(init.body as string).get("token");
    });
    expect(revokedLughTokens.sort()).toEqual(["access-1", "refresh-1"]);
    expect(auth.isSignedIn).toBe(false);
  });

  it("skips revoke when { revoke: false }", async () => {
    sessionStorage.setItem(
      "lugh:tokens",
      JSON.stringify({ ...makeTokens(), expires_at: Date.now() + 3_600_000 }),
    );
    const fetchMock: FetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);

    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });
    await auth.signOut({ revoke: false });

    expect(fetchMock).not.toHaveBeenCalled();
    expect(auth.isSignedIn).toBe(false);
  });
});

describe("mountButton", () => {
  it("returns a handle with destroy() that removes the button and unregisters listeners", async () => {
    const auth = await LughAuth.init({ clientId: CLIENT_ID, redirectUri: REDIRECT, lughApiUrl: LUGH_API_URL });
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
