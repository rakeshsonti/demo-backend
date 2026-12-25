import crypto from "node:crypto";
import { config } from "../config.js";
import type { OAuthTokenResponse, UserProfile } from "../types.js";

const { oauth } = config;

export const createState = () => crypto.randomBytes(16).toString("hex");

// PKCE: the verifier stays on our server; only its SHA-256 hash goes through the browser.
export function createPkce() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge };
}

export function buildAuthorizationUrl(state: string, codeChallenge: string): string {
  const params = new URLSearchParams({
    response_type: "code",
    client_id: oauth.clientId,
    redirect_uri: oauth.redirectUri,
    scope: "read:user user:email",
    state,
    code_challenge: codeChallenge,
    code_challenge_method: "S256",
  });
  return `${oauth.authorizationUrl}?${params}`;
}

export async function exchangeCode(code: string, codeVerifier: string): Promise<string | null> {
  const res = await fetch(oauth.tokenUrl, {
    method: "POST",
    headers: { Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      code_verifier: codeVerifier,
      redirect_uri: oauth.redirectUri,
      client_id: oauth.clientId,
      client_secret: oauth.clientSecret,
    }),
  });
  const data = (await res.json()) as OAuthTokenResponse;
  return res.ok && data.access_token ? data.access_token : null;
}

export async function fetchUserInfo(token: string): Promise<UserProfile | null> {
  const res = await fetch(oauth.userInfoUrl, {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
  });
  if (!res.ok) return null;
  return { ...((await res.json()) as UserProfile), authProvider: "github" };
}