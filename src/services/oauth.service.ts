import crypto from "node:crypto";
import { config } from "../config.js";
import type { OAuthTokenResponse, UserProfile } from "../types.js";

const { oauth } = config;

export const createState = () => crypto.randomBytes(16).toString("hex");

export function buildAuthorizationUrl(state: string): string {
  const params = new URLSearchParams({
    response_type: "code",
    client_id: oauth.clientId,
    redirect_uri: oauth.redirectUri,
    scope: "read:user user:email",
    state,
  });
  return `${oauth.authorizationUrl}?${params}`;
}

export async function exchangeCode(code: string): Promise<string | null> {
  const res = await fetch(oauth.tokenUrl, {
    method: "POST",
    headers: { Accept: "application/json" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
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