import crypto from "node:crypto";

export const REFRESH_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days

interface TokenUser { id: string; name: string; email: string }

// In memory: replace with Redis or a database.
const tokens = new Map<string, { user: TokenUser; expiresAt: number }>();
const hash = (t: string) => crypto.createHash("sha256").update(t).digest("hex");

export function createRefreshToken({ id, name, email }: TokenUser): string {
  const token = crypto.randomBytes(32).toString("hex");
  tokens.set(hash(token), { user: { id, name, email }, expiresAt: Date.now() + REFRESH_TTL_MS });
  return token;
}

// Single use: the token is removed as soon as it is read.
export function consumeRefreshToken(token: string): TokenUser | null {
  const key = hash(token);
  const entry = tokens.get(key);
  tokens.delete(key);
  return entry && entry.expiresAt > Date.now() ? entry.user : null;
}