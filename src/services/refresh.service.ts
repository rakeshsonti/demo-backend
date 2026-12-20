import crypto from "node:crypto";
import { redis } from "./redis.service.js";

export const REFRESH_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
export const REFRESH_TTL_MS = REFRESH_TTL_SECONDS * 1000;

interface TokenUser { id: string; name: string; email: string }

const hash = (t: string) => crypto.createHash("sha256").update(t).digest("hex");
const tokenKey = (h: string) => `refresh:${h}`;
const userKey = (id: string) => `user:${id}:refresh`;

export async function createRefreshToken({ id, name, email }: TokenUser): Promise<string> {
  const token = crypto.randomBytes(32).toString("hex");
  const h = hash(token);
  await redis
    .multi()
    .set(tokenKey(h), JSON.stringify({ id, name, email }), { EX: REFRESH_TTL_SECONDS })
    .sAdd(userKey(id), h)
    .expire(userKey(id), REFRESH_TTL_SECONDS)
    .exec();
  return token;
}

// Single use: GETDEL reads and deletes in one step.
export async function consumeRefreshToken(token: string): Promise<TokenUser | null> {
  const h = hash(token);
  const raw = await redis.getDel(tokenKey(h));
  if (!raw) return null;
  const user = JSON.parse(raw) as TokenUser;
  await redis.sRem(userKey(user.id), h);
  return user;
}

export async function revokeAllRefreshTokens(userId: string): Promise<void> {
  const hashes = await redis.sMembers(userKey(userId));
  if (hashes.length) await redis.del(hashes.map(tokenKey));
  await redis.del(userKey(userId));
}