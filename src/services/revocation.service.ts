import { redis } from "./redis.service.js";
import { revokeAllRefreshTokens } from "./refresh.service.js";

const denyKey = (jti: string) => `deny:${jti}`;
const versionKey = (userId: string) => `user:${userId}:tv`;

// Block one access token until it would have expired anyway, then Redis deletes the entry.
export async function denylistToken(jti: string, exp: number): Promise<void> {
  const ttl = exp - Math.floor(Date.now() / 1000);
  if (ttl > 0) await redis.set(denyKey(jti), "1", { EX: ttl });
}

export async function isDenylisted(jti: string): Promise<boolean> {
  return (await redis.exists(denyKey(jti))) === 1;
}

export async function getTokenVersion(userId: string): Promise<number> {
  return Number(await redis.get(versionKey(userId))) || 0;
}

// User-level kill switch: every token issued before this call stops working.
export async function revokeUser(userId: string): Promise<void> {
  await Promise.all([redis.incr(versionKey(userId)), revokeAllRefreshTokens(userId)]);
}