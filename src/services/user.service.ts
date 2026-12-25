import crypto from "node:crypto";
import { promisify } from "node:util";

const scrypt = promisify(crypto.scrypt) as (p: string, s: string, len: number) => Promise<Buffer>;

interface StoredUser { id: string; name: string; email: string; salt: string; hash: Buffer }

// In memory: users are lost on restart. Replace with a database.
const users = new Map<string, StoredUser>();

export async function createUser(name: string, email: string, password: string) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = await scrypt(password, salt, 64);
  if (users.has(email)) return null;
  const user = { id: crypto.randomUUID(), name, email, salt, hash };
  users.set(email, user);
  return user;
}

export const findUserByEmail = (email: string) => users.get(email.toLowerCase()) ?? null;

export async function verifyCredentials(email: string, password: string) {
  const user = users.get(email);
  if (!user) return null;
  const hash = await scrypt(password, user.salt, 64);
  return crypto.timingSafeEqual(hash, user.hash) ? user : null;
}