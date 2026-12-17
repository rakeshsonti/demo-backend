import crypto from "node:crypto";
import { promisify } from "node:util";
const scrypt = promisify(crypto.scrypt);
// In memory: users are lost on restart. Replace with a database.
const users = new Map();
export async function createUser(name, email, password) {
    const salt = crypto.randomBytes(16).toString("hex");
    const hash = await scrypt(password, salt, 64);
    if (users.has(email))
        return null;
    const user = { id: crypto.randomUUID(), name, email, salt, hash };
    users.set(email, user);
    return user;
}
export async function verifyCredentials(email, password) {
    const user = users.get(email);
    if (!user)
        return null;
    const hash = await scrypt(password, user.salt, 64);
    return crypto.timingSafeEqual(hash, user.hash) ? user : null;
}
