import type { CookieOptions } from "express";
import jwt from "jsonwebtoken";
import { config } from "../config.js";
import type { UserProfile } from "../types.js";

export const TOKEN_COOKIE = "access_token";
export const cookieOptions: CookieOptions = {
  httpOnly: true,
  secure: config.isProduction,
  sameSite: "lax",
};

export const signToken = (user: { id: string; name: string; email: string }) =>
  jwt.sign({ name: user.name, email: user.email }, config.jwtSecret, {
    subject: user.id,
    expiresIn: "15m",
    algorithm: "HS256",
  });

export function verifyToken(token: string): UserProfile | null {
  try {
    const p = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] });
    if (typeof p === "string") return null;
    return { sub: p.sub, name: p.name, email: p.email, authProvider: "jwt" };
  } catch {
    return null;
  }
}