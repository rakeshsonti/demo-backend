import type { RequestHandler } from "express";
import { TOKEN_COOKIE, verifyToken } from "../services/jwt.service.js";

// Accepts either a JWT cookie or an OAuth session.
export const requireAuth: RequestHandler = async (req, res, next) => {
  const token = req.cookies?.[TOKEN_COOKIE];
  const user = (token && (await verifyToken(token))?.user) || req.session.user;
  if (!user) return void res.status(401).json({ error: "Not authenticated" });
  res.locals.user = user;
  next();
};