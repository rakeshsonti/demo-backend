import crypto from "node:crypto";
import { Router, type Request, type RequestHandler, type Response } from "express";
import { config } from "../config.js";
import * as oauth from "../services/oauth.service.js";
import * as users from "../services/user.service.js";
import { TOKEN_COOKIE, cookieOptions, signToken, verifyToken } from "../services/jwt.service.js";
import { denylistToken, revokeUser } from "../services/revocation.service.js";
import { enqueueWelcomeEmail } from "../queues/email.queue.js";
import { requireAuth } from "../middleware/auth.middleware.js";
import { REFRESH_TTL_MS, consumeRefreshToken, createRefreshToken } from "../services/refresh.service.js";

export const authRouter = Router();

const fail = (res: Response, error: string) =>
  res.redirect(`${config.frontendUrl}?error=${encodeURIComponent(error)}`);

const text = (v: unknown) => (typeof v === "string" ? v.trim() : "");

const REFRESH_COOKIE = "refresh_token";
const refreshOptions = { ...cookieOptions, path: "/auth" }; // sent only to /auth routes

async function issueTokens(res: Response, user: { id: string; name: string; email: string }) {
  res.cookie(TOKEN_COOKIE, await signToken(user), { ...cookieOptions, maxAge: 15 * 60 * 1000 });
  res.cookie(REFRESH_COOKIE, await createRefreshToken(user), { ...refreshOptions, maxAge: REFRESH_TTL_MS });
  return res;
}

async function clearTokens(req: Request, res: Response) {
  const token = req.cookies?.[REFRESH_COOKIE];
  if (token) await consumeRefreshToken(token); // revoke on the server
  res.clearCookie(TOKEN_COOKIE, cookieOptions);
  res.clearCookie(REFRESH_COOKIE, refreshOptions);
}

authRouter.post("/auth/refresh", async (req, res) => {
  const token = req.cookies?.[REFRESH_COOKIE];
  const user = token ? await consumeRefreshToken(token) : null;
  if (!user) return void res.status(401).json({ error: "Session expired" });
  (await issueTokens(res, user)).json({ message: "Refreshed" });
});

authRouter.post("/auth/register", async (req, res) => {
  const name = text(req.body?.name);
  const email = text(req.body?.email).toLowerCase();
  const password: unknown = req.body?.password;
  if (!name || !email.includes("@") || typeof password !== "string" || password.length < 8) {
    return void res.status(400).json({ error: "Enter a name, a valid email and a password of 8+ characters" });
  }
  const user = await users.createUser(name, email, password);
  if (!user) return void res.status(409).json({ error: "Email already registered" });
  // Fire and forget: registration must not fail or wait because of the email.
  enqueueWelcomeEmail({ userId: user.id, name: user.name, email: user.email }).catch((err) =>
    console.error("Could not queue welcome email:", err.message)
  );
  (await issueTokens(res, user)).status(201).json({ message: "Registered" });
});

authRouter.post("/auth/login", async (req, res) => {
  const email = text(req.body?.email).toLowerCase();
  const password: unknown = req.body?.password;
  const user = typeof password === "string" ? await users.verifyCredentials(email, password) : null;
  if (!user) return void res.status(401).json({ error: "Invalid email or password" });
  (await issueTokens(res, user)).json({ message: "Logged in" });
});

authRouter.get("/auth/login", (req, res) => {
  const state = oauth.createState();
  req.session.oauthState = state;
  const { verifier, challenge } = oauth.createPkce();
  req.session.pkceVerifier = verifier;
  res.redirect(oauth.buildAuthorizationUrl(state, challenge));
});

authRouter.get("/auth/callback", async (req, res) => {
  const { code, state, error } = req.query;
  if (typeof error === "string") return fail(res, error);
  if (typeof state !== "string" || state !== req.session.oauthState) return fail(res, "invalid_state");
  delete req.session.oauthState;
  const verifier = req.session.pkceVerifier;
  delete req.session.pkceVerifier;
  if (!verifier) return fail(res, "missing_verifier");
  if (typeof code !== "string") return fail(res, "missing_code");

  try {
    const token = await oauth.exchangeCode(code, verifier);
    if (!token) return fail(res, "token_exchange_failed");
    const user = await oauth.fetchUserInfo(token);
    if (!user) return fail(res, "userinfo_failed");
    await clearTokens(req, res);
    // New session ID on login prevents session fixation.
    req.session.regenerate((err) => {
      if (err) return fail(res, "server_error");
      req.session.user = user;
      res.redirect(config.frontendUrl);
    });
  } catch {
    fail(res, "server_error");
  }
});

// Ends the browser session: server-side refresh token, session and both cookies.
async function endSession(req: Request, res: Response) {
  await clearTokens(req, res);
  res.clearCookie("connect.sid");
  await new Promise<void>((resolve) => req.session.destroy(() => resolve()));
}

authRouter.post("/auth/logout", async (req, res) => {
  const token = req.cookies?.[TOKEN_COOKIE];
  const verified = token ? await verifyToken(token) : null;
  if (verified) await denylistToken(verified.jti, verified.exp); // old access token dies now
  await endSession(req, res);
  res.json({ message: "Logged out" });
});

// Account owner: "log out everywhere" for every device.
authRouter.post("/auth/revoke-all", requireAuth, async (req, res) => {
  const { sub, authProvider } = res.locals.user;
  if (authProvider === "jwt" && sub) {
    await revokeUser(sub);
    console.warn(`[audit] user ${sub} revoked all their tokens`);
  }
  await endSession(req, res);
  res.json({ message: "All sessions revoked" });
});

const requireAdminKey: RequestHandler = (req, res, next) => {
  const key = config.adminApiKey;
  const sent = req.header("x-admin-key") ?? "";
  const ok = key && sent.length === key.length && crypto.timingSafeEqual(Buffer.from(sent), Buffer.from(key));
  if (!ok) return void res.status(403).json({ error: "Forbidden" });
  next();
};

// Admin or support: cut off a user whose token was stolen.
authRouter.post("/admin/revoke-user", requireAdminKey, async (req, res) => {
  const email = text(req.body?.email);
  let userId = text(req.body?.userId);
  if (email) {
    const user = users.findUserByEmail(email);
    if (!user) return void res.status(404).json({ error: "User not found" });
    userId = user.id;
  }
  if (!userId) return void res.status(400).json({ error: "email or userId is required" });
  await revokeUser(userId);
  console.warn(`[audit] admin revoked all tokens of user ${userId}`);
  res.json({ message: "User revoked" });
});