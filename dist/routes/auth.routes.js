import { Router } from "express";
import { config } from "../config.js";
import * as oauth from "../services/oauth.service.js";
import * as users from "../services/user.service.js";
import { TOKEN_COOKIE, cookieOptions, signToken } from "../services/jwt.service.js";
export const authRouter = Router();
const fail = (res, error) => res.redirect(`${config.frontendUrl}?error=${encodeURIComponent(error)}`);
const text = (v) => (typeof v === "string" ? v.trim() : "");
const issueToken = (res, user) => res.cookie(TOKEN_COOKIE, signToken(user), { ...cookieOptions, maxAge: 3_600_000 });
authRouter.post("/auth/register", async (req, res) => {
    const name = text(req.body?.name);
    const email = text(req.body?.email).toLowerCase();
    const password = req.body?.password;
    if (!name || !email.includes("@") || typeof password !== "string" || password.length < 8) {
        return void res.status(400).json({ error: "Enter a name, a valid email and a password of 8+ characters" });
    }
    const user = await users.createUser(name, email, password);
    if (!user)
        return void res.status(409).json({ error: "Email already registered" });
    issueToken(res, user).status(201).json({ message: "Registered" });
});
authRouter.post("/auth/login", async (req, res) => {
    const email = text(req.body?.email).toLowerCase();
    const password = req.body?.password;
    const user = typeof password === "string" ? await users.verifyCredentials(email, password) : null;
    if (!user)
        return void res.status(401).json({ error: "Invalid email or password" });
    issueToken(res, user).json({ message: "Logged in" });
});
authRouter.get("/auth/login", (req, res) => {
    const state = oauth.createState();
    req.session.oauthState = state;
    res.redirect(oauth.buildAuthorizationUrl(state));
});
authRouter.get("/auth/callback", async (req, res) => {
    const { code, state, error } = req.query;
    if (typeof error === "string")
        return fail(res, error);
    if (typeof state !== "string" || state !== req.session.oauthState)
        return fail(res, "invalid_state");
    delete req.session.oauthState;
    if (typeof code !== "string")
        return fail(res, "missing_code");
    try {
        const token = await oauth.exchangeCode(code);
        if (!token)
            return fail(res, "token_exchange_failed");
        const user = await oauth.fetchUserInfo(token);
        if (!user)
            return fail(res, "userinfo_failed");
        // New session ID on login prevents session fixation.
        req.session.regenerate((err) => {
            if (err)
                return fail(res, "server_error");
            req.session.user = user;
            res.clearCookie(TOKEN_COOKIE, cookieOptions);
            res.redirect(config.frontendUrl);
        });
    }
    catch {
        fail(res, "server_error");
    }
});
authRouter.post("/logout", (req, res) => {
    req.session.destroy((err) => {
        if (err)
            return void res.status(500).json({ error: "Logout failed" });
        res.clearCookie("connect.sid");
        res.clearCookie(TOKEN_COOKIE, cookieOptions);
        res.json({ message: "Logged out" });
    });
});
