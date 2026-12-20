import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { config } from "../config.js";
import { getTokenVersion, isDenylisted } from "./revocation.service.js";
export const TOKEN_COOKIE = "access_token";
export const cookieOptions = {
    httpOnly: true,
    secure: config.isProduction,
    sameSite: "lax",
};
export async function signToken(user) {
    const { kid, secret } = config.jwtKeys.current;
    return jwt.sign({ name: user.name, email: user.email, tv: await getTokenVersion(user.id) }, secret, {
        subject: user.id,
        jwtid: crypto.randomUUID(),
        expiresIn: "15m",
        algorithm: "HS256",
        keyid: kid,
    });
}
// Any failure, including Redis being down, returns null, so the request is rejected.
export async function verifyToken(token) {
    try {
        const kid = jwt.decode(token, { complete: true })?.header.kid;
        const key = [config.jwtKeys.current, config.jwtKeys.previous].find((k) => k?.kid === kid);
        if (!key)
            return null;
        const p = jwt.verify(token, key.secret, { algorithms: ["HS256"] });
        if (typeof p === "string" || !p.sub || !p.jti || !p.exp)
            return null;
        if (await isDenylisted(p.jti))
            return null; // logged out or revoked token
        if (p.tv !== (await getTokenVersion(p.sub)))
            return null; // issued before a user-level revoke
        return { user: { sub: p.sub, name: p.name, email: p.email, authProvider: "jwt" }, jti: p.jti, exp: p.exp };
    }
    catch {
        return null;
    }
}
