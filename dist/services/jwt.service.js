import jwt from "jsonwebtoken";
import { config } from "../config.js";
export const TOKEN_COOKIE = "access_token";
export const cookieOptions = {
    httpOnly: true,
    secure: config.isProduction,
    sameSite: "lax",
};
export const signToken = (user) => jwt.sign({ name: user.name, email: user.email }, config.jwtSecret, {
    subject: user.id,
    expiresIn: "15m",
    algorithm: "HS256",
});
export function verifyToken(token) {
    try {
        const p = jwt.verify(token, config.jwtSecret, { algorithms: ["HS256"] });
        if (typeof p === "string")
            return null;
        return { sub: p.sub, name: p.name, email: p.email, authProvider: "jwt" };
    }
    catch {
        return null;
    }
}
