function required(name) {
    const value = process.env[name];
    if (!value)
        throw new Error(`Missing required environment variable: ${name}`);
    return value;
}
export const config = {
    port: Number(process.env.PORT) || 3000,
    frontendUrl: process.env.FRONTEND_URL || "http://localhost:5173",
    isProduction: process.env.NODE_ENV === "production",
    sessionSecret: required("SESSION_SECRET"),
    redisUrl: process.env.REDIS_URL || "redis://localhost:6379",
    adminApiKey: process.env.ADMIN_API_KEY || "",
    jwtKeys: {
        current: { kid: process.env.JWT_KEY_ID || "k1", secret: required("JWT_SECRET") },
        // Set while rotating, so tokens signed with the old key stay valid until they expire.
        previous: process.env.JWT_PREVIOUS_SECRET
            ? { kid: process.env.JWT_PREVIOUS_KEY_ID || "k0", secret: process.env.JWT_PREVIOUS_SECRET }
            : undefined,
    },
    oauth: {
        clientId: required("CLIENT_ID"),
        clientSecret: required("CLIENT_SECRET"),
        redirectUri: required("REDIRECT_URI"),
        authorizationUrl: required("AUTHORIZATION_URL"),
        tokenUrl: required("TOKEN_URL"),
        userInfoUrl: required("USERINFO_URL"),
    },
};
