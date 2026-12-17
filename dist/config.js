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
    jwtSecret: required("JWT_SECRET"),
    oauth: {
        clientId: required("CLIENT_ID"),
        clientSecret: required("CLIENT_SECRET"),
        redirectUri: required("REDIRECT_URI"),
        authorizationUrl: required("AUTHORIZATION_URL"),
        tokenUrl: required("TOKEN_URL"),
        userInfoUrl: required("USERINFO_URL"),
    },
};
