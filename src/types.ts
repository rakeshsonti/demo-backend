import "express-session";

export interface OAuthTokenResponse {
  access_token?: string;
  error?: string;
}
export interface UserProfile {
  sub?: string;
  id?: string | number;
  name?: string;
  login?: string;
  email?: string;
  picture?: string;
  avatar_url?: string;
  authProvider?: "github" | "jwt";
  [key: string]: unknown;
}
declare module "express-session" {
  interface SessionData {
    oauthState?: string;
    pkceVerifier?: string;
    user?: UserProfile;
  }
}