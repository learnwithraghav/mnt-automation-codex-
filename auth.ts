import NextAuth from "next-auth";
import Google from "next-auth/providers/google";

import { refreshGoogleAccessToken } from "@/lib/gmail";

export const { handlers, auth, signIn, signOut } = NextAuth({
  trustHost: true,
  session: {
    strategy: "jwt"
  },
  providers: [
    Google({
      authorization: {
        params: {
          access_type: "offline",
          prompt: "consent",
          scope: [
            "openid",
            "email",
            "profile",
            "https://www.googleapis.com/auth/gmail.modify",
            "https://www.googleapis.com/auth/gmail.send"
          ].join(" ")
        }
      }
    })
  ],
  callbacks: {
    async jwt({ token, account }) {
      if (account?.access_token) {
        token.accessToken = account.access_token;
        token.refreshToken = account.refresh_token ?? token.refreshToken;
        token.accessTokenExpiresAt = account.expires_at ? account.expires_at * 1000 : Date.now() + 3600 * 1000;
        token.authError = undefined;
        return token;
      }

      if (token.accessToken && token.accessTokenExpiresAt && Date.now() < token.accessTokenExpiresAt - 60_000) {
        return token;
      }

      if (!token.refreshToken) {
        token.authError = "Missing refresh token";
        return token;
      }

      try {
        const refreshed = await refreshGoogleAccessToken(token.refreshToken);
        token.accessToken = refreshed.accessToken;
        token.accessTokenExpiresAt = refreshed.expiresAt;
        token.authError = undefined;
      } catch (error) {
        token.authError = error instanceof Error ? error.message : "Unable to refresh Google session";
      }

      return token;
    },
    async session({ session, token }) {
      session.accessToken = token.accessToken;
      session.authError = token.authError;
      return session;
    }
  },
  secret: process.env.AUTH_SECRET
});
