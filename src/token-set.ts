import type {
  TokenEndpointResponse,
  TokenEndpointResponseHelpers,
} from "openid-client";
import type { TokenSet } from "./types.js";

const TOKEN_EXPIRY_FALLBACK_SECONDS = 300;

/** Normalises an openid-client token response; shared by every grant. */
export function toTokenSet(
  response: TokenEndpointResponse & TokenEndpointResponseHelpers,
): TokenSet {
  const expiresIn = response.expiresIn() ?? TOKEN_EXPIRY_FALLBACK_SECONDS;
  return {
    accessToken: response.access_token,
    tokenType: response.token_type,
    expiresAt: Math.floor(Date.now() / 1000) + expiresIn,
    ...(response.scope ? { scope: response.scope } : {}),
    ...(response.refresh_token ? { refreshToken: response.refresh_token } : {}),
    ...(response.id_token ? { idToken: response.id_token } : {}),
  };
}

/** The token set of a raw token-endpoint JSON body (the device poll path). */
export function tokenSetFromBody(
  body: Record<string, unknown>,
): TokenSet | null {
  if (
    typeof body.access_token !== "string" ||
    body.access_token.length === 0 ||
    typeof body.token_type !== "string" ||
    !/^bearer$/i.test(body.token_type)
  ) {
    return null;
  }
  const expiresIn =
    body.expires_in === undefined
      ? 300
      : typeof body.expires_in === "number" &&
          Number.isFinite(body.expires_in) &&
          body.expires_in > 0
        ? body.expires_in
        : null;
  if (expiresIn === null) return null;
  return {
    accessToken: body.access_token,
    tokenType: "bearer",
    expiresAt: Math.floor(Date.now() / 1000) + expiresIn,
    ...(typeof body.scope === "string" ? { scope: body.scope } : {}),
    ...(typeof body.refresh_token === "string"
      ? { refreshToken: body.refresh_token }
      : {}),
    ...(typeof body.id_token === "string" ? { idToken: body.id_token } : {}),
  };
}
