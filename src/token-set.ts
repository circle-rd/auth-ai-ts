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
