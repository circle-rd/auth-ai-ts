import type {
  TokenEndpointResponse,
  TokenEndpointResponseHelpers,
} from "openid-client";
import { z } from "zod";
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
const tokenBodySchema = z.object({
  access_token: z.string().min(1),
  token_type: z.string().regex(/^bearer$/i),
  expires_in: z.number().int().positive().optional(),
  scope: z.string().min(1).optional(),
  refresh_token: z.string().min(1).optional(),
  id_token: z.string().min(1).optional(),
});

/** The token set of a raw token-endpoint JSON body (the device poll path). */
export function tokenSetFromBody(input: unknown): TokenSet | null {
  const parsed = tokenBodySchema.safeParse(input);
  if (!parsed.success) return null;
  const body = parsed.data;
  return {
    accessToken: body.access_token,
    tokenType: body.token_type,
    expiresAt: Math.floor(Date.now() / 1000) + (body.expires_in ?? 300),
    ...(body.scope === undefined ? {} : { scope: body.scope }),
    ...(body.refresh_token === undefined
      ? {}
      : { refreshToken: body.refresh_token }),
    ...(body.id_token === undefined ? {} : { idToken: body.id_token }),
  };
}
