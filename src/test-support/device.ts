export const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

export function pending(): Response {
  return json({ error: "authorization_pending" }, 400);
}

export function deviceTokens(
  input: { refreshToken?: string; scope?: string } = {},
): unknown {
  return {
    access_token: "access-1",
    token_type: "Bearer",
    expires_in: 300,
    refresh_token: input.refreshToken ?? "refresh-1",
    scope: input.scope ?? "gpu:execute",
  };
}

function json(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}
