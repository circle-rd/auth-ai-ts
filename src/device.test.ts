import { describe, expect, it } from "vitest";
import { AuthAiError } from "./errors.js";
import {
  DEVICE_GRANT_TYPE,
  deviceTokens,
  pending,
} from "./device.test-support.js";
import {
  createMockIdp,
  createTestAuth,
  jsonResponse,
} from "./test-support/mock-idp.js";

const RESOURCE = "https://relay.test";

function deviceAuth(idp: Awaited<ReturnType<typeof createMockIdp>>) {
  return createTestAuth(idp, { clientSecret: undefined });
}

describe("device authorization grant", () => {
  it("requests a code and polls until approval", async () => {
    const idp = await createMockIdp();
    let polls = 0;
    idp.tokenHandler = (request) => {
      expect(request.form.get("grant_type")).toBe(DEVICE_GRANT_TYPE);
      polls += 1;
      return polls === 1
        ? pending()
        : jsonResponse(
            deviceTokens({ refreshToken: "refresh-1", scope: "gpu:execute" }),
          );
    };
    const auth = deviceAuth(idp);
    const authorization = await auth.requestDeviceCode(["gpu:execute"], {
      resource: RESOURCE,
    });

    expect(authorization.userCode).toBe("ABCD-EFGH");
    expect(authorization.verificationUri).toBe("https://idp.test/device");
    expect(authorization.verificationUriComplete).toBe(
      "https://idp.test/device?user_code=ABCD-EFGH",
    );
    const now = Math.floor(Date.now() / 1000);
    expect(authorization.expiresAt).toBeGreaterThanOrEqual(now + 598);
    expect(authorization.expiresAt).toBeLessThanOrEqual(now + 602);
    expect(authorization.interval).toBe(1);

    const tokens = await auth.pollDeviceToken(authorization);
    expect(tokens).toMatchObject({
      accessToken: "access-1",
      refreshToken: "refresh-1",
      tokenType: "bearer",
      scope: "gpu:execute",
    });
    const [deviceCall] = idp.requestsTo("/device");
    expect(deviceCall?.form.get("scope")).toBe("gpu:execute");
    expect(deviceCall?.form.get("resource")).toBe(RESOURCE);
    const tokenCalls = idp.requestsTo("/token");
    expect(tokenCalls[0]?.form.get("resource")).toBe(RESOURCE);
    expect(tokenCalls[0]?.form.get("device_code")).toBe("device-secret-123");
  });

  it("keeps the device code out of the object, its JSON, its inspection and errors", async () => {
    const { inspect } = await import("node:util");
    const idp = await createMockIdp();
    idp.tokenHandler = () => jsonResponse({ error: "access_denied" }, 400);
    const auth = deviceAuth(idp);
    const authorization = await auth.requestDeviceCode(["gpu:execute"]);

    for (const rendered of [
      JSON.stringify(authorization),
      inspect(authorization),
      String(authorization),
    ]) {
      expect(rendered).not.toContain("device-secret-123");
    }

    const error = await auth
      .pollDeviceToken(authorization)
      .catch((err: unknown) => err);
    expect(error).toBeInstanceOf(AuthAiError);
    expect(JSON.stringify(error)).not.toContain("device-secret-123");
    expect(String(error)).not.toContain("device-secret-123");
  });

  it("fails OIDC_004 when discovery advertises no device endpoint", async () => {
    const idp = await createMockIdp();
    delete idp.metadata["device_authorization_endpoint"];
    const auth = deviceAuth(idp);
    await expect(auth.requestDeviceCode(["gpu:execute"])).rejects.toMatchObject(
      {
        code: "OIDC_004",
      },
    );
  });

  it("maps a denial and an expiry to OIDC_005 with the oauth error", async () => {
    for (const oauthError of ["access_denied", "expired_token"]) {
      const idp = await createMockIdp();
      idp.tokenHandler = () => jsonResponse({ error: oauthError }, 400);
      const auth = deviceAuth(idp);
      const authorization = await auth.requestDeviceCode(["gpu:execute"]);
      await expect(auth.pollDeviceToken(authorization)).rejects.toMatchObject({
        code: "OIDC_005",
        details: { oauthError },
      });
    }
  });

  it("waits longer after slow_down", async () => {
    const idp = await createMockIdp();
    let polls = 0;
    const started = Date.now();
    idp.tokenHandler = () => {
      polls += 1;
      return polls === 1
        ? jsonResponse({ error: "slow_down" }, 400)
        : jsonResponse(deviceTokens({ refreshToken: "refresh-2" }));
    };
    const auth = deviceAuth(idp);
    const authorization = await auth.requestDeviceCode(["gpu:execute"]);
    await auth.pollDeviceToken(authorization);
    // 1 s interval, then the 5 s slow_down addition.
    expect(Date.now() - started).toBeGreaterThanOrEqual(5_000);
  }, 15_000);

  it("cancels a wait through the signal", async () => {
    const idp = await createMockIdp();
    idp.tokenHandler = () => pending();
    const auth = deviceAuth(idp);
    const authorization = await auth.requestDeviceCode(["gpu:execute"]);
    const controller = new AbortController();
    setTimeout(() => controller.abort(), 25);
    await expect(
      auth.pollDeviceToken(authorization, { signal: controller.signal }),
    ).rejects.toMatchObject({ code: "OIDC_005" });
  });

  it("authenticates as a public client: no secret on the wire", async () => {
    const idp = await createMockIdp();
    idp.tokenHandler = () =>
      jsonResponse(deviceTokens({ refreshToken: "refresh-3" }));
    const auth = deviceAuth(idp);
    const authorization = await auth.requestDeviceCode(["gpu:execute"]);
    await auth.pollDeviceToken(authorization);
    for (const request of [
      ...idp.requestsTo("/device"),
      ...idp.requestsTo("/token"),
    ]) {
      expect(request.headers.get("authorization")).toBeNull();
      expect(request.body ?? "").not.toContain("test-secret");
    }
  });
});
