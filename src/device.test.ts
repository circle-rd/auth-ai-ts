import { describe, expect, it } from "vitest";
import { AuthAiError } from "./errors.js";
import {
  DEVICE_GRANT_TYPE,
  deviceTokens,
  pending,
} from "./test-support/device.js";
import {
  createMockIdp,
  createTestAuth,
  jsonResponse,
} from "./test-support/mock-idp.js";
import { DeviceAuthorization } from "./device.js";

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
      tokenType: "Bearer",
      scope: "gpu:execute",
    });
    const [deviceCall] = idp.requestsTo("/device");
    expect(deviceCall?.form.get("scope")).toBe("gpu:execute");
    expect(deviceCall?.form.get("resource")).toBe(RESOURCE);
    const tokenCalls = idp.requestsTo("/token");
    expect(tokenCalls[0]?.form.get("resource")).toBe(RESOURCE);
    expect(tokenCalls[0]?.form.get("device_code")).toBe("device-secret-123");
  });

  it("clamps a missing or hostile interval and expiry instead of trusting the server", () => {
    const clamped = new DeviceAuthorization({
      userCode: "ABCD-EFGH",
      verificationUri: "https://idp.test/device",
      expiresIn: 999_999_999,
      interval: 0,
    });
    expect(clamped.interval).toBe(1);
    expect(clamped.expiresIn).toBe(86_400);
    const fractional = new DeviceAuthorization({
      userCode: "ABCD-EFGH",
      verificationUri: "https://idp.test/device",
      expiresIn: 600.9,
      interval: 2.9,
    });
    expect(fractional.interval).toBe(2);
    expect(fractional.expiresIn).toBe(600);
    const hostile = new DeviceAuthorization({
      userCode: "ABCD-EFGH",
      verificationUri: "https://idp.test/device",
      expiresIn: Number.POSITIVE_INFINITY,
      interval: Number.NaN,
    });
    expect(hostile.interval).toBe(1);
    expect(hostile.expiresIn).toBe(86_400);
  });

  it("clamps the provider's expires_in through the public request path", async () => {
    const idp = await createMockIdp();
    idp.deviceHandler = () =>
      jsonResponse({
        device_code: "device-secret-123",
        user_code: "ABCD-EFGH",
        verification_uri: "https://idp.test/device",
        expires_in: 999_999_999,
        interval: 5,
      });
    const auth = deviceAuth(idp);
    const authorization = await auth.requestDeviceCode(["gpu:execute"]);
    expect(authorization.expiresIn).toBe(86_400);
    expect(authorization.interval).toBe(5);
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

describe("device authorization guard rails", () => {
  it("refuses a confidential client", async () => {
    const idp = await createMockIdp();
    const auth = createTestAuth(idp);
    await expect(auth.requestDeviceCode(["gpu:execute"])).rejects.toMatchObject(
      {
        code: "CFG_001",
      },
    );
  });

  it("exposes a rejected device request and a failed poll as OIDC_005", async () => {
    const idp = await createMockIdp();
    idp.deviceHandler = () =>
      jsonResponse(
        { error: "invalid_scope", error_description: "no gpu" },
        400,
      );
    const auth = deviceAuth(idp);
    await expect(auth.requestDeviceCode(["gpu:execute"])).rejects.toMatchObject(
      {
        code: "OIDC_005",
        details: {
          oauthError: "invalid_scope",
          description: "no gpu",
          status: 400,
        },
      },
    );

    const idp2 = await createMockIdp();
    idp2.tokenHandler = () =>
      jsonResponse({ error: "server_error", error_description: "boom" }, 500);
    const auth2 = deviceAuth(idp2);
    const authorization = await auth2.requestDeviceCode(["gpu:execute"]);
    const pollError = await auth2
      .pollDeviceToken(authorization)
      .catch((error: unknown) => error);
    await expect(pollError).toMatchObject({
      code: "OIDC_005",
      details: { oauthError: "server_error", description: "boom", status: 500 },
    });
  });

  it("refuses concurrent polls and another client's authorization", async () => {
    const idp = await createMockIdp();
    idp.tokenHandler = () => pending();
    const auth = deviceAuth(idp);
    const authorization = await auth.requestDeviceCode(["gpu:execute"]);

    const controller = new AbortController();
    const first = auth
      .pollDeviceToken(authorization, { signal: controller.signal })
      .catch((error: unknown) => error);
    await expect(auth.pollDeviceToken(authorization)).rejects.toMatchObject({
      code: "OIDC_005",
    });

    const other = createTestAuth(idp, {
      clientId: "another-client",
      clientSecret: undefined,
    });
    await expect(other.pollDeviceToken(authorization)).rejects.toMatchObject({
      code: "OIDC_005",
    });

    controller.abort();
    await first;
  });
});

describe("device token validation", () => {
  it("rejects an empty access token and a zero lifetime", async () => {
    for (const body of [
      { access_token: "", token_type: "Bearer", expires_in: 300 },
      { access_token: "a", token_type: "Bearer", expires_in: 0 },
    ]) {
      const idp = await createMockIdp();
      idp.tokenHandler = () => jsonResponse(body);
      const auth = deviceAuth(idp);
      const authorization = await auth.requestDeviceCode(["gpu:execute"]);
      await expect(auth.pollDeviceToken(authorization)).rejects.toMatchObject({
        code: "OIDC_005",
      });
    }
  });
});
