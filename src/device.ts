import { customFetch, initiateDeviceAuthorization } from "openid-client";
import type { Configuration, DeviceAuthorizationResponse } from "openid-client";
import { AuthAiError, ERR } from "./errors.js";
import { toAuthAiError } from "./oauth-errors.js";
import { tokenSetFromBody } from "./token-set.js";
import type { TokenSet } from "./types.js";

const DEFAULT_INTERVAL_SECONDS = 5;
const MAX_EXPIRES_IN_SECONDS = 86_400;
const MAX_INTERVAL_SECONDS = 3_600;

function clampInt(value: number, min: number, max: number): number {
  if (Number.isNaN(value)) return min;
  if (value === Number.POSITIVE_INFINITY) return max;
  if (value === Number.NEGATIVE_INFINITY) return min;
  return Math.min(max, Math.max(min, Math.floor(value)));
}

/** Options of the device authorization request. */
export interface DeviceAuthorizationOptions {
  /** RFC 8707 resource the access token must be minted for (the relay). */
  readonly resource?: string;
}

/** Options of the token poll. */
export interface PollDeviceOptions {
  /** Cancels the wait; the device code is then left to expire server-side. */
  readonly signal?: AbortSignal;
}

/**
 * What the user must approve. The device code is deliberately absent: it lives
 * in a module-private registry keyed by this object, so it cannot leak through
 * `JSON.stringify`, a console dump or an error.
 */
export class DeviceAuthorization {
  readonly userCode: string;
  readonly verificationUri: string;
  readonly verificationUriComplete: string | undefined;
  readonly expiresIn: number;
  /** Unix seconds at which the server stops accepting the code. */
  readonly expiresAt: number;
  /** Polling interval the server asked for, in seconds. */
  readonly interval: number;

  constructor(input: {
    readonly userCode: string;
    readonly verificationUri: string;
    readonly verificationUriComplete?: string;
    readonly expiresIn: number;
    readonly interval: number;
  }) {
    this.userCode = input.userCode;
    this.verificationUri = input.verificationUri;
    this.verificationUriComplete = input.verificationUriComplete;
    // RFC 8628 leaves the bounds to the client: clamp so a hostile or broken
    // provider cannot drive a hot poll loop or an unbounded wait. Mirrors the
    // Python SDK (expires_in <= 24h).
    this.expiresIn = clampInt(input.expiresIn, 1, MAX_EXPIRES_IN_SECONDS);
    this.expiresAt = Math.floor(Date.now() / 1000) + this.expiresIn;
    this.interval = clampInt(input.interval, 1, MAX_INTERVAL_SECONDS);
  }
}

interface PendingAuthorization {
  readonly response: DeviceAuthorizationResponse;
  readonly resource: string | null;
  readonly clientId: string;
  polling: boolean;
  /// Kept across retries so a `slow_down` increase persists (RFC 8628).
  interval: number;
}

const pending = new WeakMap<DeviceAuthorization, PendingAuthorization>();

/** Starts RFC 8628 device authorization; fails OIDC_004 without the endpoint. */
export async function requestDeviceCode(
  configuration: Configuration,
  clientId: string,
  scopes: readonly string[],
  options: DeviceAuthorizationOptions = {},
): Promise<DeviceAuthorization> {
  if (!configuration.serverMetadata().device_authorization_endpoint) {
    throw ERR.OIDC_004(
      "The provider advertises no device_authorization_endpoint",
    );
  }
  const parameters = new URLSearchParams({ scope: scopes.join(" ") });
  if (options.resource !== undefined)
    parameters.set("resource", options.resource);

  let response: DeviceAuthorizationResponse;
  try {
    response = await initiateDeviceAuthorization(configuration, parameters);
  } catch (err) {
    throw toAuthAiError(err, "device-authorization");
  }
  const authorization = new DeviceAuthorization({
    userCode: response.user_code,
    verificationUri: response.verification_uri,
    ...(response.verification_uri_complete === undefined
      ? {}
      : { verificationUriComplete: response.verification_uri_complete }),
    expiresIn: response.expires_in,
    interval: response.interval ?? DEFAULT_INTERVAL_SECONDS,
  });
  pending.set(authorization, {
    response,
    resource: options.resource ?? null,
    clientId,
    polling: false,
    interval: authorization.interval,
  });
  return authorization;
}

/**
 * Polls until approval, denial or expiry, following the server interval and
 * adding five seconds on `slow_down`. A code can be polled once: the pending
 * state is dropped on every terminal answer.
 */
export async function pollDeviceToken(
  configuration: Configuration,
  clientId: string,
  authorization: DeviceAuthorization,
  options: PollDeviceOptions = {},
): Promise<TokenSet> {
  const stored = pending.get(authorization);
  if (stored === undefined) {
    throw ERR.OIDC_005("Unknown or already consumed device authorization");
  }
  if (stored.clientId !== clientId) {
    throw ERR.OIDC_005("This device authorization belongs to another client");
  }
  if (stored.polling) {
    throw ERR.OIDC_005("This device authorization is already being polled");
  }
  stored.polling = true;
  const metadata = configuration.serverMetadata();
  const endpoint = metadata.token_endpoint;
  if (endpoint === undefined) {
    stored.polling = false;
    throw ERR.OIDC_004("The provider advertises no token_endpoint");
  }
  // Poll locally: openid-client's device poll collapses non-pending refusals
  // into a body-less ClientError, while this API must expose the OAuth error
  // and enforce a single in-flight poll per authorization.
  const fetchImpl = configuration[customFetch] ?? fetch;
  const deadline = authorization.expiresAt * 1000;
  try {
    while (true) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        pending.delete(authorization);
        throw ERR.OIDC_005("Device authorization expired");
      }
      await sleep(Math.min(stored.interval * 1000, remaining), options.signal);

      const form = new URLSearchParams({
        grant_type: "urn:ietf:params:oauth:grant-type:device_code",
        device_code: stored.response.device_code,
        client_id: clientId,
      });
      if (stored.resource !== null) form.set("resource", stored.resource);
      const response = await fetchImpl(endpoint, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: form,
        redirect: "manual",
        ...(options.signal === undefined ? {} : { signal: options.signal }),
      });
      const body = await readJson(response);
      if (response.ok) {
        const tokens = tokenSetFromBody(body);
        if (tokens === null) {
          pending.delete(authorization);
          throw ERR.OIDC_005("The token response has an unexpected shape");
        }
        pending.delete(authorization);
        return tokens;
      }
      const oauth = oauthErrorOf(body);
      if (oauth?.error === "authorization_pending") continue;
      if (oauth?.error === "slow_down") {
        stored.interval = Math.min(stored.interval + 5, MAX_INTERVAL_SECONDS);
        continue;
      }
      pending.delete(authorization);
      throw ERR.OIDC_005(
        oauth === null
          ? `Device authorization answered HTTP ${response.status}`
          : `Device authorization rejected: ${oauth.error}`,
        {
          details:
            oauth === null
              ? { status: response.status }
              : {
                  oauthError: oauth.error,
                  status: response.status,
                  ...(oauth.description === undefined
                    ? {}
                    : { description: oauth.description }),
                },
        },
      );
    }
  } catch (err) {
    if (err instanceof AuthAiError) throw err;
    if (err instanceof DOMException && err.name === "AbortError") {
      throw ERR.OIDC_005("Device authorization polling was cancelled", {
        cause: err,
      });
    }
    // A transient network failure leaves the code pollable until the server expiry.
    throw ERR.OIDC_005("Device authorization polling failed", { cause: err });
  } finally {
    stored.polling = false;
  }
}

function sleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted === true) {
      reject(new DOMException("aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(new DOMException("aborted", "AbortError"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function readJson(response: Response): Promise<Record<string, unknown>> {
  try {
    const value: unknown = await response.json();
    if (typeof value === "object" && value !== null) {
      return value as Record<string, unknown>;
    }
  } catch {
    // A non-JSON answer is handled as a malformed token response below.
  }
  return {};
}

function oauthErrorOf(body: Record<string, unknown>): {
  error: string;
  description: string | undefined;
} | null {
  return typeof body.error === "string"
    ? {
        error: body.error,
        description:
          typeof body.error_description === "string"
            ? body.error_description
            : undefined,
      }
    : null;
}
