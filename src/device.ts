import {
  ResponseBodyError,
  initiateDeviceAuthorization,
  pollDeviceAuthorizationGrant,
} from "openid-client";
import type { Configuration, DeviceAuthorizationResponse } from "openid-client";
import { ERR } from "./errors.js";
import { toAuthAiError } from "./oauth-errors.js";
import { toTokenSet } from "./token-set.js";
import type { TokenSet } from "./types.js";

const DEFAULT_INTERVAL_SECONDS = 5;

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
    this.expiresIn = input.expiresIn;
    this.expiresAt = Math.floor(Date.now() / 1000) + input.expiresIn;
    this.interval = input.interval;
  }
}

interface PendingAuthorization {
  readonly response: DeviceAuthorizationResponse;
  readonly resource: string | null;
}

const pending = new WeakMap<DeviceAuthorization, PendingAuthorization>();

/** Starts RFC 8628 device authorization; fails OIDC_004 without the endpoint. */
export async function requestDeviceCode(
  configuration: Configuration,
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
  authorization: DeviceAuthorization,
  options: PollDeviceOptions = {},
): Promise<TokenSet> {
  const stored = pending.get(authorization);
  if (stored === undefined) {
    throw ERR.OIDC_005("Unknown or already consumed device authorization");
  }
  const parameters = new URLSearchParams();
  if (stored.resource !== null) parameters.set("resource", stored.resource);

  try {
    const response = await pollDeviceAuthorizationGrant(
      configuration,
      stored.response,
      parameters,
      options.signal === undefined ? {} : { signal: options.signal },
    );
    pending.delete(authorization);
    return toTokenSet(response);
  } catch (err) {
    if (
      err instanceof ResponseBodyError &&
      (err.error === "access_denied" || err.error === "expired_token")
    ) {
      pending.delete(authorization);
      throw ERR.OIDC_005(`Device authorization ended: ${err.error}`, {
        details: { oauthError: err.error, status: err.status },
        cause: err,
      });
    }
    if (err instanceof DOMException && err.name === "AbortError") {
      throw ERR.OIDC_005("Device authorization polling was cancelled", {
        cause: err,
      });
    }
    throw toAuthAiError(err, "device-authorization");
  }
}
