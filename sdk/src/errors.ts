export type SessionErrorCode = 'session_capacity' | 'session_rejected' | 'session_expired' | 'session_closed';

export type InterruptionObservation =
  | "before_response.fetch_error" | "before_accept.http_error"
  | `${"before_accept" | "accepted" | "after_delta" | "after_terminal"}.${"read_error" | "truncated_frame" | "early_eof"}`;

export interface GatewayStreamInterruptedOptions extends ErrorOptions {
  /** Used for replay compatibility. A fetch failure cannot rule out dispatch. */
  reachedServer?: boolean;
  observation?: InterruptionObservation;
}

/** Only transport interruption permits reattaching to an existing execution.
 * Authentication, request binding, order and digest failures stay terminal. */
export class GatewayStreamInterruptedError extends Error {
  readonly reachedServer: boolean;
  readonly observation?: InterruptionObservation;
  constructor(options?: GatewayStreamInterruptedOptions) {
    super('Gateway stream was interrupted', options);
    this.name = 'GatewayStreamInterruptedError';
    if (options?.observation) this.observation = options.observation;
    this.reachedServer = options?.reachedServer ?? true;
  }
}

/** A durable reservation exists, but its generation never started: the request
 * was not sent, or the gateway turned the session away before accepting it.
 * A reference upload can reach the gateway without ever dispatching inference.
 */
export class GatewayMediaPreparationError extends Error {
  constructor(cause: unknown) {
    super('Media preparation failed before generation started. Please try again.', { cause });
    this.name = 'GatewayMediaPreparationError';
  }
}

export class GatewayBadRequestError extends Error {
  constructor(options?: ErrorOptions) {
    super('Authenticated gateway response required', options);
    this.name = 'GatewayBadRequestError';
  }
}

/** Only bounded operational codes from an authenticated gateway response. */
export class GatewaySessionError extends Error {
  constructor(readonly code: SessionErrorCode, options?: ErrorOptions) {
    super(code === 'session_capacity' ? 'Gateway session capacity reached'
      : code === 'session_expired' ? 'Gateway session expired'
      : code === 'session_closed' ? 'Gateway session closed' : 'Gateway session rejected', options);
    this.name = 'GatewaySessionError';
  }
}

export class GatewayAccountError extends Error {
  constructor(cause: unknown) {
    super('Gateway account authorization failed', { cause });
    this.name = 'GatewayAccountError';
  }
}

export class GatewayRestartedError extends GatewaySessionError {
  constructor() {
    super('session_rejected');
    this.message = 'Gateway restarted; reconnect required';
    this.name = 'GatewayRestartedError';
  }
}

/** Emitted when a resumed durable job finished and its in-enclave media buffer
 * has already been evicted, leaving the authenticated drop-box artifact ready. */
export class GatewayDurableResultReadyError extends Error {
  constructor(readonly jobId: string) {
    super('Durable job completed in cloud drop-box');
    this.name = 'GatewayDurableResultReadyError';
  }
}

export function sessionRejection(code: unknown): GatewaySessionError {
  return new GatewaySessionError(code === 'session_capacity' || code === 'session_expired' || code === 'session_closed' ? code : 'session_rejected');
}

const requestStages = new Set(['request_validation','model_catalog','model_selection','trust_policy','upstream_attestation','upstream_exchange','upload_binding','capacity']);
const requestCodes = new Set(['REQUEST_FAILED','CONFIGURATION_ERROR','AUTHENTICATION_FAILED','INSUFFICIENT_CREDIT','RATE_LIMITED','TRIAL_CAPACITY','FREE_LIFETIME_IMAGE_LIMIT','FREE_LIFETIME_VIDEO_LIMIT','FREE_DAILY_IMAGE_LIMIT','FREE_DAILY_VIDEO_LIMIT','FREE_CONCURRENT_CHAT_LIMIT','FREE_CONCURRENT_IMAGE_LIMIT','FREE_CONCURRENT_VIDEO_LIMIT','FREE_MEDIA_TIER_REQUIRED','CONCURRENT_CHAT_LIMIT','CONCURRENT_IMAGE_LIMIT','CONCURRENT_VIDEO_LIMIT','MODEL_UNAVAILABLE','CAPABILITY_MISMATCH','ATTESTATION_UNAVAILABLE','ATTESTATION_REJECTED','ATTESTATION_EXPIRED','ATTESTATION_KEY_CHANGED','PROTOCOL_UNSUPPORTED','SESSION_NOT_ACCEPTED','RECEIPT_UNAVAILABLE','CONTEXT_LENGTH_EXCEEDED','INVALID_REQUEST','INVALID_RESPONSE','CANCELLED','TRANSIENT_FAILURE','STREAM_TIMEOUT','STREAM_INTERRUPTED','RESPONSE_TOO_LARGE','PROVIDER_DISCONNECTED']);
const limitMessage = (code: string): string | null => {
  switch (code) {
    case 'FREE_LIFETIME_IMAGE_LIMIT':
    case 'FREE_DAILY_IMAGE_LIMIT':
      return 'Free plan limit reached: up to 10 images per free account. Upgrade your plan to continue.';
    case 'FREE_LIFETIME_VIDEO_LIMIT':
    case 'FREE_DAILY_VIDEO_LIMIT':
      return 'Free plan limit reached: up to 4 videos per free account. Upgrade your plan to continue.';
    case 'FREE_CONCURRENT_CHAT_LIMIT':
      return 'Free plan concurrency limit reached: up to 2 concurrent chats at a time. Wait for a chat to finish or upgrade your plan.';
    case 'FREE_CONCURRENT_IMAGE_LIMIT':
      return 'Free plan concurrency limit reached: up to 2 concurrent image generations at a time. Wait for one to finish or upgrade your plan.';
    case 'FREE_CONCURRENT_VIDEO_LIMIT':
      return 'Free plan concurrency limit reached: up to 1 concurrent video generation at a time. Wait for it to finish or upgrade your plan.';
    case 'FREE_MEDIA_TIER_REQUIRED':
      return 'Free accounts are limited to Fast image generation and up to 5-second videos. Upgrade your plan to continue.';
    case 'CONCURRENT_CHAT_LIMIT':
      return 'Concurrent chat limit reached for your plan. Wait for a chat to finish before starting another.';
    case 'CONCURRENT_IMAGE_LIMIT':
      return 'Concurrent image generation limit reached for your plan. Wait for one to finish before starting another.';
    case 'CONCURRENT_VIDEO_LIMIT':
      return 'Concurrent video generation limit reached for your plan. Wait for one to finish before starting another.';
    default:
      return null;
  }
};
/** Operational metadata authenticated to this request; never provider error text. */
export class GatewayRequestError extends Error {
  readonly retryAt?: number;
  constructor(readonly code: string, readonly stage?: string, retryAt?: number, readonly preGeneration = false) {
    const limitDetail = limitMessage(code);
    super(limitDetail ?? (code === 'RATE_LIMITED' ? 'The provider is busy. Try again shortly.'
      : code === 'INSUFFICIENT_CREDIT' ? 'Insufficient balance. Top up your Astrea AI balance to continue.'
      : code === 'TRIAL_CAPACITY' ? (retryAt && Number.isFinite(new Date(retryAt * 1000).getTime())
        ? `Free trials are currently at capacity. Check back at ${new Date(retryAt * 1000).toLocaleString()}.`
        : 'Free trials are currently at capacity. Please try again later.')
      : code === 'PROVIDER_DISCONNECTED' || code === 'STREAM_INTERRUPTED' ? 'The connection was interrupted and the reply couldn’t finish. Your conversation is saved.'
      : code === 'STREAM_TIMEOUT' ? 'The model stopped responding. Your conversation is saved.'
      : stage ? `Gateway request failed during ${stage} (${code})` : 'Gateway completion failed'));
    this.name = 'GatewayRequestError';
    if (!limitDetail && retryAt !== undefined) {
      this.retryAt = retryAt;
    }
  }
}
export function requestFailure(value: unknown): GatewayRequestError {
  const data = value && typeof value === 'object' ? value as Record<string,unknown> : {};
  const code = typeof data.code === 'string' && requestCodes.has(data.code) ? data.code : 'REQUEST_FAILED';
  const stage = typeof data.stage === 'string' && requestStages.has(data.stage) ? data.stage : undefined;
  const retryAt = typeof data.retry_at === 'number' && Number.isSafeInteger(data.retry_at) && data.retry_at > 0 ? data.retry_at : undefined;
  // This narrow capability authorizes bounded client recovery only after a
  // verified pre-generation rejection. Generic invalid requests and failures
  // after generation must never become replay permission.
  const preGeneration = code === 'CONTEXT_LENGTH_EXCEEDED' && data.pre_generation === true
    && (stage === 'request_validation' || stage === 'upstream_exchange');
  return new GatewayRequestError(code, stage, retryAt, preGeneration);
}
