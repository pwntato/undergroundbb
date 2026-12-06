// Main-thread wrapper around worker.ts -- the only place in the app that
// talks to the crypto worker directly. Callers get a promise per request;
// generateSignupMaterial also takes an onProgress callback for #33's
// "honest progress" requirement (worker.ts's signupProgress events).
//
// One worker instance is created lazily and reused for the page's lifetime:
// spinning up hash-wasm's Argon2id module has real cost, and nothing about
// this app needs more than one crypto call in flight at a time.

import { DecryptionFailedError } from './aesgcm.js'
// Inlined into the main bundle (#248): `new Worker(url)` has no integrity option, so a separate
// worker file could be swapped without the bundle's SRI hash noticing. Inline, the worker bytes
// are covered by that hash. Needs `worker-src blob:` in the CSP (terraform/cloudfront.tf).
import CryptoWorker from './worker.ts?worker&inline'
import { InviteMACError, type WireWrapped } from './credential-material.js'
import type { SignatureVerdict } from './post-check.js'
import type { SignatureCheck } from './signature-check.js'
import type {
  OpenPreferencesRequest,
  OpenPreferencesResponse,
  SealPreferencesRequest,
  SealPreferencesResponse,
  BeginKeyRotationRequest,
  BeginKeyRotationResponse,
  CommitKeyRotationRequest,
  DiscardKeyRotationRequest,
  SignKeyRotationRequest,
  SignKeyRotationResponse,
  WrapHandoffRequest,
  WrapHandoffResponse,
  ChangePasswordMaterial,
  ClearLiveKeysRequest,
  CompleteChangePasswordRequest,
  CompleteChangePasswordResponse,
  CompleteInviteRequest,
  CompleteInviteResponse,
  CompleteInviteResult,
  CompleteLoginRequest,
  CompleteLoginResponse,
  CompleteRecoveryRequest,
  CompleteRecoveryResponse,
  DecryptedGroupName,
  DecryptGroupNamesRequest,
  DecryptGroupNamesResponse,
  EncryptGroupTextRequest,
  EncryptGroupTextResponse,
  SealCommentEditRequest,
  SealCommentEditResponse,
  SealCommentRequest,
  SealCommentResponse,
  SealedComment,
  SealReactionRequest,
  SealReactionResponse,
  SealedReaction,
  OpenReactionsRequest,
  OpenReactionsResponse,
  OpenedReaction,
  SealPostEditRequest,
  SealPostEditResponse,
  SealPostRequest,
  SealPostResponse,
  SealedPostEdit,
  OpenCommentsRequest,
  OpenCommentsResponse,
  OpenedComment,
  OpenPostsRequest,
  OpenPostsResponse,
  CheckSignaturesRequest,
  CheckSignaturesResponse,
  OpenedPost,
  SealedPost,
  GenerateSignupMaterialRequest,
  GenerateSignupMaterialResponse,
  RecoveryMaterial,
  RewrapGroupKeyRequest,
  RewrapGroupKeyResponse,
  RewrapGroupKeyResult,
  SignLeaveRotationStartRequest,
  SignLeaveRotationStartResponse,
  SignLeaveRotationStartResult,
  StartGroupRotationRequest,
  StartApprovalRekeyRequest,
  StartApprovalRekeyResponse,
  StartApprovalRekeyResult,
  SelfWrapFromHandoffRequest,
  SelfWrapFromHandoffResponse,
  StartSelfRekeyRequest,
  StartSelfRekeyResponse,
  StartGroupRotationResponse,
  StartGroupRotationResult,
  SignGroupCreationRequest,
  SignGroupCreationResponse,
  SignGroupCreationResult,
  SignPinRequest,
  SignWrapRecordRequest,
  SignVerificationRequest,
  SignJoinRequestRequest,
  SignJoinRequestResponse,
  SignJoinRequestResult,
  SignReadmissionRequest,
  SignReadmissionResponse,
  SignReadmissionResult,
  SignPinResponse,
  SignWrapRecordResponse,
  SignVerificationResponse,
  SignPinResult,
  SignWrapRecordResult,
  SignVerificationResult,
  GetOwnFingerprintRequest,
  GetOwnFingerprintResponse,
  GetOwnSigningKeyRequest,
  HasLiveKeysRequest,
  HasLiveKeysResponse,
  GetOwnSigningKeyResponse,
  SignRoleGrantRequest,
  SignRoleGrantResponse,
  SignRoleGrantResult,
  SignSuccessorClaimRequest,
  SignSuccessorClaimResponse,
  SignSuccessorClaimResult,
  SignSuccessorDesignationRequest,
  SignSuccessorDesignationResponse,
  SignSuccessorDesignationResult,
  SignInviteAcceptanceRequest,
  SignInviteAcceptanceResponse,
  SignInviteAcceptanceResult,
  SignInviteCreationRequest,
  SignInviteCreationResponse,
  SignInviteCreationResult,
  SignupMaterial,
  SignupProgressEvent,
  WorkerErrorResponse,
  WorkerRequest,
  WorkerResponse,
} from './worker-protocol.js'

/**
 * Reconstructs a typed error from a WorkerErrorResponse where possible.
 * worker.ts's top-level catch can only forward plain data across the
 * postMessage boundary -- the original error's class is lost -- so this is
 * how a caller (LoginScreen, distinguishing "wrong password" from every
 * other login failure) gets a real DecryptionFailedError back rather than
 * having to string-match msg.message against aesgcm.ts's literal text.
 * Every other error name falls back to a plain Error carrying the message.
 */
function reconstructWorkerError(msg: WorkerErrorResponse): Error {
  if (msg.errorName === 'DecryptionFailedError') {
    return new DecryptionFailedError()
  }
  if (msg.errorName === 'InviteMACError') {
    return new InviteMACError()
  }
  return new Error(msg.message)
}

let worker: Worker | undefined

function getWorker(): Worker {
  worker ??= new CryptoWorker()
  return worker
}

function nextRequestID(): string {
  return crypto.randomUUID()
}

/**
 * Attaches the 'error'/'messageerror' listeners a request/response round
 * trip needs beyond its own {kind:'error'} message handling: if the worker
 * module itself fails to load, or something throws outside worker.ts's own
 * handle() (e.g. a large Argon2id allocation failing on a low-memory mobile
 * tab), no {kind:'error'} response ever arrives and the caller's promise
 * would otherwise never settle -- leaving the UI (e.g. SignupProgressStep)
 * stuck with no way out but a reload. Either failure discards the cached
 * worker so the next call gets a fresh instance rather than reusing one
 * that may be in a broken state. Returns a cleanup function the caller must
 * also invoke once its own message handler settles the promise normally.
 */
function attachFailureHandlers(
  w: Worker,
  onMessage: (event: MessageEvent<WorkerResponse>) => void,
  reject: (err: Error) => void,
): () => void {
  const onError = (event: ErrorEvent): void => {
    cleanup()
    w.terminate()
    worker = undefined
    reject(new Error(`worker: ${event.message || 'failed to load or threw outside handle()'}`))
  }
  const onMessageError = (): void => {
    cleanup()
    w.terminate()
    worker = undefined
    reject(new Error('worker: received an unstructured-cloneable-violating message'))
  }
  const cleanup = (): void => {
    w.removeEventListener('message', onMessage)
    w.removeEventListener('error', onError)
    w.removeEventListener('messageerror', onMessageError)
  }
  w.addEventListener('error', onError)
  w.addEventListener('messageerror', onMessageError)
  return cleanup
}

/** Runs generateSignupMaterial in the crypto worker, reporting each step via onProgress as it completes. */
export function generateSignupMaterial(
  password: string,
  userId: string,
  onProgress: (event: SignupProgressEvent) => void,
): Promise<SignupMaterial> {
  const id = nextRequestID()
  const req: GenerateSignupMaterialRequest = {
    kind: 'generateSignupMaterial',
    id,
    password,
    userId,
  }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      if (msg.kind === 'signupProgress') {
        onProgress(msg)
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'generateSignupMaterialDone') {
        resolve((msg as GenerateSignupMaterialResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for generateSignupMaterial`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(req)
  })
}

/** Runs completeLogin in the crypto worker, returning the composite signature over the challenge nonce. */
export function completeLogin(req: Omit<CompleteLoginRequest, 'kind' | 'id'>): Promise<string> {
  const id = nextRequestID()
  const fullReq: CompleteLoginRequest = { kind: 'completeLogin', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'completeLoginDone') {
        resolve((msg as CompleteLoginResponse).signature)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for completeLogin`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Runs completeRecovery in the crypto worker: redeems a recovery code and
 * issues a brand-new full credential set under a new password, reporting
 * each step via onProgress as it completes (same "honest progress"
 * requirement generateSignupMaterial's caller relies on). A wrong username
 * or recovery code fails inside the worker's unwrap as a
 * DecryptionFailedError, the same signal completeLogin gives for a wrong
 * password -- see aesgcm.ts.
 */
export function completeRecovery(
  req: Omit<CompleteRecoveryRequest, 'kind' | 'id'>,
  onProgress: (event: SignupProgressEvent) => void,
): Promise<RecoveryMaterial> {
  const id = nextRequestID()
  const fullReq: CompleteRecoveryRequest = { kind: 'completeRecovery', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      if (msg.kind === 'signupProgress') {
        onProgress(msg)
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'completeRecoveryDone') {
        resolve((msg as CompleteRecoveryResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for completeRecovery`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Runs completeChangePassword in the crypto worker: unwraps the caller's
 * PROFILE copy with their old password and re-wraps it under a new
 * password plus a freshly issued recovery code, reporting each step via
 * onProgress as it completes (same "honest progress" requirement
 * generateSignupMaterial/completeRecovery's callers rely on). A wrong old
 * password fails inside the worker's unwrap as a DecryptionFailedError, the
 * same signal completeLogin gives for a wrong password.
 */
export function completeChangePassword(
  req: Omit<CompleteChangePasswordRequest, 'kind' | 'id'>,
  onProgress: (event: SignupProgressEvent) => void,
): Promise<ChangePasswordMaterial> {
  const id = nextRequestID()
  const fullReq: CompleteChangePasswordRequest = { kind: 'completeChangePassword', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      if (msg.kind === 'signupProgress') {
        onProgress(msg)
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'completeChangePasswordDone') {
        resolve((msg as CompleteChangePasswordResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for completeChangePassword`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Signs a new group's trust anchor and root role grant, and wraps its
 * generation-0 key to the caller's own wrapping public key -- issue #34.
 * Relies entirely on the worker's own cached liveKeys (populated by an
 * earlier completeLogin call in this same worker instance); there is no
 * password or private key parameter here, unlike every other function in
 * this file, because the whole point of caching keys inside the worker is
 * that the main thread never holds one to pass. Rejects if no completeLogin
 * has succeeded in this worker instance's lifetime (e.g. the page was
 * reloaded since login) -- see worker.ts's own signGroupCreation for the
 * exact error.
 */
export function signGroupCreation(
  req: Omit<SignGroupCreationRequest, 'kind' | 'id'>,
): Promise<SignGroupCreationResult> {
  const id = nextRequestID()
  const fullReq: SignGroupCreationRequest = { kind: 'signGroupCreation', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signGroupCreationDone') {
        resolve((msg as SignGroupCreationResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signGroupCreation`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Signs a role grant for another member -- issue #37. Relies entirely on the
 * worker's own cached liveKeys, matching signGroupCreation's own reasoning.
 */
export function signRoleGrant(
  req: Omit<SignRoleGrantRequest, 'kind' | 'id'>,
): Promise<SignRoleGrantResult> {
  const id = nextRequestID()
  const fullReq: SignRoleGrantRequest = { kind: 'signRoleGrant', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signRoleGrantDone') {
        resolve((msg as SignRoleGrantResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signRoleGrant`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Signs a successor designation (or, with an empty successorUserId, a revocation) -- #161. */
export function signSuccessorDesignation(
  req: Omit<SignSuccessorDesignationRequest, 'kind' | 'id'>,
): Promise<SignSuccessorDesignationResult> {
  const id = nextRequestID()
  const fullReq: SignSuccessorDesignationRequest = { kind: 'signSuccessorDesignation', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signSuccessorDesignationDone') {
        resolve((msg as SignSuccessorDesignationResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signSuccessorDesignation`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Signs the claim of a designated successor -- #161. */
export function signSuccessorClaim(
  req: Omit<SignSuccessorClaimRequest, 'kind' | 'id'>,
): Promise<SignSuccessorClaimResult> {
  const id = nextRequestID()
  const fullReq: SignSuccessorClaimRequest = { kind: 'signSuccessorClaim', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signSuccessorClaimDone') {
        resolve((msg as SignSuccessorClaimResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signSuccessorClaim`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Signs a verification of another user's fingerprint -- issue #65. Relies on
 * the worker's own cached liveKeys, like signPin.
 */
export function signVerification(
  req: Omit<SignVerificationRequest, 'kind' | 'id'>,
): Promise<SignVerificationResult> {
  const id = nextRequestID()
  const fullReq: SignVerificationRequest = { kind: 'signVerification', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signVerificationDone') {
        resolve((msg as SignVerificationResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signVerification`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Signs a pin of another user's key set -- issue #63. Relies on the worker's
 * own cached liveKeys, like signRoleGrant.
 */
export function signPin(req: Omit<SignPinRequest, 'kind' | 'id'>): Promise<SignPinResult> {
  const id = nextRequestID()
  const fullReq: SignPinRequest = { kind: 'signPin', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signPinDone') {
        resolve((msg as SignPinResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signPin`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Signs who wrapped a member's group-key entry -- #280. Uses the worker's own cached liveKeys. */
export function signWrapRecord(
  req: Omit<SignWrapRecordRequest, 'kind' | 'id'>,
): Promise<SignWrapRecordResult> {
  const id = nextRequestID()
  const fullReq: SignWrapRecordRequest = { kind: 'signWrapRecord', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signWrapRecordDone') {
        resolve((msg as SignWrapRecordResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signWrapRecord`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Signs a re-admission of an existing member -- #178 part 5b. */
export function signReadmission(
  req: Omit<SignReadmissionRequest, 'kind' | 'id'>,
): Promise<SignReadmissionResult> {
  const id = nextRequestID()
  const fullReq: SignReadmissionRequest = { kind: 'signReadmission', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signReadmissionDone') {
        resolve((msg as SignReadmissionResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signReadmission`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Signs a request to join a public group -- #72. */
export function signJoinRequest(
  req: Omit<SignJoinRequestRequest, 'kind' | 'id'>,
): Promise<SignJoinRequestResult> {
  const id = nextRequestID()
  const fullReq: SignJoinRequestRequest = { kind: 'signJoinRequest', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signJoinRequestDone') {
        resolve((msg as SignJoinRequestResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signJoinRequest`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** The caller's own current signing public key (base64) from the worker's liveKeys -- issue #63. */
export function getOwnSigningKey(userId: string): Promise<string> {
  const id = nextRequestID()
  const fullReq: GetOwnSigningKeyRequest = { kind: 'getOwnSigningKey', id, userId }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'getOwnSigningKeyDone') {
        resolve((msg as GetOwnSigningKeyResponse).signingPublicKey)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for getOwnSigningKey`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Signs step 1 of the invite handshake -- issue #38. Relies entirely on the
 * worker's own cached liveKeys, matching signGroupCreation's own reasoning.
 */
export function signInviteCreation(
  req: Omit<SignInviteCreationRequest, 'kind' | 'id'>,
): Promise<SignInviteCreationResult> {
  const id = nextRequestID()
  const fullReq: SignInviteCreationRequest = { kind: 'signInviteCreation', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signInviteCreationDone') {
        resolve((msg as SignInviteCreationResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signInviteCreation`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Signs step 2 of the invite handshake -- issue #39. Relies entirely on the
 * worker's own cached liveKeys, matching signGroupCreation's own reasoning.
 */
export function signInviteAcceptance(
  req: Omit<SignInviteAcceptanceRequest, 'kind' | 'id'>,
): Promise<SignInviteAcceptanceResult> {
  const id = nextRequestID()
  const fullReq: SignInviteAcceptanceRequest = { kind: 'signInviteAcceptance', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'signInviteAcceptanceDone') {
        resolve((msg as SignInviteAcceptanceResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for signInviteAcceptance`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Completes step 3 of the invite handshake -- issue #40. Relies entirely on
 * the worker's own cached liveKeys, matching signGroupCreation's own
 * reasoning.
 */
export function completeInvite(
  req: Omit<CompleteInviteRequest, 'kind' | 'id'>,
): Promise<CompleteInviteResult> {
  const id = nextRequestID()
  const fullReq: CompleteInviteRequest = { kind: 'completeInvite', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'completeInviteDone') {
        resolve((msg as CompleteInviteResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for completeInvite`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

function workerCall<Res extends WorkerResponse, Out>(
  build: (id: string) => unknown,
  doneKind: Res['kind'],
  pick: (res: Res) => Out,
): Promise<Out> {
  const id = nextRequestID()
  const fullReq = build(id)
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === doneKind) {
        resolve(pick(msg as Res))
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for ${doneKind}`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** #58: mints a Rotating-group removal's next group key (see startGroupRotation in credential-material.ts). */
export function startGroupRotation(
  req: Omit<StartGroupRotationRequest, 'kind' | 'id'>,
): Promise<StartGroupRotationResult> {
  return workerCall<StartGroupRotationResponse, StartGroupRotationResult>(
    (id) => ({ kind: 'startGroupRotation', id, ...req }) satisfies StartGroupRotationRequest,
    'startGroupRotationDone',
    (res) => res.result,
  )
}

/** #62: mints an admin's self re-key from their handoff row (see startSelfRekey in credential-material.ts). */
export function startSelfRekey(
  req: Omit<StartSelfRekeyRequest, 'kind' | 'id'>,
): Promise<StartGroupRotationResult> {
  return workerCall<StartSelfRekeyResponse, StartGroupRotationResult>(
    (id) => ({ kind: 'startSelfRekey', id, ...req }) satisfies StartSelfRekeyRequest,
    'startSelfRekeyDone',
    (res) => res.result,
  )
}

/** #62: wraps a member's handed-off key to their own new key, for an Open group (see selfWrapFromHandoff in credential-material.ts). */
export function selfWrapFromHandoff(
  req: Omit<SelfWrapFromHandoffRequest, 'kind' | 'id'>,
): Promise<WireWrapped> {
  return workerCall<SelfWrapFromHandoffResponse, WireWrapped>(
    (id) => ({ kind: 'selfWrapFromHandoff', id, ...req }) satisfies SelfWrapFromHandoffRequest,
    'selfWrapFromHandoffDone',
    (res) => res.wrappedKey,
  )
}

/** #62: mints an admin's approval re-key and wraps it to the approved member (see startApprovalRekey in credential-material.ts). */
export function startApprovalRekey(
  req: Omit<StartApprovalRekeyRequest, 'kind' | 'id'>,
): Promise<StartApprovalRekeyResult> {
  return workerCall<StartApprovalRekeyResponse, StartApprovalRekeyResult>(
    (id) => ({ kind: 'startApprovalRekey', id, ...req }) satisfies StartApprovalRekeyRequest,
    'startApprovalRekeyDone',
    (res) => res.result,
  )
}

/** #178: signs the rotation start a leave carries, naming the caller. Mints no key (see signLeaveRotationStart in credential-material.ts). */
export function signLeaveRotationStart(
  req: Omit<SignLeaveRotationStartRequest, 'kind' | 'id'>,
): Promise<SignLeaveRotationStartResult> {
  return workerCall<SignLeaveRotationStartResponse, SignLeaveRotationStartResult>(
    (id) =>
      ({ kind: 'signLeaveRotationStart', id, ...req }) satisfies SignLeaveRotationStartRequest,
    'signLeaveRotationStartDone',
    (res) => res.result,
  )
}

/** #58: re-wraps the caller's current group key to a batch of members. Recipients' keys must be pin-checked first. */
export function rewrapGroupKey(
  req: Omit<RewrapGroupKeyRequest, 'kind' | 'id'>,
): Promise<RewrapGroupKeyResult> {
  return workerCall<RewrapGroupKeyResponse, RewrapGroupKeyResult>(
    (id) => ({ kind: 'rewrapGroupKey', id, ...req }) satisfies RewrapGroupKeyRequest,
    'rewrapGroupKeyDone',
    (res) => res.result,
  )
}

/**
 * Decrypts a batch of private groups' names/descriptions for the group list
 * -- issue #35, the read-path counterpart of signGroupCreation. Same
 * liveKeys reliance and same rejection when no completeLogin has succeeded
 * in this worker instance's lifetime -- see worker.ts's own
 * decryptGroupNames for the exact error. That REQUEST-level rejection is
 * distinct from one group's own decrypt failing, which never rejects this
 * promise -- it surfaces as `null` fields on that group's entry in the
 * resolved array instead (DecryptedGroupName's own doc comment).
 */
export function decryptGroupNames(
  req: Omit<DecryptGroupNamesRequest, 'kind' | 'id'>,
): Promise<readonly DecryptedGroupName[]> {
  const id = nextRequestID()
  const fullReq: DecryptGroupNamesRequest = { kind: 'decryptGroupNames', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'decryptGroupNamesDone') {
        resolve((msg as DecryptGroupNamesResponse).results)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for decryptGroupNames`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Seals an edited private-group name/description under the group key --
 * issue #36. Rejects if liveKeys is cold or the wrap/encrypt fails; see
 * credential-material.ts's encryptGroupText.
 */
export function encryptGroupText(req: Omit<EncryptGroupTextRequest, 'kind' | 'id'>): Promise<{
  nameCiphertext: { nonce: string; ciphertext: string }
  descriptionCiphertext: { nonce: string; ciphertext: string }
}> {
  const id = nextRequestID()
  const fullReq: EncryptGroupTextRequest = { kind: 'encryptGroupText', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'encryptGroupTextDone') {
        resolve({
          nameCiphertext: (msg as EncryptGroupTextResponse).nameCiphertext,
          descriptionCiphertext: (msg as EncryptGroupTextResponse).descriptionCiphertext,
        })
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for encryptGroupText`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Seals and signs a post -- #42. Rejects if liveKeys is cold, a key rotation is
 * running in this tab, or the wrap or a chain link does not open; see
 * credential-material.ts's sealPost.
 */
export function sealPost(req: Omit<SealPostRequest, 'kind' | 'id'>): Promise<SealedPost> {
  const id = nextRequestID()
  const fullReq: SealPostRequest = { kind: 'sealPost', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'sealPostDone') {
        resolve((msg as SealPostResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for sealPost`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Seals and signs an edit of one's own post -- #45. See credential-material.ts's sealPostEdit. */
export function sealPostEdit(
  req: Omit<SealPostEditRequest, 'kind' | 'id'>,
): Promise<SealedPostEdit> {
  const id = nextRequestID()
  const fullReq: SealPostEditRequest = { kind: 'sealPostEdit', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'sealPostEditDone') {
        resolve((msg as SealPostEditResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for sealPostEdit`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Seals and signs an edit of one's own comment -- #45. See credential-material.ts's sealCommentEdit. */
export function sealCommentEdit(
  req: Omit<SealCommentEditRequest, 'kind' | 'id'>,
): Promise<SealedComment> {
  const id = nextRequestID()
  const fullReq: SealCommentEditRequest = { kind: 'sealCommentEdit', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'sealCommentEditDone') {
        resolve((msg as SealCommentEditResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for sealCommentEdit`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Seals and signs a comment -- #44. See credential-material.ts's sealComment. */
export function sealComment(req: Omit<SealCommentRequest, 'kind' | 'id'>): Promise<SealedComment> {
  const id = nextRequestID()
  const fullReq: SealCommentRequest = { kind: 'sealComment', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'sealCommentDone') {
        resolve((msg as SealCommentResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for sealComment`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Opens stored posts -- #43. Rejects if liveKeys is cold or the caller's own
 * entry does not open; a single post that does not open is `unreadable` in the
 * result, in request order. See credential-material.ts's openPosts.
 */
export function openPosts(
  req: Omit<OpenPostsRequest, 'kind' | 'id'>,
): Promise<readonly OpenedPost[]> {
  const id = nextRequestID()
  const fullReq: OpenPostsRequest = { kind: 'openPosts', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'openPostsDone') {
        resolve((msg as OpenPostsResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for openPosts`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Checks a page of post and comment signatures in the worker -- #407. One
 * verdict per item, in request order. Rejects only if the worker fails;
 * callers go through checkSignaturesOrUnchecked.
 */
export function checkSignatures(
  items: readonly SignatureCheck[],
): Promise<readonly SignatureVerdict[]> {
  const id = nextRequestID()
  const fullReq: CheckSignaturesRequest = { kind: 'checkSignatures', id, items }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'checkSignaturesDone') {
        resolve((msg as CheckSignaturesResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for checkSignatures`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Opens a page of a post's comments -- #44. Rejects if liveKeys is cold or the
 * caller's own entry does not open; a comment that does not open is
 * `unreadable` in the result, in request order.
 */
export function openComments(
  req: Omit<OpenCommentsRequest, 'kind' | 'id'>,
): Promise<readonly OpenedComment[]> {
  const id = nextRequestID()
  const fullReq: OpenCommentsRequest = { kind: 'openComments', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'openCommentsDone') {
        resolve((msg as OpenCommentsResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for openComments`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Seals a reaction -- #46. See credential-material.ts's sealReaction. */
export function sealReaction(
  req: Omit<SealReactionRequest, 'kind' | 'id'>,
): Promise<SealedReaction> {
  const id = nextRequestID()
  const fullReq: SealReactionRequest = { kind: 'sealReaction', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'sealReactionDone') {
        resolve((msg as SealReactionResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for sealReaction`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Opens a page's reactions -- #46. Rejects if liveKeys is cold; a reaction that does not open is `unreadable` in the result, in request order. */
export function openReactions(
  req: Omit<OpenReactionsRequest, 'kind' | 'id'>,
): Promise<readonly OpenedReaction[]> {
  const id = nextRequestID()
  const fullReq: OpenReactionsRequest = { kind: 'openReactions', id, ...req }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'openReactionsDone') {
        resolve((msg as OpenReactionsResponse).result)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for openReactions`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * Clears the worker's cached liveKeys -- call on logout. Fire-and-forget:
 * there is no response to await, and no failure mode worth surfacing (worst
 * case, the worker is terminated and replaced before this message is even
 * processed, which clears the cache just as effectively).
 */
export function clearLiveKeys(): void {
  const req: ClearLiveKeysRequest = { kind: 'clearLiveKeys', id: nextRequestID() }
  getWorker().postMessage(req)
}

/** The caller's own key fingerprint from the worker's liveKeys, for a member to read out to an admin re-admitting them (#178). */
export function getOwnFingerprint(userId: string): Promise<string> {
  const id = nextRequestID()
  const fullReq: GetOwnFingerprintRequest = { kind: 'getOwnFingerprint', id, userId }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'getOwnFingerprintDone') {
        resolve((msg as GetOwnFingerprintResponse).fingerprint)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for getOwnFingerprint`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/** Whether the worker's liveKeys cache is warm for this account, so a signing screen can prompt for a re-login before the user fills anything in (#143). */
export function hasLiveKeys(userId: string): Promise<boolean> {
  const id = nextRequestID()
  const fullReq: HasLiveKeysRequest = { kind: 'hasLiveKeys', id, userId }
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== id) {
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === 'hasLiveKeysDone') {
        resolve((msg as HasLiveKeysResponse).warm)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for hasLiveKeys`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(fullReq)
  })
}

/**
 * One request/response round trip for the key-rotation ops: posts req, relays
 * signupProgress events to onProgress, and resolves with the response whose
 * kind is doneKind. Rejects with the worker's own error, reconstructed.
 */
function rotationCall<Res extends WorkerResponse>(
  req: WorkerRequest,
  doneKind: Res['kind'],
  onProgress?: (event: SignupProgressEvent) => void,
): Promise<Res> {
  return new Promise((resolve, reject) => {
    const w = getWorker()
    let cleanup: () => void
    const onMessage = (event: MessageEvent<WorkerResponse>): void => {
      const msg = event.data
      if (msg.id !== req.id) {
        return
      }
      if (msg.kind === 'signupProgress') {
        onProgress?.(msg)
        return
      }
      cleanup()
      if (msg.kind === 'error') {
        reject(reconstructWorkerError(msg))
        return
      }
      if (msg.kind === doneKind) {
        resolve(msg as Res)
        return
      }
      reject(new Error(`worker: unexpected response kind ${msg.kind} for ${req.kind}`))
    }
    cleanup = attachFailureHandlers(w, onMessage, reject)
    w.addEventListener('message', onMessage)
    w.postMessage(req)
  })
}

/** Starts a key rotation (#62): mints the new keypairs in the worker and returns their public halves. */
export async function beginKeyRotation(
  userId: string,
): Promise<{ newSigningPublicKey: string; newWrappingPublicKey: string }> {
  const req: BeginKeyRotationRequest = { kind: 'beginKeyRotation', id: nextRequestID(), userId }
  const res = await rotationCall<BeginKeyRotationResponse>(req, 'beginKeyRotationDone')
  return {
    newSigningPublicKey: res.newSigningPublicKey,
    newWrappingPublicKey: res.newWrappingPublicKey,
  }
}

/** Wraps one administered group's current key to the new wrapping key, for a HANDOFF# row. */
export async function wrapHandoff(
  req: Omit<WrapHandoffRequest, 'kind' | 'id'>,
): Promise<WrapHandoffResponse['result']> {
  const full: WrapHandoffRequest = { kind: 'wrapHandoff', id: nextRequestID(), ...req }
  return (await rotationCall<WrapHandoffResponse>(full, 'wrapHandoffDone')).result
}

/** Signs the rotation under both keys and re-wraps the new keys under the new password, reporting each Argon2id step. */
export async function signKeyRotation(
  req: Omit<SignKeyRotationRequest, 'kind' | 'id'>,
  onProgress: (event: SignupProgressEvent) => void,
): Promise<SignKeyRotationResponse['result']> {
  const full: SignKeyRotationRequest = { kind: 'signKeyRotation', id: nextRequestID(), ...req }
  return (await rotationCall<SignKeyRotationResponse>(full, 'signKeyRotationDone', onProgress))
    .result
}

/** The server accepted the rotation: the worker's live keys become the new ones. */
export async function commitKeyRotation(userId: string): Promise<void> {
  const req: CommitKeyRotationRequest = { kind: 'commitKeyRotation', id: nextRequestID(), userId }
  await rotationCall(req, 'commitKeyRotationDone')
}

/** Drops an unfinished rotation's new keys and lets pins and verifications be signed again. */
export async function discardKeyRotation(): Promise<void> {
  const req: DiscardKeyRotationRequest = { kind: 'discardKeyRotation', id: nextRequestID() }
  await rotationCall(req, 'discardKeyRotationDone')
}

/** Seals the preferences text under this account's live keys (#366); rejects if they are not live. */
export async function sealPreferencesText(
  userId: string,
  text: string,
): Promise<{ nonce: string; ciphertext: string }> {
  const req: SealPreferencesRequest = { kind: 'sealPreferences', id: nextRequestID(), userId, text }
  return (await rotationCall<SealPreferencesResponse>(req, 'sealPreferencesDone')).blob
}

/** Opens the preferences blob; null if it does not open under this account's key. Rejects if keys are not live. */
export async function openPreferencesBlob(
  userId: string,
  blob: { nonce: string; ciphertext: string },
): Promise<string | null> {
  const req: OpenPreferencesRequest = {
    kind: 'openPreferences',
    id: nextRequestID(),
    userId,
    blob,
  }
  return (await rotationCall<OpenPreferencesResponse>(req, 'openPreferencesDone')).text
}
