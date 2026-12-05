// Signing contexts, matching internal/crypto/signing_context.go. Every
// signature is a composite Ed25519 + ML-DSA-65 signature (composite.ts) over
// compositeMessage(ctx, message).

/**
 * Identifies which protocol a signature belongs to. Prepended to every
 * signed payload so a signature valid in one context can never be replayed
 * as valid in another. Must match internal/crypto/signing_context.go exactly.
 */
export const SigningContext = {
  LoginChallenge: 'underground-bb:login-challenge:v1',
  Post: 'underground-bb:post:v1',
  Comment: 'underground-bb:comment:v1',
  RoleGrant: 'underground-bb:role-grant:v1',
  Invite: 'underground-bb:invite:v1',
  TrustAnchor: 'underground-bb:trust-anchor:v1',
  Pin: 'underground-bb:pin:v2',
  Verification: 'underground-bb:verification:v2',
  SuccessorDesignation: 'underground-bb:successor-designation:v1',
  SuccessorClaim: 'underground-bb:successor-claim:v1',
  RotationStart: 'underground-bb:rotation-start:v1',
  RotationRekey: 'underground-bb:rotation-rekey:v1',
  Admission: 'underground-bb:admission:v1',
  WrapRecord: 'underground-bb:wrap-record:v1',
  KeyRotation: 'underground-bb:key-rotation:v1',
  JoinRequest: 'underground-bb:join-request:v1',
} as const

export type SigningContext = (typeof SigningContext)[keyof typeof SigningContext]
