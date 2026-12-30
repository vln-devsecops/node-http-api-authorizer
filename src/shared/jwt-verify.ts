import { createRemoteJWKSet, jwtVerify, type JWTPayload } from 'jose'

// One remote JWK set per issuer, created lazily and kept for the life of the
// execution environment. jose's createRemoteJWKSet already caches keys
// in-process (and re-fetches on an unrecognized kid) -- reusing one instance
// per issuer across invocations avoids re-fetching the JWKS document on
// every warm invocation.
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>()

function getJwks(issuerUrl: string): ReturnType<typeof createRemoteJWKSet> {
  let jwks = jwksCache.get(issuerUrl)
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(`${issuerUrl}/.well-known/jwks.json`))
    jwksCache.set(issuerUrl, jwks)
  }
  return jwks
}

export class JwtVerificationError extends Error {}

/** The signing algorithms accepted when `JWT_ALGORITHMS` is not set. */
export const DEFAULT_ALGORITHMS: readonly string[] = ['RS256']

/**
 * Parses a comma-separated list of accepted JWS algorithms (the
 * `JWT_ALGORITHMS` setting). Unset means `DEFAULT_ALGORITHMS`. The list is
 * the authorizer's own configuration, never anything read from a token
 * (RFC 8725 section 3.1), so a token can't talk the verifier into another
 * algorithm. Throws a plain Error, not a JwtVerificationError, on a list that
 * is empty or names `none` or a symmetric (HMAC) algorithm: that's a
 * misconfiguration, not a bad token, and must fail loudly rather than turn
 * into a quiet 401 for every caller. HMAC is refused because a key set
 * fetched from an issuer is public, and an HMAC "key" that anyone can read
 * lets anyone sign.
 */
export function parseAlgorithms(value: string | undefined): string[] {
  if (value === undefined) {
    return [...DEFAULT_ALGORITHMS]
  }
  const algorithms = value
    .split(',')
    .map((algorithm) => algorithm.trim())
    .filter(Boolean)
  if (algorithms.length === 0) {
    throw new Error('JWT_ALGORITHMS is set but names no algorithm.')
  }
  for (const algorithm of algorithms) {
    if (algorithm.toLowerCase() === 'none' || /^hs/i.test(algorithm)) {
      throw new Error(
        `JWT_ALGORITHMS must not include ${algorithm}: only asymmetric algorithms are accepted.`,
      )
    }
  }
  return algorithms
}

export interface VerifyJwtOptions {
  issuerUrl: string
  /**
   * Expected `aud` claim. Optional: Amazon Cognito only ever accepts an
   * `aud` claim on an access token whose value equals the app client ID of
   * the authenticating session (confirmed against AWS's own Pre Token
   * Generation docs, node-vlinder-auth#142) -- it can't be used to
   * distinguish which downstream API a token is meant for when every client
   * shares one Cognito app client. `resource` below is the claim for that.
   */
  audience?: string
  /**
   * Expected value of a custom `resource` claim, checked manually below
   * (not via jose's `audience` option, which only ever validates the
   * registered `aud` claim) -- see the doc comment on `audience` for why
   * `aud` can't serve this purpose against a Cognito-issued token.
   */
  resource?: string
  /**
   * Expected value of the `token_use` claim, checked when set. Against
   * Amazon Cognito (and so Vlinder Auth) this must be `access`: Cognito signs
   * ID tokens with the same key as access tokens, so signature, issuer,
   * audience and expiry checks alone can't tell them apart, and a Vlinder
   * Auth ID token carries every privilege the user holds, held ones included.
   * Optional because `token_use` is not a registered claim and other issuers
   * don't send it.
   */
  tokenUse?: string
  /**
   * The JWS algorithms to accept, from `parseAlgorithms`. Required, so no
   * caller can end up accepting whatever algorithm a token names.
   */
  algorithms: string[]
  /** Claim names to copy into the returned context; non-string claims are dropped. */
  forwardClaims: string[]
}

/**
 * Verifies a bearer token's signature (with an algorithm from `algorithms`)
 * and issuer against issuerUrl's JWKS (and its `aud`, `resource` and
 * `token_use` claims, when those are given), then returns only the
 * string-valued claims named in forwardClaims. API Gateway Lambda authorizer
 * context values must be strings, so anything else on the token (numbers,
 * arrays, nested objects) is silently dropped rather than risk a context
 * value the authorizer response format would reject.
 */
export async function verifyJwt(
  token: string,
  {
    issuerUrl,
    audience,
    resource,
    tokenUse,
    algorithms,
    forwardClaims,
  }: VerifyJwtOptions,
): Promise<Record<string, string>> {
  let payload: JWTPayload
  try {
    ;({ payload } = await jwtVerify(token, getJwks(issuerUrl), {
      issuer: issuerUrl,
      audience,
      algorithms,
    }))
  } catch (error) {
    throw new JwtVerificationError(
      error instanceof Error ? error.message : 'JWT verification failed',
    )
  }

  if (resource !== undefined && payload['resource'] !== resource) {
    throw new JwtVerificationError(
      'Token resource claim does not match the expected value.',
    )
  }

  if (tokenUse !== undefined && payload['token_use'] !== tokenUse) {
    throw new JwtVerificationError(
      'Token token_use claim does not match the expected value.',
    )
  }

  const context: Record<string, string> = {}
  for (const claim of forwardClaims) {
    const value = payload[claim]
    if (typeof value === 'string') {
      context[claim] = value
    }
  }
  return context
}
