import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import {
  DEFAULT_ALGORITHMS,
  JwtVerificationError,
  parseAlgorithms,
  verifyJwt,
} from './jwt-verify'

const AUDIENCE = 'test-client-id'
const ALGORITHMS = ['RS256']

// jose's Node runtime fetches JWKS via node:http/https directly (not global
// fetch), so a real local HTTP server is the only reliable way to exercise
// createRemoteJWKSet hermetically. Each test gets its own server/port, which
// also means each test gets its own cache key in jwt-verify's module-level
// jwksCache -- no cross-test cache collisions to worry about.
async function startJwksServer(
  jwks: unknown,
): Promise<{ issuerUrl: string; server: Server }> {
  const server = createServer((req, res) => {
    if (req.url === '/.well-known/jwks.json') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(jwks))
      return
    }
    res.writeHead(404)
    res.end()
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return { issuerUrl: `http://127.0.0.1:${port}`, server }
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) =>
    server.close((error) => (error ? reject(error) : resolve())),
  )
}

describe('verifyJwt', () => {
  let server: Server | undefined

  afterEach(async () => {
    if (server) {
      await closeServer(server)
      server = undefined
    }
  })

  it('returns the requested string claims for a valid token', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({
      tenantId: 'tenant-1',
      permissions: 'a,b',
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    const context = await verifyJwt(token, {
      issuerUrl: started.issuerUrl,
      algorithms: ALGORITHMS,
      audience: AUDIENCE,
      forwardClaims: ['tenantId', 'permissions', 'missingClaim'],
    })

    expect(context).toEqual({ tenantId: 'tenant-1', permissions: 'a,b' })
  })

  it('drops non-string claims', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({ count: 5 })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    const context = await verifyJwt(token, {
      issuerUrl: started.issuerUrl,
      algorithms: ALGORITHMS,
      audience: AUDIENCE,
      forwardClaims: ['count'],
    })

    expect(context).toEqual({})
  })

  it('throws JwtVerificationError for a wrong audience', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience('someone-else')
      .setExpirationTime('5m')
      .sign(privateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })

  it('throws JwtVerificationError for an expired token', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const now = Math.floor(Date.now() / 1000)
    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setIssuedAt(now - 3600)
      .setExpirationTime(now - 1800)
      .sign(privateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })

  it('accepts a token whose resource claim matches, alongside audience', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({ resource: 'admin-api' })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    const context = await verifyJwt(token, {
      issuerUrl: started.issuerUrl,
      algorithms: ALGORITHMS,
      audience: AUDIENCE,
      resource: 'admin-api',
      forwardClaims: [],
    })

    expect(context).toEqual({})
  })

  it('throws JwtVerificationError when the resource claim does not match', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({ resource: 'some-other-api' })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        resource: 'admin-api',
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })

  it('throws JwtVerificationError when a resource is required but the token has none at all', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        resource: 'admin-api',
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })

  it('skips the resource check entirely when no resource is expected', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    const context = await verifyJwt(token, {
      issuerUrl: started.issuerUrl,
      algorithms: ALGORITHMS,
      audience: AUDIENCE,
      forwardClaims: [],
    })

    expect(context).toEqual({})
  })

  it('verifies without an audience check when none is given, using resource alone', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    // A Cognito access token's `aud` can only ever be the app client ID
    // (node-vlinder-auth#142) -- callers relying purely on `resource` for
    // authorization must not fail just because no audience was supplied.
    const token = await new SignJWT({ resource: 'admin-api' })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setExpirationTime('5m')
      .sign(privateKey)

    const context = await verifyJwt(token, {
      issuerUrl: started.issuerUrl,
      algorithms: ALGORITHMS,
      resource: 'admin-api',
      forwardClaims: [],
    })

    expect(context).toEqual({})
  })

  it('throws JwtVerificationError for a token signed by an unknown key', async () => {
    const { publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const { privateKey: otherPrivateKey } = await generateKeyPair('RS256')
    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(otherPrivateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })
  it('throws JwtVerificationError for a token signed with an algorithm outside the allowlist', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'ES256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })

  it('accepts another asymmetric algorithm once it is on the allowlist', async () => {
    const { privateKey, publicKey } = await generateKeyPair('ES256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'ES256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'ES256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    const context = await verifyJwt(token, {
      issuerUrl: started.issuerUrl,
      algorithms: ['RS256', 'ES256'],
      audience: AUDIENCE,
      forwardClaims: [],
    })

    expect(context).toEqual({})
  })

  it('throws JwtVerificationError for an unsigned (alg: none) token', async () => {
    const { publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const encode = (value: unknown): string =>
      Buffer.from(JSON.stringify(value)).toString('base64url')
    const now = Math.floor(Date.now() / 1000)
    const token = `${encode({ alg: 'none', kid: 'test-key' })}.${encode({
      iss: started.issuerUrl,
      aud: AUDIENCE,
      token_use: 'access',
      exp: now + 300,
    })}.`

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        tokenUse: 'access',
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })

  it('accepts a token whose token_use matches', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({ token_use: 'access' })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    const context = await verifyJwt(token, {
      issuerUrl: started.issuerUrl,
      algorithms: ALGORITHMS,
      audience: AUDIENCE,
      tokenUse: 'access',
      forwardClaims: ['token_use'],
    })

    expect(context).toEqual({ token_use: 'access' })
  })

  it('throws JwtVerificationError for an ID token where an access token is required', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    // Same key, issuer and audience as a valid access token: only token_use differs.
    const token = await new SignJWT({ token_use: 'id' })
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        tokenUse: 'access',
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })

  it('throws JwtVerificationError when token_use is required but the token has none', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    const started = await startJwksServer({ keys: [jwk] })
    server = started.server

    const token = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
      .setIssuer(started.issuerUrl)
      .setAudience(AUDIENCE)
      .setExpirationTime('5m')
      .sign(privateKey)

    await expect(
      verifyJwt(token, {
        issuerUrl: started.issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        tokenUse: 'access',
        forwardClaims: [],
      }),
    ).rejects.toThrow(JwtVerificationError)
  })
})

describe('verifyJwt key-set cache', () => {
  it('reuses one key set per issuer across verifications', async () => {
    const { privateKey, publicKey } = await generateKeyPair('RS256')
    const jwk = {
      ...(await exportJWK(publicKey)),
      kid: 'test-key',
      alg: 'RS256',
      use: 'sig',
    }
    let jwksFetches = 0
    const server = createServer((req, res) => {
      if (req.url === '/.well-known/jwks.json') {
        jwksFetches += 1
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ keys: [jwk] }))
        return
      }
      res.writeHead(404)
      res.end()
    })
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
    const { port } = server.address() as AddressInfo
    const issuerUrl = `http://127.0.0.1:${port}`

    try {
      const sign = () =>
        new SignJWT({})
          .setProtectedHeader({ alg: 'RS256', kid: 'test-key' })
          .setIssuer(issuerUrl)
          .setAudience(AUDIENCE)
          .setExpirationTime('5m')
          .sign(privateKey)
      const options = {
        issuerUrl,
        algorithms: ALGORITHMS,
        audience: AUDIENCE,
        forwardClaims: [],
      }

      await expect(verifyJwt(await sign(), options)).resolves.toEqual({})
      await expect(verifyJwt(await sign(), options)).resolves.toEqual({})
      expect(jwksFetches).toBe(1)
    } finally {
      await closeServer(server)
    }
  })
})

describe('parseAlgorithms', () => {
  it('defaults to RS256 when unset', () => {
    expect(parseAlgorithms(undefined)).toEqual(['RS256'])
    expect(DEFAULT_ALGORITHMS).toEqual(['RS256'])
  })

  it('returns a copy of the default, so a caller cannot change it', () => {
    const algorithms = parseAlgorithms(undefined)
    algorithms.push('ES256')
    expect(parseAlgorithms(undefined)).toEqual(['RS256'])
  })

  it('parses a comma-separated list, trimming spaces and empty entries', () => {
    expect(parseAlgorithms(' RS256, ES256,,PS256 ')).toEqual([
      'RS256',
      'ES256',
      'PS256',
    ])
  })

  it('refuses a list that names no algorithm', () => {
    expect(() => parseAlgorithms('')).toThrow('names no algorithm')
    expect(() => parseAlgorithms(' , ')).toThrow('names no algorithm')
  })

  it.each(['none', 'NONE', 'HS256', 'hs512'])('refuses %s', (algorithm) => {
    expect(() => parseAlgorithms(`RS256,${algorithm}`)).toThrow(
      `must not include ${algorithm}`,
    )
  })

  it('throws a plain Error, not a JwtVerificationError, so misconfiguration is not a quiet 401', () => {
    try {
      parseAlgorithms('HS256')
      expect.unreachable()
    } catch (error) {
      expect(error).toBeInstanceOf(Error)
      expect(error).not.toBeInstanceOf(JwtVerificationError)
    }
  })
})
