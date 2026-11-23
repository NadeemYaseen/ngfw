/**
 * WebAuthn glue (ADR-0024): Central sends PublicKeyCredential*Options as JSON with base64url
 * binary fields under "publicKey"; the browser API wants ArrayBuffers, and the reply goes back
 * in the toJSON() form with base64url fields.
 */

export function webauthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    !!navigator.credentials
  )
}

export function fromB64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out.buffer
}

export function toB64url(buf: ArrayBuffer | ArrayBufferView | null | undefined): string {
  if (!buf) return ''
  const bytes =
    buf instanceof ArrayBuffer
      ? new Uint8Array(buf)
      : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength)
  let bin = ''
  for (const b of bytes) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

type Json = Record<string, unknown>
type Descriptor = { id: string; type: string; transports?: string[] }

const descriptors = (list: unknown): PublicKeyCredentialDescriptor[] | undefined =>
  Array.isArray(list)
    ? (list as Descriptor[]).map((d) => ({
        type: 'public-key',
        id: fromB64url(d.id),
        transports: d.transports as AuthenticatorTransport[] | undefined,
      }))
    : undefined

/** Options from register/begin → navigator.credentials.create() argument. */
export function creationOptions(options: unknown): CredentialCreationOptions {
  const pk = (options as { publicKey: Json }).publicKey
  const user = pk.user as Json
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialCreationOptions),
      challenge: fromB64url(pk.challenge as string),
      user: {
        ...(user as unknown as PublicKeyCredentialUserEntity),
        id: fromB64url(user.id as string),
      },
      excludeCredentials: descriptors(pk.excludeCredentials),
    },
  }
}

/** Options from login/begin → navigator.credentials.get() argument. */
export function requestOptions(options: unknown): CredentialRequestOptions {
  const pk = (options as { publicKey: Json }).publicKey
  return {
    publicKey: {
      ...(pk as unknown as PublicKeyCredentialRequestOptions),
      challenge: fromB64url(pk.challenge as string),
      allowCredentials: descriptors(pk.allowCredentials),
    },
  }
}

/** A created or asserted credential in the JSON form Central parses. */
export function credentialJSON(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse
  const response: Json = { clientDataJSON: toB64url(r.clientDataJSON) }
  if ('attestationObject' in r && r.attestationObject) {
    response.attestationObject = toB64url(r.attestationObject)
    if (typeof r.getTransports === 'function') response.transports = r.getTransports()
  } else {
    response.authenticatorData = toB64url(r.authenticatorData)
    response.signature = toB64url(r.signature)
    if (r.userHandle) response.userHandle = toB64url(r.userHandle)
  }
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    response,
    clientExtensionResults:
      typeof cred.getClientExtensionResults === 'function' ? cred.getClientExtensionResults() : {},
  }
}

/** Runs navigator.credentials.create for begin options and returns the JSON reply. */
export async function createCredential(options: unknown): Promise<Json> {
  const cred = (await navigator.credentials.create(
    creationOptions(options),
  )) as PublicKeyCredential | null
  if (!cred) throw new Error('no credential was created')
  return credentialJSON(cred)
}

/** Runs navigator.credentials.get for begin options and returns the JSON reply. */
export async function getAssertion(options: unknown): Promise<Json> {
  const cred = (await navigator.credentials.get(
    requestOptions(options),
  )) as PublicKeyCredential | null
  if (!cred) throw new Error('no security key answered')
  return credentialJSON(cred)
}
