/**
 * Ed25519 key utilities for HTTP Message Signatures.
 *
 * Handles key loading from PEM, public key derivation, JWK export,
 * and JWK thumbprint computation (RFC 7638).
 */

import { createPrivateKey, createPublicKey, createHash, type KeyObject } from "node:crypto";

/**
 * Load an Ed25519 private key from a PEM string.
 *
 * @param pem - PKCS#8 PEM-encoded private key
 * @returns Node.js KeyObject
 *
 * @example
 * ```typescript
 * import { loadKey } from '@flarcos/http-message-signatures';
 *
 * const key = loadKey(`-----BEGIN PRIVATE KEY-----
 * MC4CAQAwBQYDK2VwBCIEI...
 * -----END PRIVATE KEY-----`);
 * ```
 */
export function loadKey(pem: string): KeyObject {
  return createPrivateKey({ key: pem, format: "pem", type: "pkcs8" });
}

/**
 * Derive the public key from a private key.
 */
export function derivePublicKey(privateKey: KeyObject): KeyObject {
  return createPublicKey(privateKey);
}

/**
 * Export a private key's corresponding public key as JWK.
 */
export function exportPublicJwk(privateKey: KeyObject): JsonWebKey {
  const publicKey = derivePublicKey(privateKey);
  return publicKey.export({ format: "jwk" }) as JsonWebKey;
}

/**
 * Compute the JWK Thumbprint (RFC 7638) for an Ed25519 public key.
 *
 * For OKP (Ed25519) keys, the thumbprint input is:
 *   {"crv":"Ed25519","kty":"OKP","x":"<base64url>"}
 *
 * @see https://www.rfc-editor.org/rfc/rfc7638.html
 *
 * @example
 * ```typescript
 * import { loadKey, exportPublicJwk, jwkThumbprint } from '@flarcos/http-message-signatures';
 *
 * const key = loadKey(pem);
 * const jwk = exportPublicJwk(key);
 * const thumbprint = jwkThumbprint(jwk);
 * // Use as keyId for signing
 * ```
 */
export function jwkThumbprint(jwk: JsonWebKey): string {
  // RFC 7638 §3.2: lexicographic ordering of required members
  // For OKP: crv, kty, x
  const input = JSON.stringify({
    crv: jwk.crv,
    kty: jwk.kty,
    x: (jwk as Record<string, unknown>).x,
  });

  const hash = createHash("sha-256").update(input, "utf-8").digest();

  // Base64url encode (no padding)
  return hash
    .toString("base64")
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}
