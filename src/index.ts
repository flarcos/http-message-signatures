/**
 * @flarcos/http-message-signatures
 *
 * RFC 9421 HTTP Message Signatures and RFC 9530 Content-Digest for Node.js.
 *
 * @example
 * ```typescript
 * import {
 *   signRequest,
 *   computeContentDigest,
 *   loadKey,
 * } from '@flarcos/http-message-signatures';
 *
 * // Load your Ed25519 key
 * const key = loadKey(pemString);
 *
 * // Compute Content-Digest for the body
 * const body = JSON.stringify({ amount: "100" });
 * const digest = computeContentDigest(body);
 *
 * // Sign the request
 * const result = await signRequest({
 *   key,
 *   keyId: 'my-key-id',
 *   method: 'POST',
 *   url: 'https://api.example.com/resource',
 *   headers: {
 *     'Content-Type': 'application/json',
 *     'Content-Digest': digest,
 *     'Content-Length': String(Buffer.byteLength(body)),
 *   },
 * });
 *
 * // result.headers contains all headers including Signature and Signature-Input
 * ```
 *
 * @packageDocumentation
 */

// RFC 9421 — HTTP Message Signatures
export {
  signRequest,
  getDefaultCoveredComponents,
  type SignRequestParams,
  type SignResult,
  type SignatureAlgorithm,
} from "./sign.js";

// RFC 9530 — Content-Digest
export {
  computeContentDigest,
  verifyContentDigest,
  type DigestAlgorithm,
} from "./digest.js";

// Key utilities
export {
  loadKey,
  derivePublicKey,
  exportPublicJwk,
  jwkThumbprint,
} from "./keys.js";
