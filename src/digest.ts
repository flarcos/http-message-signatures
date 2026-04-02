/**
 * RFC 9530 Content-Digest computation.
 * @see https://www.rfc-editor.org/rfc/rfc9530.html
 *
 * Computes the Content-Digest header value for HTTP request/response bodies.
 * Required by GNAP (RFC 9635) for signed requests with bodies.
 */

import { createHash } from "node:crypto";

/** Supported digest algorithms. */
export type DigestAlgorithm = "sha-256" | "sha-512";

/**
 * Compute the Content-Digest header value for an HTTP body.
 *
 * @param body - The body as a Buffer, Uint8Array, or string (UTF-8)
 * @param algorithm - Hash algorithm (default: "sha-256")
 * @returns The Content-Digest header value (e.g. `sha-256=:base64value:`)
 *
 * @example
 * ```typescript
 * import { computeContentDigest } from '@flarcos/http-message-signatures';
 *
 * const body = JSON.stringify({ amount: "100" });
 * const digest = computeContentDigest(body);
 * // "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
 * ```
 */
export function computeContentDigest(
  body: Buffer | Uint8Array | string,
  algorithm: DigestAlgorithm = "sha-256",
): string {
  const data = typeof body === "string" ? Buffer.from(body, "utf-8") : body;
  const hash = createHash(algorithm).update(data).digest("base64");
  return `${algorithm}=:${hash}:`;
}

/**
 * Verify a Content-Digest header against a body.
 *
 * @param body - The body to verify
 * @param headerValue - The Content-Digest header value to verify against
 * @returns true if the digest matches, false otherwise
 *
 * @example
 * ```typescript
 * import { verifyContentDigest } from '@flarcos/http-message-signatures';
 *
 * const isValid = verifyContentDigest(responseBody, response.headers['content-digest']);
 * ```
 */
export function verifyContentDigest(
  body: Buffer | Uint8Array | string,
  headerValue: string,
): boolean {
  // Parse the header: "sha-256=:base64value:" or "sha-512=:base64value:"
  const match = headerValue.match(/^(sha-256|sha-512)=:(.+):$/);
  if (!match) {
    return false;
  }

  const algorithm = match[1] as DigestAlgorithm;
  const expectedDigest = match[2];

  const data = typeof body === "string" ? Buffer.from(body, "utf-8") : body;
  const actualDigest = createHash(algorithm).update(data).digest("base64");

  return actualDigest === expectedDigest;
}
