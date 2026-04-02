/**
 * RFC 9421 HTTP Message Signatures — sign HTTP requests.
 * @see https://www.rfc-editor.org/rfc/rfc9421.html
 *
 * Supports Ed25519, HMAC-SHA256, ECDSA-P256, and RSA-PSS-SHA512 algorithms.
 * Designed for use with GNAP (RFC 9635) and Open Payments, but works with
 * any HTTP API that requires message signatures.
 */

import { type KeyObject } from "node:crypto";
import { createSigner, httpbis } from "http-message-signatures";

/** Supported signature algorithms. */
export type SignatureAlgorithm = "ed25519" | "hmac-sha256" | "ecdsa-p256-sha256" | "rsa-pss-sha512";

/** Parameters required to sign an HTTP request. */
export interface SignRequestParams {
  /** The signing key (Node.js KeyObject or Buffer for HMAC) */
  key: KeyObject | Buffer;
  /** The key ID (appears in Signature-Input) */
  keyId: string;
  /** HTTP method (GET, POST, PUT, DELETE, etc.) */
  method: string;
  /** Full target URI (e.g. "https://api.example.com/resource") */
  url: string;
  /** Request headers as key-value pairs */
  headers: Record<string, string>;
  /** Signature algorithm (default: "ed25519") */
  algorithm?: SignatureAlgorithm;
  /** Signature label (default: "sig1") */
  label?: string;
  /** Additional covered components beyond the defaults */
  coveredComponents?: string[];
  /** Signature parameters to include (default: ["keyid", "created"]) */
  signatureParams?: string[];
}

/** Result of signing an HTTP request. */
export interface SignResult {
  /** The Signature header value */
  signature: string;
  /** The Signature-Input header value */
  signatureInput: string;
  /** All headers including signatures (merged with input headers) */
  headers: Record<string, string>;
}

/**
 * Determine which components to cover based on the request.
 * Follows the Open Payments / GNAP convention:
 * - Always: @method, @target-uri
 * - If present: authorization
 * - If body: content-digest, content-length, content-type
 */
export function getDefaultCoveredComponents(
  headers: Record<string, string>,
): string[] {
  const components: string[] = ["@method", "@target-uri"];
  const lowerHeaders = new Map(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]),
  );

  if (lowerHeaders.has("authorization")) {
    components.push("authorization");
  }
  if (lowerHeaders.has("content-digest")) {
    components.push("content-digest");
  }
  if (lowerHeaders.has("content-length")) {
    components.push("content-length");
  }
  if (lowerHeaders.has("content-type")) {
    components.push("content-type");
  }

  return components;
}

/**
 * Sign an HTTP request per RFC 9421.
 *
 * Returns the Signature and Signature-Input header values, plus a merged
 * headers object that includes the original headers plus the signature headers.
 *
 * @example
 * ```typescript
 * import { signRequest } from '@flarcos/http-message-signatures';
 * import { createPrivateKey } from 'node:crypto';
 *
 * const key = createPrivateKey(pemString);
 * const result = await signRequest({
 *   key,
 *   keyId: 'my-key-id',
 *   method: 'POST',
 *   url: 'https://api.example.com/resource',
 *   headers: {
 *     'Content-Type': 'application/json',
 *     'Content-Digest': 'sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:',
 *     'Content-Length': '42',
 *   },
 * });
 *
 * // Use result.headers in your HTTP request
 * ```
 */
export async function signRequest(params: SignRequestParams): Promise<SignResult> {
  const {
    key,
    keyId,
    method,
    url,
    headers,
    algorithm = "ed25519",
    label = "sig1",
    coveredComponents,
    signatureParams = ["keyid", "created"],
  } = params;

  const components = coveredComponents ?? getDefaultCoveredComponents(headers);
  const signingKey = createSigner(key, algorithm, keyId);

  const { headers: signedHeaders } = await httpbis.signMessage(
    {
      key: signingKey,
      name: label,
      params: signatureParams,
      fields: components,
    },
    {
      method,
      url,
      headers: { ...headers },
    },
  );

  const signature = signedHeaders["Signature"] as string;
  const signatureInput = signedHeaders["Signature-Input"] as string;

  return {
    signature,
    signatureInput,
    headers: {
      ...headers,
      Signature: signature,
      "Signature-Input": signatureInput,
    },
  };
}
