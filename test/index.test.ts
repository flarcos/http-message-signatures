import { describe, it, expect } from "vitest";
import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import {
  signRequest,
  computeContentDigest,
  verifyContentDigest,
  loadKey,
  derivePublicKey,
  exportPublicJwk,
  jwkThumbprint,
  getDefaultCoveredComponents,
} from "../src/index.js";

// Test Ed25519 key
const TEST_KEY_PEM = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIGKgHIKkyciU4CeVPX205ymcia4H9yB/b9qOi3rd8Rm7
-----END PRIVATE KEY-----`;

describe("signRequest", () => {
  it("signs a GET request with @method and @target-uri", async () => {
    const key = loadKey(TEST_KEY_PEM);
    const result = await signRequest({
      key,
      keyId: "test-key-1",
      method: "GET",
      url: "https://api.example.com/resource",
      headers: {},
    });

    expect(result.signature).toBeDefined();
    expect(result.signatureInput).toBeDefined();
    expect(result.signatureInput).toContain("sig1=");
    expect(result.signatureInput).toContain('"@method"');
    expect(result.signatureInput).toContain('"@target-uri"');
    expect(result.signatureInput).toContain('keyid="test-key-1"');
    expect(result.headers["Signature"]).toBe(result.signature);
    expect(result.headers["Signature-Input"]).toBe(result.signatureInput);
  });

  it("includes authorization in covered components when present", async () => {
    const key = loadKey(TEST_KEY_PEM);
    const result = await signRequest({
      key,
      keyId: "test-key-1",
      method: "GET",
      url: "https://api.example.com/resource",
      headers: {
        Authorization: "GNAP some-token",
      },
    });

    expect(result.signatureInput).toContain('"authorization"');
  });

  it("includes body-related components for POST with Content-Digest", async () => {
    const key = loadKey(TEST_KEY_PEM);
    const body = JSON.stringify({ amount: "100" });
    const digest = computeContentDigest(body);

    const result = await signRequest({
      key,
      keyId: "test-key-1",
      method: "POST",
      url: "https://api.example.com/payments",
      headers: {
        "Content-Type": "application/json",
        "Content-Digest": digest,
        "Content-Length": String(Buffer.byteLength(body)),
      },
    });

    expect(result.signatureInput).toContain('"content-digest"');
    expect(result.signatureInput).toContain('"content-length"');
    expect(result.signatureInput).toContain('"content-type"');
  });

  it("uses custom covered components when provided", async () => {
    const key = loadKey(TEST_KEY_PEM);
    const result = await signRequest({
      key,
      keyId: "test-key-1",
      method: "GET",
      url: "https://api.example.com/resource",
      headers: { "X-Custom": "value" },
      coveredComponents: ["@method", "@target-uri", "x-custom"],
    });

    expect(result.signatureInput).toContain('"x-custom"');
  });

  it("uses custom label", async () => {
    const key = loadKey(TEST_KEY_PEM);
    const result = await signRequest({
      key,
      keyId: "test-key-1",
      method: "GET",
      url: "https://api.example.com/resource",
      headers: {},
      label: "gnap-sig",
    });

    expect(result.signatureInput).toContain("gnap-sig=");
  });

  it("produces different signatures for different requests", async () => {
    const key = loadKey(TEST_KEY_PEM);

    const result1 = await signRequest({
      key,
      keyId: "test-key-1",
      method: "GET",
      url: "https://api.example.com/a",
      headers: {},
    });

    const result2 = await signRequest({
      key,
      keyId: "test-key-1",
      method: "GET",
      url: "https://api.example.com/b",
      headers: {},
    });

    expect(result1.signature).not.toBe(result2.signature);
  });

  it("merges signature headers with original headers", async () => {
    const key = loadKey(TEST_KEY_PEM);
    const result = await signRequest({
      key,
      keyId: "test-key-1",
      method: "GET",
      url: "https://api.example.com/resource",
      headers: { Accept: "application/json" },
    });

    expect(result.headers["Accept"]).toBe("application/json");
    expect(result.headers["Signature"]).toBeDefined();
    expect(result.headers["Signature-Input"]).toBeDefined();
  });
});

describe("computeContentDigest", () => {
  it("computes sha-256 digest from string", () => {
    const digest = computeContentDigest('{"hello":"world"}');
    expect(digest).toMatch(/^sha-256=:.+:$/);
  });

  it("computes sha-256 digest from Buffer", () => {
    const buffer = Buffer.from('{"hello":"world"}', "utf-8");
    const digest = computeContentDigest(buffer);
    expect(digest).toMatch(/^sha-256=:.+:$/);
  });

  it("computes sha-512 digest", () => {
    const digest = computeContentDigest('{"hello":"world"}', "sha-512");
    expect(digest).toMatch(/^sha-512=:.+:$/);
  });

  it("produces consistent results", () => {
    const body = '{"amount":"100","currency":"EUR"}';
    const d1 = computeContentDigest(body);
    const d2 = computeContentDigest(body);
    expect(d1).toBe(d2);
  });

  it("produces different results for different bodies", () => {
    const d1 = computeContentDigest("body-a");
    const d2 = computeContentDigest("body-b");
    expect(d1).not.toBe(d2);
  });
});

describe("verifyContentDigest", () => {
  it("verifies a valid sha-256 digest", () => {
    const body = '{"hello":"world"}';
    const digest = computeContentDigest(body);
    expect(verifyContentDigest(body, digest)).toBe(true);
  });

  it("rejects a tampered body", () => {
    const digest = computeContentDigest('{"hello":"world"}');
    expect(verifyContentDigest('{"hello":"tampered"}', digest)).toBe(false);
  });

  it("rejects invalid header format", () => {
    expect(verifyContentDigest("body", "invalid-header")).toBe(false);
  });

  it("verifies sha-512 digest", () => {
    const body = "test body";
    const digest = computeContentDigest(body, "sha-512");
    expect(verifyContentDigest(body, digest)).toBe(true);
  });
});

describe("key utilities", () => {
  it("loads a key from PEM", () => {
    const key = loadKey(TEST_KEY_PEM);
    expect(key.type).toBe("private");
    expect(key.asymmetricKeyType).toBe("ed25519");
  });

  it("derives a public key", () => {
    const privateKey = loadKey(TEST_KEY_PEM);
    const publicKey = derivePublicKey(privateKey);
    expect(publicKey.type).toBe("public");
    expect(publicKey.asymmetricKeyType).toBe("ed25519");
  });

  it("exports public key as JWK", () => {
    const key = loadKey(TEST_KEY_PEM);
    const jwk = exportPublicJwk(key);
    expect(jwk.kty).toBe("OKP");
    expect(jwk.crv).toBe("Ed25519");
    expect((jwk as Record<string, unknown>).x).toBeDefined();
  });

  it("computes JWK thumbprint", () => {
    const key = loadKey(TEST_KEY_PEM);
    const jwk = exportPublicJwk(key);
    const thumbprint = jwkThumbprint(jwk);
    expect(thumbprint).toBeDefined();
    expect(thumbprint.length).toBeGreaterThan(10);
    // Should not contain padding or non-base64url chars
    expect(thumbprint).not.toContain("=");
    expect(thumbprint).not.toContain("+");
    expect(thumbprint).not.toContain("/");
  });

  it("produces consistent thumbprints", () => {
    const key = loadKey(TEST_KEY_PEM);
    const jwk = exportPublicJwk(key);
    const t1 = jwkThumbprint(jwk);
    const t2 = jwkThumbprint(jwk);
    expect(t1).toBe(t2);
  });
});

describe("getDefaultCoveredComponents", () => {
  it("always includes @method and @target-uri", () => {
    const components = getDefaultCoveredComponents({});
    expect(components).toContain("@method");
    expect(components).toContain("@target-uri");
  });

  it("includes authorization when present", () => {
    const components = getDefaultCoveredComponents({
      Authorization: "GNAP token",
    });
    expect(components).toContain("authorization");
  });

  it("includes body headers when present", () => {
    const components = getDefaultCoveredComponents({
      "Content-Digest": "sha-256=:abc:",
      "Content-Length": "42",
      "Content-Type": "application/json",
    });
    expect(components).toContain("content-digest");
    expect(components).toContain("content-length");
    expect(components).toContain("content-type");
  });
});
