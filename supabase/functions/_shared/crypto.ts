import { createClient, SupabaseClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

export const corsHeaders: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-qayd-device-token",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

export function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

export function adminClient(): SupabaseClient {
  const url = Deno.env.get("SUPABASE_URL") ?? "";
  let serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") ?? "";
  if (!serviceKey) {
    const rawSecrets = Deno.env.get("SUPABASE_SECRET_KEYS") ?? "";
    if (rawSecrets) {
      try {
        serviceKey = (JSON.parse(rawSecrets) as Record<string, string>)["default"] ?? "";
      } catch {
        serviceKey = "";
      }
    }
  }
  if (!url || !serviceKey) {
    throw new Error("Missing SUPABASE_URL or service/secret key");
  }
  return createClient(url, serviceKey, {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}

export async function getAuthenticatedUser(req: Request, db: SupabaseClient) {
  const auth = req.headers.get("Authorization") ?? "";
  if (!auth.startsWith("Bearer ")) return null;
  const jwt = auth.slice("Bearer ".length).trim();
  if (!jwt) return null;
  const { data, error } = await db.auth.getUser(jwt);
  if (error || !data?.user) return null;
  return data.user;
}

export function normalizeEmail(email: unknown): string {
  return typeof email === "string" ? email.trim().toLowerCase() : "";
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    return new Uint8Array(0);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === "string" ? new TextEncoder().encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(new Uint8Array(digest));
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export function randomTokenHex(byteLen = 32): string {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

/**
 * Authenticates a protected device via X-Qayd-Device-Token header.
 * Returns the device row from public.devices or null if invalid.
 */
export async function authenticateDevice(req: Request, db: SupabaseClient) {
  const rawToken = (req.headers.get("X-Qayd-Device-Token") ?? "").trim();
  if (rawToken.length < 32) return null;
  const tokenHash = await sha256Hex(rawToken);
  const { data, error } = await db
    .from("devices")
    .select("*")
    .eq("device_token_hash", tokenHash)
    .limit(1)
    .maybeSingle();
  if (error || !data) return null;
  if (!timingSafeEqualStr(tokenHash, data.device_token_hash)) return null;
  return data;
}

/**
 * Canonical ASCII decision payload — must match Windows C++ and Android Kotlin byte-for-byte!
 * Note: Approved decisions NEVER expire before first consumption (no apply_expires_at field).
 */
export function buildCanonicalDecisionPayload(
  requestCode: string,
  deviceCode: string,
  actionType: string,
  targetSha256: string,
  decision: "approved" | "denied",
  decidedAt: number,
): string {
  return `v1|${requestCode}|${deviceCode}|${actionType}|${targetSha256.toLowerCase()}|${decision}|${decidedAt}`;
}

/**
 * Verifies raw 64-byte IEEE P1363 ECDSA P-256 signature (Base64) against
 * raw 64-byte X||Y public key (128 hex chars) using Web Crypto API.
 */
export async function verifyEcdsaP256P1363(
  canonicalPayload: string,
  sigB64: string,
  pubXYHex: string,
): Promise<boolean> {
  try {
    const pubXY = hexToBytes(pubXYHex);
    if (pubXY.length !== 64) return false;
    const uncompressed = new Uint8Array(65);
    uncompressed[0] = 0x04;
    uncompressed.set(pubXY, 1);

    const sig = base64ToBytes(sigB64);
    if (sig.length !== 64) return false;

    const key = await crypto.subtle.importKey(
      "raw",
      uncompressed,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const msg = new TextEncoder().encode(canonicalPayload);
    return await crypto.subtle.verify(
      { name: "ECDSA", hash: { name: "SHA-256" } },
      key,
      sig,
      msg,
    );
  } catch {
    return false;
  }
}

async function getRecoveryAesKey(): Promise<CryptoKey> {
  const secret = Deno.env.get("RECOVERY_ENC_KEY") ?? "";
  if (secret.length < 32) {
    throw new Error("Missing or weak RECOVERY_ENC_KEY secret (need >= 32 chars)");
  }
  const keyBytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function encryptRecoveryCode(plain: string): Promise<{ ciphertextB64: string; ivB64: string }> {
  const key = await getRecoveryAesKey();
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    new TextEncoder().encode(plain),
  );
  return {
    ciphertextB64: bytesToBase64(new Uint8Array(ct)),
    ivB64: bytesToBase64(iv),
  };
}

export async function decryptRecoveryCode(ciphertextB64: string, ivB64: string): Promise<string> {
  const key = await getRecoveryAesKey();
  const iv = base64ToBytes(ivB64);
  const ct = base64ToBytes(ciphertextB64);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ct);
  return new TextDecoder().decode(plain);
}
