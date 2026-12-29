import { SupabaseClient } from "https://esm.sh/@supabase/supabase-js@2.49.1";

interface ServiceAccount {
  project_id: string;
  client_email: string;
  private_key: string;
  token_uri?: string;
}

let cachedAccessToken: { token: string; expiresAtMs: number; projectId: string } | null = null;

function base64UrlEncode(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToArrayBuffer(pem: string): ArrayBuffer {
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  const bin = atob(clean);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

async function getFcmAccessToken(): Promise<{ token: string; projectId: string } | null> {
  const raw = Deno.env.get("FCM_SERVICE_ACCOUNT_JSON") ?? "";
  if (!raw.trim()) return null;

  const nowMs = Date.now();
  if (cachedAccessToken && cachedAccessToken.expiresAtMs - 60_000 > nowMs) {
    return { token: cachedAccessToken.token, projectId: cachedAccessToken.projectId };
  }

  let sa: ServiceAccount;
  try {
    sa = JSON.parse(raw) as ServiceAccount;
  } catch {
    console.error("Invalid FCM_SERVICE_ACCOUNT_JSON secret");
    return null;
  }
  if (!sa.project_id || !sa.client_email || !sa.private_key) return null;

  const nowSec = Math.floor(nowMs / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const tokenUri = sa.token_uri || "https://oauth2.googleapis.com/token";
  const claim = base64UrlEncode(
    JSON.stringify({
      iss: sa.client_email,
      scope: "https://www.googleapis.com/auth/firebase.messaging",
      aud: tokenUri,
      iat: nowSec,
      exp: nowSec + 3600,
    }),
  );
  const signingInput = `${header}.${claim}`;
  const cryptoKey = await crypto.subtle.importKey(
    "pkcs8",
    pemToArrayBuffer(sa.private_key),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign(
    "RSASSA-PKCS1-v1_5",
    cryptoKey,
    new TextEncoder().encode(signingInput),
  );
  const assertion = `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;

  const resp = await fetch(tokenUri, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
  });
  if (!resp.ok) {
    console.error("FCM OAuth token exchange failed:", resp.status, await resp.text());
    return null;
  }
  const json = await resp.json() as { access_token: string; expires_in?: number };
  const ttlMs = ((json.expires_in ?? 3500) - 60) * 1000;
  cachedAccessToken = {
    token: json.access_token,
    expiresAtMs: nowMs + ttlMs,
    projectId: sa.project_id,
  };
  return { token: json.access_token, projectId: sa.project_id };
}

/**
 * Sends high-priority FCM DATA-ONLY message to every active device belonging to partnerUserId.
 * Data-only guarantees QaydFirebaseMessagingService.onMessageReceived runs even when app is killed/Doze!
 * Notification never includes Allow/Deny action buttons (tap opens decision confirmation screen).
 */
export async function pushToPartner(
  db: SupabaseClient,
  partnerUserId: string,
  data: Record<string, string>,
): Promise<number> {
  const auth = await getFcmAccessToken();
  if (!auth) return 0;

  const { data: devs } = await db
    .from("partner_devices")
    .select("id, fcm_token")
    .eq("user_id", partnerUserId)
    .eq("is_active", true);

  if (!devs || devs.length === 0) return 0;

  const endpoint = `https://fcm.googleapis.com/v1/projects/${auth.projectId}/messages:send`;
  let sent = 0;
  for (const dev of devs) {
    if (!dev.fcm_token) continue;
    try {
      const resp = await fetch(endpoint, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${auth.token}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          message: {
            token: dev.fcm_token,
            android: {
              priority: "HIGH",
              ttl: "86400s",
            },
            data,
          },
        }),
      });
      if (resp.ok) {
        sent++;
      } else {
        const errText = await resp.text();
        console.warn("FCM send failed:", resp.status, errText);
        if (resp.status === 404 || errText.includes("UNREGISTERED")) {
          await db.from("partner_devices").update({ fcm_token: "" }).eq("id", dev.id);
        }
      }
    } catch (e) {
      console.warn("FCM network error:", e);
    }
  }
  return sent;
}
