import {
  adminClient,
  corsHeaders,
  getAuthenticatedUser,
  jsonResponse,
  randomTokenHex,
  sha256Hex,
} from "../_shared/crypto.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return jsonResponse({ ok: false, error: "Method not allowed" }, 405);

  try {
    const db = adminClient();
    const user = await getAuthenticatedUser(req, db);
    if (!user) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);

    const body = await req.json();
    const deviceCode = String(body.deviceCode ?? "").trim().toUpperCase();
    const deviceName = String(body.deviceName ?? "").trim().slice(0, 80) || "جهاز قَيد";
    const platform = body.platform === "android" ? "android" : "windows";
    const appVersion = String(body.appVersion ?? "").trim().slice(0, 32);

    if (deviceCode.length < 4 || deviceCode.length > 64) {
      return jsonResponse({ ok: false, error: "Invalid deviceCode" }, 400);
    }

    // Check if device_code already belongs to another user (prevent hijacking!)
    const { data: existing } = await db
      .from("devices")
      .select("id, owner_user_id")
      .eq("device_code", deviceCode)
      .maybeSingle();

    if (existing && existing.owner_user_id !== user.id) {
      return jsonResponse({ ok: false, error: "هذا الجهاز مرتبط بحساب آخر بالفعل." }, 409);
    }

    const deviceToken = randomTokenHex(32);
    const tokenHash = await sha256Hex(deviceToken);

    let deviceUuid = existing?.id as string | undefined;
    if (deviceUuid) {
      const { error } = await db
        .from("devices")
        .update({
          device_name: deviceName,
          platform,
          app_version: appVersion,
          device_token_hash: tokenHash,
          last_seen_at: new Date().toISOString(),
        })
        .eq("id", deviceUuid);
      if (error) throw error;
    } else {
      const { data: inserted, error } = await db
        .from("devices")
        .insert({
          owner_user_id: user.id,
          device_code: deviceCode,
          device_name: deviceName,
          platform,
          app_version: appVersion,
          device_token_hash: tokenHash,
        })
        .select("id")
        .single();
      if (error) throw error;
      deviceUuid = inserted.id;
    }

    // Ensure profile exists
    await db.from("profiles").upsert({
      user_id: user.id,
      email: (user.email ?? "").trim().toLowerCase(),
      updated_at: new Date().toISOString(),
    });

    return jsonResponse({
      ok: true,
      deviceUuid,
      deviceCode,
      deviceToken,
      ownerEmail: (user.email ?? "").trim().toLowerCase(),
    });
  } catch (err) {
    console.error("device-register error:", err);
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
});
