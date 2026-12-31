import {
  adminClient,
  authenticateDevice,
  corsHeaders,
  jsonResponse,
} from "../_shared/crypto.ts";
import { pushToPartner } from "../_shared/fcm.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return jsonResponse({ ok: false, error: "Method not allowed" }, 405);

  try {
    const db = adminClient();
    const device = await authenticateDevice(req, db);
    if (!device) return jsonResponse({ ok: false, error: "Unauthorized device" }, 401);

    const body = await req.json();
    const requestCode = String(body.requestCode ?? "").trim().toUpperCase();
    const actionType = String(body.actionType ?? "").trim().slice(0, 64);
    const actionLabel = String(body.actionLabel ?? actionType).trim().slice(0, 240);
    const targetSha256 = String(body.targetSha256 ?? "").trim().toLowerCase();

    if (!/^[A-F0-9]{6,16}$/.test(requestCode) || !actionType || !/^[0-9a-f]{64}$/.test(targetSha256)) {
      return jsonResponse({ ok: false, error: "Invalid request payload" }, 400);
    }

    const { data: link } = await db
      .from("partner_links")
      .select("id, partner_user_id, status")
      .eq("device_id", device.id)
      .eq("status", "active")
      .maybeSingle();

    if (!link || !link.partner_user_id) {
      return jsonResponse({ ok: false, error: "لا يوجد شريك أمان نشط مرتبط بهذا الجهاز." }, 409);
    }

    // Expire stale pending requests first (never touches approved!)
    await db
      .from("approval_requests")
      .update({ status: "expired" })
      .eq("device_id", device.id)
      .eq("status", "pending")
      .lte("expires_at", new Date().toISOString());

    // Rate limiting: max 5 active pending, max 20 created in last hour (run in parallel for lower latency)
    const oneHourAgo = new Date(Date.now() - 60 * 60 * 1000).toISOString();
    const [{ count: pendingCount }, { count: hourCount }] = await Promise.all([
      db
        .from("approval_requests")
        .select("id", { count: "exact", head: true })
        .eq("device_id", device.id)
        .eq("status", "pending"),
      db
        .from("approval_requests")
        .select("id", { count: "exact", head: true })
        .eq("device_id", device.id)
        .gte("created_at", oneHourAgo),
    ]);

    if ((pendingCount ?? 0) >= 5) {
      return jsonResponse({ ok: false, error: "لديك 5 طلبات معلّقة بالفعل — انتظر رد الشريك أو ألغِ أحدها." }, 429);
    }

    if ((hourCount ?? 0) >= 20) {
      return jsonResponse({ ok: false, error: "تجاوزت الحد المسموح (20 طلباً في الساعة). حاول لاحقاً." }, 429);
    }

    // Pending unanswered requests expire after 24h; once approved they NEVER expire until consumed!
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
    const { data: inserted, error } = await db
      .from("approval_requests")
      .insert({
        request_code: requestCode,
        link_id: link.id,
        device_id: device.id,
        owner_user_id: device.owner_user_id,
        partner_user_id: link.partner_user_id,
        action_type: actionType,
        action_label: actionLabel,
        target_sha256: targetSha256,
        status: "pending",
        expires_at: expiresAt,
      })
      .select("id, request_code, status, expires_at")
      .single();

    if (error) {
      if (error.code === "23505") {
        return jsonResponse({ ok: false, error: "Duplicate request code" }, 409);
      }
      throw error;
    }

    // High-priority data-only FCM push (NO Allow/Deny action buttons inside the notification!)
    await pushToPartner(db, link.partner_user_id, {
      type: "approval_request",
      requestId: inserted.id,
      requestCode: inserted.request_code,
      deviceName: device.device_name,
      platform: device.platform,
      actionType,
      actionLabel,
      title: `طلب موافقة — ${device.device_name}`,
      body: actionLabel,
    });

    return jsonResponse({
      ok: true,
      remoteRequestUuid: inserted.id,
      requestCode: inserted.request_code,
      status: inserted.status,
      expiresAt: inserted.expires_at,
    });
  } catch (err) {
    console.error("request-create error:", err);
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
});
