import {
  adminClient,
  buildCanonicalDecisionPayload,
  corsHeaders,
  getAuthenticatedUser,
  jsonResponse,
  verifyEcdsaP256P1363,
} from "../_shared/crypto.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return jsonResponse({ ok: false, error: "Method not allowed" }, 405);

  try {
    const db = adminClient();
    const user = await getAuthenticatedUser(req, db);
    if (!user) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);

    const body = await req.json();
    const requestId = String(body.requestId ?? "").trim();
    const decision = body.decision === "approved" || body.decision === "denied" ? body.decision : null;
    const sigB64 = String(body.signatureP1363B64 ?? "").trim();
    const keyId = String(body.partnerKeyId ?? "").trim();
    const decidedAt = Number(body.decidedAt ?? 0);

    if (!requestId || !decision || !sigB64 || !keyId || !Number.isFinite(decidedAt) || decidedAt <= 0) {
      return jsonResponse({ ok: false, error: "بيانات القرار غير مكتملة." }, 400);
    }

    const { data: reqRow } = await db
      .from("approval_requests")
      .select("*, devices(device_code), partner_links(partner_sign_pubkey_xy_hex, partner_key_id, status)")
      .eq("id", requestId)
      .maybeSingle();

    if (!reqRow) return jsonResponse({ ok: false, error: "الطلب غير موجود." }, 404);
    if (reqRow.partner_user_id !== user.id) {
      return jsonResponse({ ok: false, error: "غير مصرّح لك باتخاذ قرار على هذا الطلب." }, 403);
    }
    if (reqRow.status !== "pending") {
      return jsonResponse({ ok: false, error: "تم الرد على هذا الطلب أو إلغاؤه مسبقاً." }, 409);
    }
    if (new Date(reqRow.expires_at).getTime() <= Date.now()) {
      await db.from("approval_requests").update({ status: "expired" }).eq("id", requestId);
      return jsonResponse({ ok: false, error: "انتهت مهلة انتظار هذا الطلب (24 ساعة)." }, 410);
    }

    const link = reqRow.partner_links as { partner_sign_pubkey_xy_hex: string | null; partner_key_id: string | null; status: string } | null;
    const dev = reqRow.devices as { device_code: string } | null;
    if (!link || link.status !== "active" || !link.partner_sign_pubkey_xy_hex || !dev?.device_code) {
      return jsonResponse({ ok: false, error: "رابط الشراكة غير نشط." }, 409);
    }
    if (link.partner_key_id !== keyId) {
      return jsonResponse({ ok: false, error: "مفتاح التوقيع لا يطابق هاتف الشريك الحالي — يرجى تحديث المفتاح أولاً." }, 409);
    }

    const canonical = buildCanonicalDecisionPayload(
      reqRow.request_code,
      dev.device_code,
      reqRow.action_type,
      reqRow.target_sha256,
      decision,
      decidedAt,
    );
    const sigOk = await verifyEcdsaP256P1363(canonical, sigB64, link.partner_sign_pubkey_xy_hex);
    if (!sigOk) {
      return jsonResponse({ ok: false, error: "فشل التحقق من التوقيع الرقمي للقرار." }, 403);
    }

    // Atomic transition pending -> approved/denied (prevents double-tap race condition)
    const { data: updated, error } = await db.rpc("decide_approval_request", {
      p_request_id: requestId,
      p_partner_user_id: user.id,
      p_decision: decision,
      p_sig_b64: sigB64,
      p_key_id: keyId,
      p_decided_at: decidedAt,
    });
    if (error || !updated || !updated.id) {
      return jsonResponse({ ok: false, error: "تمت معالجة هذا الطلب مسبقاً." }, 409);
    }

    return jsonResponse({
      ok: true,
      requestId: updated.id,
      requestCode: updated.request_code,
      status: updated.status,
      decidedAt: updated.decided_at,
    });
  } catch (err) {
    console.error("request-decide error:", err);
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
});
