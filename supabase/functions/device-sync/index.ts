import {
  adminClient,
  authenticateDevice,
  corsHeaders,
  encryptRecoveryCode,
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
    const op = String(body.op ?? "sync").trim();

    // Update last_seen_at (also keeps Supabase free-tier project active!)
    await db
      .from("devices")
      .update({ last_seen_at: new Date().toISOString() })
      .eq("id", device.id);

    if (op === "heartbeat") {
      return jsonResponse({ ok: true, serverEpochSec: Math.floor(Date.now() / 1000) });
    }

    if (op === "cancel_request") {
      const requestCode = String(body.requestCode ?? "").trim().toUpperCase();
      await db
        .from("approval_requests")
        .update({ status: "cancelled" })
        .eq("device_id", device.id)
        .eq("request_code", requestCode)
        .eq("status", "pending");
      return jsonResponse({ ok: true });
    }

    if (op === "mark_consumed") {
      const requestCode = String(body.requestCode ?? "").trim().toUpperCase();
      await db
        .from("approval_requests")
        .update({ status: "consumed", consumed_at: new Date().toISOString() })
        .eq("device_id", device.id)
        .eq("request_code", requestCode)
        .in("status", ["approved", "denied"]);
      return jsonResponse({ ok: true });
    }

    if (op === "store_recovery_code") {
      const recoveryCode = String(body.recoveryCode ?? "").trim().toUpperCase();
      if (recoveryCode.length < 12 || recoveryCode.length > 32) {
        return jsonResponse({ ok: false, error: "Invalid recovery code" }, 400);
      }
      const { data: link } = await db
        .from("partner_links")
        .select("id, partner_user_id")
        .eq("device_id", device.id)
        .eq("status", "active")
        .maybeSingle();
      if (!link || !link.partner_user_id) {
        return jsonResponse({ ok: false, error: "No active partner link" }, 409);
      }
      const { ciphertextB64, ivB64 } = await encryptRecoveryCode(recoveryCode);
      const { error } = await db.from("recovery_codes").upsert({
        link_id: link.id,
        partner_user_id: link.partner_user_id,
        code_ciphertext_b64: ciphertextB64,
        iv_b64: ivB64,
        issued_at: new Date().toISOString(),
        consumed_at: null,
      });
      if (error) throw error;
      return jsonResponse({ ok: true });
    }

    if (op === "recovery_consumed_alert") {
      // Find the most recent active or revoked link to notify the partner
      const { data: link } = await db
        .from("partner_links")
        .select("id, partner_user_id, status")
        .eq("device_id", device.id)
        .in("status", ["active", "revoked"])
        .order("accepted_at", { ascending: false })
        .limit(1)
        .maybeSingle();

      if (link?.id && link.partner_user_id) {
        await db
          .from("recovery_codes")
          .update({ consumed_at: new Date().toISOString() })
          .eq("link_id", link.id);
        await db
          .from("partner_links")
          .update({ status: "revoked", revoked_at: new Date().toISOString() })
          .eq("id", link.id)
          .eq("status", "active");
        await db.from("partner_alerts").insert({
          link_id: link.id,
          device_id: device.id,
          partner_user_id: link.partner_user_id,
          severity: "critical",
          category: "recovery_used",
          title: "تنبيه حرج: استخدام رمز الطوارئ الأوفلاين",
          body: `تم استخدام رمز الطوارئ على الجهاز (${device.device_name}) وفُك الارتباط تلقائياً.`,
        });
        await pushToPartner(db, link.partner_user_id, {
          type: "recovery_used",
          deviceName: device.device_name,
          title: `تنبيه حرج — ${device.device_name}`,
          body: "تم استخدام رمز الطوارئ الأوفلاين لفك ارتباط الجهاز.",
        });
      }
      return jsonResponse({ ok: true });
    }

    if (op === "unlink") {
      await db
        .from("partner_links")
        .update({ status: "revoked", revoked_at: new Date().toISOString() })
        .eq("device_id", device.id)
        .eq("status", "active");
      return jsonResponse({ ok: true });
    }

    // Default op: "sync"
    // Expire overdue unanswered pending invites/requests ONLY — NEVER expire approved decisions!
    const nowIso = new Date().toISOString();
    await db
      .from("partner_links")
      .update({ status: "expired" })
      .eq("device_id", device.id)
      .eq("status", "pending")
      .lte("invite_expires_at", nowIso);

    await db
      .from("approval_requests")
      .update({ status: "expired" })
      .eq("device_id", device.id)
      .eq("status", "pending")
      .lte("expires_at", nowIso);

    // Fetch latest active or pending link
    const { data: link } = await db
      .from("partner_links")
      .select("id, status, partner_email_lower, partner_name, partner_sign_pubkey_xy_hex, partner_key_id, accepted_at, revoked_at")
      .eq("device_id", device.id)
      .in("status", ["active", "pending"])
      .order("created_at", { ascending: false })
      .limit(1)
      .maybeSingle();

    // If no active/pending, report most recent rejected/revoked/expired for UI feedback
    let linkState = link;
    if (!linkState) {
      const { data: lastLink } = await db
        .from("partner_links")
        .select("id, status, partner_email_lower, partner_name, partner_sign_pubkey_xy_hex, partner_key_id, accepted_at, revoked_at")
        .eq("device_id", device.id)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();
      linkState = lastLink ?? null;
    }

    // Return all unconsumed decisions (approved / denied — approved NEVER expire!) + pending/expired codes
    const { data: requests } = await db
      .from("approval_requests")
      .select("id, request_code, action_type, target_sha256, status, decision_sig_p1363_b64, decision_key_id, decided_at")
      .eq("device_id", device.id)
      .in("status", ["approved", "denied", "expired"])
      .order("created_at", { ascending: true })
      .limit(50);

    return jsonResponse({
      ok: true,
      serverEpochSec: Math.floor(Date.now() / 1000),
      link: linkState
        ? {
            id: linkState.id,
            status: linkState.status,
            partnerEmail: linkState.partner_email_lower,
            partnerName: linkState.partner_name ?? "",
            partnerSignPubKeyXYHex: linkState.partner_sign_pubkey_xy_hex ?? "",
            partnerKeyId: linkState.partner_key_id ?? "",
          }
        : null,
      decisions: (requests ?? []).map((r) => ({
        remoteRequestUuid: r.id,
        requestCode: r.request_code,
        actionType: r.action_type,
        targetSha256: r.target_sha256,
        status: r.status,
        signatureP1363B64: r.decision_sig_p1363_b64 ?? "",
        partnerKeyId: r.decision_key_id ?? "",
        decidedAt: r.decided_at ?? 0,
      })),
    });
  } catch (err) {
    console.error("device-sync error:", err);
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
});
