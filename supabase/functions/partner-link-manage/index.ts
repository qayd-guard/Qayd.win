import {
  adminClient,
  authenticateDevice,
  corsHeaders,
  decryptRecoveryCode,
  getAuthenticatedUser,
  jsonResponse,
  normalizeEmail,
} from "../_shared/crypto.ts";
import { pushToPartner } from "../_shared/fcm.ts";

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return jsonResponse({ ok: false, error: "Method not allowed" }, 405);

  try {
    const db = adminClient();
    const body = await req.json();
    const op = String(body.op ?? "").trim();

    // ---------------- Device-authenticated invite ----------------
    if (op === "send_invite") {
      const device = await authenticateDevice(req, db);
      if (!device) return jsonResponse({ ok: false, error: "Invalid device credentials" }, 401);

      const partnerEmail = normalizeEmail(body.partnerEmail);
      const partnerName = String(body.partnerName ?? "").trim().slice(0, 60);
      if (!partnerEmail || !partnerEmail.includes("@")) {
        return jsonResponse({ ok: false, error: "أدخل بريد شريك الأمان بشكل صحيح." }, 400);
      }

      const { data: ownerProfile } = await db
        .from("profiles")
        .select("email")
        .eq("user_id", device.owner_user_id)
        .maybeSingle();

      const ownerEmail = normalizeEmail(ownerProfile?.email);
      if (ownerEmail && ownerEmail === partnerEmail) {
        return jsonResponse({ ok: false, error: "لا يمكنك ربط نفسك كشريك أمان — استخدم بريد شخص آخر." }, 400);
      }

      // Refuse silently replacing an active partner link
      const { data: activeLink } = await db
        .from("partner_links")
        .select("id")
        .eq("device_id", device.id)
        .eq("status", "active")
        .maybeSingle();
      if (activeLink) {
        return jsonResponse({ ok: false, error: "هذا الجهاز مرتبط بشريك أمان نشط بالفعل." }, 409);
      }

      // Cancel older pending invites for this device
      await db
        .from("partner_links")
        .update({ status: "revoked", revoked_at: new Date().toISOString() })
        .eq("device_id", device.id)
        .eq("status", "pending");

      // Lookup if partner already has a Qayd account
      const { data: partnerProfile } = await db
        .from("profiles")
        .select("user_id")
        .eq("email", partnerEmail)
        .maybeSingle();

      const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
      const { data: link, error } = await db
        .from("partner_links")
        .insert({
          device_id: device.id,
          owner_user_id: device.owner_user_id,
          owner_email_lower: ownerEmail,
          partner_email_lower: partnerEmail,
          partner_user_id: partnerProfile?.user_id ?? null,
          partner_name: partnerName,
          status: "pending",
          invite_expires_at: expiresAt,
        })
        .select("*")
        .single();
      if (error) throw error;

      if (partnerProfile?.user_id) {
        await pushToPartner(db, partnerProfile.user_id, {
          type: "partner_invite",
          linkId: link.id,
          deviceName: device.device_name,
          ownerEmail,
          title: "دعوة شريك أمان جديدة — قَيد",
          body: `طلب ${device.device_name} (${ownerEmail}) ربطك كشريك أمان.`,
        });
      }

      const partnerAccountExists = !!partnerProfile?.user_id;
      const warning = partnerAccountExists
        ? ""
        : "تنبيه: لا يوجد حساب قَيد مسجّل بهذا البريد الإلكتروني حتى الآن — تأكد من صحة الإملاء أو أن الشريك أنشأ حسابه.";

      return jsonResponse({
        ok: true,
        linkId: link.id,
        status: link.status,
        partnerEmail,
        partnerAccountExists,
        warning,
        inviteExpiresAt: expiresAt,
      });
    }

    if (op === "cancel_invite") {
      const device = await authenticateDevice(req, db);
      if (!device) return jsonResponse({ ok: false, error: "Invalid device credentials" }, 401);
      await db
        .from("partner_links")
        .update({ status: "revoked", revoked_at: new Date().toISOString() })
        .eq("device_id", device.id)
        .eq("status", "pending");
      return jsonResponse({ ok: true });
    }

    // ---------------- Partner JWT-authenticated operations ----------------
    const user = await getAuthenticatedUser(req, db);
    if (!user) return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
    const userEmail = normalizeEmail(user.email);

    // Ensure profile exists
    await db.from("profiles").upsert({
      user_id: user.id,
      email: userEmail,
      updated_at: new Date().toISOString(),
    });

    if (op === "register_partner_device") {
      const pubHex = String(body.signPubKeyXYHex ?? "").trim().toLowerCase();
      const fcmToken = String(body.fcmToken ?? "").trim();
      const deviceLabel = String(body.deviceLabel ?? "هاتف أندرويد").trim().slice(0, 80);
      const roleHint = body.roleHint === "partner_only" || body.roleHint === "both" ? body.roleHint : "protected";
      if (!/^[0-9a-f]{128}$/.test(pubHex)) {
        return jsonResponse({ ok: false, error: "Invalid ECDSA P-256 public key" }, 400);
      }

      await db.from("profiles").update({ role_hint: roleHint, updated_at: new Date().toISOString() }).eq("user_id", user.id);

      const { data: existing } = await db
        .from("partner_devices")
        .select("*")
        .eq("user_id", user.id)
        .eq("sign_pubkey_xy_hex", pubHex)
        .maybeSingle();

      if (existing) {
        const { data: updated, error } = await db
          .from("partner_devices")
          .update({
            fcm_token: fcmToken || existing.fcm_token,
            device_label: deviceLabel,
            is_active: true,
            last_seen_at: new Date().toISOString(),
          })
          .eq("id", existing.id)
          .select("*")
          .single();
        if (error) throw error;
        return jsonResponse({ ok: true, partnerKeyId: updated.id, signPubKeyXYHex: updated.sign_pubkey_xy_hex });
      }

      // Check whether partner already has active links signed with a DIFFERENT key
      const { data: activeLinks } = await db
        .from("partner_links")
        .select("id")
        .eq("partner_user_id", user.id)
        .eq("status", "active");

      const { data: inserted, error } = await db
        .from("partner_devices")
        .insert({
          user_id: user.id,
          device_label: deviceLabel,
          fcm_token: fcmToken,
          sign_pubkey_xy_hex: pubHex,
          platform: "android",
          is_active: !(activeLinks && activeLinks.length > 0), // Requires explicit rotate_partner_key if links exist!
        })
        .select("*")
        .single();
      if (error) throw error;

      return jsonResponse({
        ok: true,
        partnerKeyId: inserted.id,
        signPubKeyXYHex: inserted.sign_pubkey_xy_hex,
        needsKeyRotation: !!(activeLinks && activeLinks.length > 0),
      });
    }

    if (op === "rotate_partner_key") {
      // Immediate rotation approved by user design — deactivates old phone key right away!
      const pubHex = String(body.signPubKeyXYHex ?? "").trim().toLowerCase();
      const fcmToken = String(body.fcmToken ?? "").trim();
      const deviceLabel = String(body.deviceLabel ?? "هاتف أندرويد جديد").trim().slice(0, 80);
      if (!/^[0-9a-f]{128}$/.test(pubHex)) {
        return jsonResponse({ ok: false, error: "Invalid ECDSA P-256 public key" }, 400);
      }

      await db
        .from("partner_devices")
        .update({ is_active: false, fcm_token: "" })
        .eq("user_id", user.id)
        .neq("sign_pubkey_xy_hex", pubHex);

      let keyRow: { id: string; sign_pubkey_xy_hex: string };
      const { data: existing } = await db
        .from("partner_devices")
        .select("id, sign_pubkey_xy_hex")
        .eq("user_id", user.id)
        .eq("sign_pubkey_xy_hex", pubHex)
        .maybeSingle();

      if (existing) {
        await db
          .from("partner_devices")
          .update({ is_active: true, fcm_token: fcmToken, device_label: deviceLabel, last_seen_at: new Date().toISOString() })
          .eq("id", existing.id);
        keyRow = existing;
      } else {
        const { data: inserted, error } = await db
          .from("partner_devices")
          .insert({
            user_id: user.id,
            device_label: deviceLabel,
            fcm_token: fcmToken,
            sign_pubkey_xy_hex: pubHex,
            platform: "android",
            is_active: true,
          })
          .select("id, sign_pubkey_xy_hex")
          .single();
        if (error) throw error;
        keyRow = inserted;
      }

      // Immediately propagate new signing key to all active links owned by this partner
      const { data: links } = await db
        .from("partner_links")
        .select("id, device_id")
        .eq("partner_user_id", user.id)
        .eq("status", "active");

      if (links && links.length > 0) {
        await db
          .from("partner_links")
          .update({
            partner_sign_pubkey_xy_hex: keyRow.sign_pubkey_xy_hex,
            partner_key_id: keyRow.id,
          })
          .eq("partner_user_id", user.id)
          .eq("status", "active");

        for (const l of links) {
          await db.from("partner_alerts").insert({
            link_id: l.id,
            device_id: l.device_id,
            partner_user_id: user.id,
            severity: "info",
            category: "key_rotated",
            title: "تم نقل صلاحية شريك الأمان لهاتف جديد",
            body: `تم اعتماد المفتاح الجديد (${deviceLabel}) فوراً وإيقاف الهاتف القديم.`,
          });
        }
      }

      return jsonResponse({ ok: true, partnerKeyId: keyRow.id, signPubKeyXYHex: keyRow.sign_pubkey_xy_hex });
    }

    if (op === "accept_invite") {
      const linkId = String(body.linkId ?? "").trim();
      const pubHex = String(body.signPubKeyXYHex ?? "").trim().toLowerCase();
      const fcmToken = String(body.fcmToken ?? "").trim();
      const deviceLabel = String(body.deviceLabel ?? "هاتف أندرويد").trim().slice(0, 80);

      if (!linkId || !/^[0-9a-f]{128}$/.test(pubHex)) {
        return jsonResponse({ ok: false, error: "بيانات قبول الدعوة غير مكتملة." }, 400);
      }

      const { data: link } = await db
        .from("partner_links")
        .select("*")
        .eq("id", linkId)
        .eq("status", "pending")
        .maybeSingle();

      if (!link) return jsonResponse({ ok: false, error: "الدعوة غير موجودة أو انتهت صلاحيتها." }, 404);
      if (new Date(link.invite_expires_at).getTime() <= Date.now()) {
        await db.from("partner_links").update({ status: "expired" }).eq("id", linkId);
        return jsonResponse({ ok: false, error: "انتهت صلاحية دعوة الربط (7 أيام)." }, 410);
      }
      if (link.owner_user_id === user.id) {
        return jsonResponse({ ok: false, error: "لا يمكنك قبول دعوة من حسابك نفسه." }, 400);
      }
      if (link.partner_email_lower !== userEmail) {
        return jsonResponse({ ok: false, error: "هذه الدعوة موجّهة لبريد إلكتروني آخر." }, 403);
      }

      // Ensure partner device key exists & is active
      let keyId: string;
      const { data: existingKey } = await db
        .from("partner_devices")
        .select("id")
        .eq("user_id", user.id)
        .eq("sign_pubkey_xy_hex", pubHex)
        .maybeSingle();

      if (existingKey) {
        keyId = existingKey.id;
        await db
          .from("partner_devices")
          .update({ fcm_token: fcmToken, device_label: deviceLabel, is_active: true, last_seen_at: new Date().toISOString() })
          .eq("id", keyId);
      } else {
        const { data: insKey, error: kErr } = await db
          .from("partner_devices")
          .insert({
            user_id: user.id,
            device_label: deviceLabel,
            fcm_token: fcmToken,
            sign_pubkey_xy_hex: pubHex,
            platform: "android",
            is_active: true,
          })
          .select("id")
          .single();
        if (kErr) throw kErr;
        keyId = insKey.id;
      }

      const { error: uErr } = await db
        .from("partner_links")
        .update({
          partner_user_id: user.id,
          partner_sign_pubkey_xy_hex: pubHex,
          partner_key_id: keyId,
          status: "active",
          accepted_at: new Date().toISOString(),
        })
        .eq("id", linkId)
        .eq("status", "pending");

      if (uErr) return jsonResponse({ ok: false, error: "تعذّر تفعيل الربط — قد يكون الجهاز مرتبطاً بشريك آخر." }, 409);

      return jsonResponse({ ok: true, linkId, partnerKeyId: keyId, status: "active" });
    }

    if (op === "reject_invite") {
      const linkId = String(body.linkId ?? "").trim();
      await db
        .from("partner_links")
        .update({ status: "rejected", revoked_at: new Date().toISOString() })
        .eq("id", linkId)
        .eq("partner_email_lower", userEmail)
        .eq("status", "pending");
      return jsonResponse({ ok: true });
    }

    if (op === "unlink_by_partner") {
      const linkId = String(body.linkId ?? "").trim();
      const { error } = await db
        .from("partner_links")
        .update({ status: "revoked", revoked_at: new Date().toISOString() })
        .eq("id", linkId)
        .eq("partner_user_id", user.id)
        .eq("status", "active");
      if (error) throw error;
      return jsonResponse({ ok: true });
    }

    if (op === "get_recovery_code") {
      const linkId = String(body.linkId ?? "").trim();
      const { data: rec } = await db
        .from("recovery_codes")
        .select("*")
        .eq("link_id", linkId)
        .eq("partner_user_id", user.id)
        .maybeSingle();

      if (!rec) return jsonResponse({ ok: false, error: "لم يُصدر رمز طوارئ لهذا الجهاز بعد." }, 404);
      if (rec.consumed_at) return jsonResponse({ ok: false, error: "تم استخدام رمز الطوارئ هذا سابقاً — أعد إصداره من الجهاز." }, 410);
      const code = await decryptRecoveryCode(rec.code_ciphertext_b64, rec.iv_b64);
      return jsonResponse({ ok: true, recoveryCode: code, issuedAt: rec.issued_at });
    }

    if (op === "mark_alert_read") {
      const alertId = String(body.alertId ?? "").trim();
      await db
        .from("partner_alerts")
        .update({ read_at: new Date().toISOString() })
        .eq("id", alertId)
        .eq("partner_user_id", user.id);
      return jsonResponse({ ok: true });
    }

    if (op === "list_partner_overview") {
      // Auto-expire unanswered pending invites & pending requests ONLY (never approved!)
      const nowIso = new Date().toISOString();
      await db
        .from("partner_links")
        .update({ status: "expired" })
        .eq("partner_email_lower", userEmail)
        .eq("status", "pending")
        .lte("invite_expires_at", nowIso);

      await db
        .from("approval_requests")
        .update({ status: "expired" })
        .eq("partner_user_id", user.id)
        .eq("status", "pending")
        .lte("expires_at", nowIso);

      const { data: invites } = await db
        .from("partner_links")
        .select("id, device_id, owner_email_lower, partner_name, invite_expires_at, created_at, devices(device_name, device_code, platform)")
        .eq("partner_email_lower", userEmail)
        .eq("status", "pending")
        .order("created_at", { ascending: false });

      const { data: links } = await db
        .from("partner_links")
        .select("id, device_id, owner_email_lower, partner_key_id, accepted_at, devices(device_name, device_code, platform, app_version, last_seen_at)")
        .eq("partner_user_id", user.id)
        .eq("status", "active")
        .order("accepted_at", { ascending: false });

      const { data: pendingReqs } = await db
        .from("approval_requests")
        .select("id, request_code, link_id, device_id, action_type, action_label, target_sha256, status, expires_at, created_at, devices(device_name, device_code, platform)")
        .eq("partner_user_id", user.id)
        .eq("status", "pending")
        .order("created_at", { ascending: false });

      const { data: alerts } = await db
        .from("partner_alerts")
        .select("id, link_id, device_id, severity, category, title, body, read_at, created_at, devices(device_name, platform)")
        .eq("partner_user_id", user.id)
        .order("created_at", { ascending: false })
        .limit(60);

      const linkIds = (links ?? []).map((l) => l.id);
      const recMap = new Set<string>();
      if (linkIds.length > 0) {
        const { data: recs } = await db
          .from("recovery_codes")
          .select("link_id, consumed_at")
          .in("link_id", linkIds);
        for (const r of recs ?? []) {
          if (!r.consumed_at) recMap.add(r.link_id);
        }
      }

      const linkedDevices = (links ?? []).map((l) => ({
        ...l,
        hasRecoveryCode: recMap.has(l.id),
      }));

      return jsonResponse({
        ok: true,
        serverEpochSec: Math.floor(Date.now() / 1000),
        invites: invites ?? [],
        linkedDevices,
        pendingRequests: pendingReqs ?? [],
        alerts: alerts ?? [],
      });
    }

    return jsonResponse({ ok: false, error: "Unknown op" }, 400);
  } catch (err) {
    console.error("partner-link-manage error:", err);
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
});
