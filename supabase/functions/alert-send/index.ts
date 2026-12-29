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
    const severity = body.severity === "info" || body.severity === "critical" ? body.severity : "warning";
    const category = String(body.category ?? "tamper").trim().slice(0, 40);
    const title = String(body.title ?? "تنبيه أمان من قَيد").trim().slice(0, 120);
    const text = String(body.body ?? "").trim().slice(0, 800);

    const { data: link } = await db
      .from("partner_links")
      .select("id, partner_user_id")
      .eq("device_id", device.id)
      .eq("status", "active")
      .maybeSingle();

    if (!link || !link.partner_user_id) {
      return jsonResponse({ ok: true, skipped: true });
    }

    // Daily anti-spam cap: 50 alerts / 24h per device
    const dayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
    const { count } = await db
      .from("partner_alerts")
      .select("id", { count: "exact", head: true })
      .eq("device_id", device.id)
      .gte("created_at", dayAgo);

    if ((count ?? 0) >= 50) {
      return jsonResponse({ ok: false, error: "Daily alert limit reached" }, 429);
    }

    await db.from("partner_alerts").insert({
      link_id: link.id,
      device_id: device.id,
      partner_user_id: link.partner_user_id,
      severity,
      category,
      title,
      body: text,
    });

    await pushToPartner(db, link.partner_user_id, {
      type: "tamper_alert",
      severity,
      category,
      deviceName: device.device_name,
      title,
      body: text,
    });

    return jsonResponse({ ok: true });
  } catch (err) {
    console.error("alert-send error:", err);
    return jsonResponse({ ok: false, error: "Internal server error" }, 500);
  }
});
