/* =====================================================================
   قَيد (Qayd) — Liquid Glass Frontend Controller (v2: Per-Action Approval)
   - Server-authoritative state (ZERO optimistic mutations on protected items!)
   - Tightening actions execute IMMEDIATELY without partner approval.
   - Loosening actions prompt an inline "Are you sure?" modal, send a
     SINGLE-PURPOSE request to the partner, and apply ONLY that action!
   ===================================================================== */

(() => {
  const hasWebView = !!(window.chrome && window.chrome.webview);
  const pendingReplies = new Map();
  let reqCounter = 0;

  const savedTheme = localStorage.getItem("qayd_theme") || "light";
  document.documentElement.setAttribute("data-theme", savedTheme);

  const state = {
    online: false,
    selectedPartnerMode: "mobile_app",
    selectedDelayMins: 1440,
    onbIndex: 0,
    pendingList: [],
    blockedNewApps: [],
    eventsList: [],
    installedAppsCache: null,
    updateInfo: null,
    updatePollingTimer: null,
    status: {
      appVersion: "2.9.1",
      protectionEnabled: true,
      dnsProxyRunning: false,
      extensionAlive: false,
      aliveBrowsers: [],
      unlockedTargetMode: "",
      unlockedTargetModeRemainingSec: 0,
      streakDays: 0,
      blockedCount: 0,
      adultDomainCount: 0,
      partnerPinSet: false,
      partnerLinkStatus: "none",
      partnerAccountSet: false,
      partnerSyncOnline: false,
      supabaseConfigured: false
    },
    cfg: {
      protectionEnabled: true,
      strictTamperLock: true,
      blockAdultSites: true,
      enforceSafeSearch: true,
      enforceYouTubeSafeSearch: true,
      blockDoH: true,
      blockUnsupportedBrowsers: true,
      blockNewApps: false,
      blockVirtualMachines: false,
      blockVpnApps: false,
      blockYouTubeShorts: false,
      blockInstagramReels: false,
      blockTikTok: false,
      blockImageVideoSearch: false,
      blockWhatsAppChannels: false,
      blockTelegramSearch: false,
      showBlockScreen: true,
      notifyPartnerOnTamper: false,
      motivationalMessage: "غضّ البصر راحة للقلب وصفاء للذهن — أنت أقوى من هذه اللحظة.",
      focusModeForceEnabled: false,
      focusDefaultMinutes: 60,
      focusActiveUntilEpoch: 0,
      focusUndoUntilEpoch: 0,
      enforceExtensionLock: false,
      disableIncognito: true,
      upstreamDnsPrimary: "1.1.1.3",
      upstreamDnsSecondary: "94.140.14.15",
      allowedBrowsers: ["chrome.exe", "msedge.exe", "firefox.exe"],
      blockedDomains: [],
      blockedApps: [],
      globalKeywords: [],
      domainExceptions: [],
      appExceptions: [],
      focusSchedules: [],
      accountability: {
        mode: "mobile_app",
        partnerName: "",
        ownerAccountEmail: "",
        partnerAccountEmail: "",
        partnerLinkId: "",
        partnerLinkStatus: "none",
        partnerKeyId: "",
        timeDelayMinutes: 1440
      }
    }
  };

  // --- Bridge to Native C# Shell ---
  if (hasWebView) {
    window.chrome.webview.addEventListener("message", (event) => {
      const msg = event.data;
      if (msg && msg.reqId && pendingReplies.has(msg.reqId)) {
        const resolve = pendingReplies.get(msg.reqId);
        pendingReplies.delete(msg.reqId);
        resolve(msg.payload);
      }
    });
  }

  function nativeSend(action, extra = {}) {
    if (!hasWebView) return Promise.resolve({ ok: false, offline: true });
    return new Promise((resolve) => {
      const reqId = "r" + (++reqCounter);
      pendingReplies.set(reqId, resolve);
      window.chrome.webview.postMessage({ action, reqId, ...extra });
      setTimeout(() => {
        if (pendingReplies.has(reqId)) {
          pendingReplies.delete(reqId);
          resolve({ ok: false, timeout: true });
        }
      }, 20000);
    });
  }

  function nativeFire(action) {
    if (hasWebView) window.chrome.webview.postMessage({ action });
  }

  function pipeCall(data) {
    return nativeSend("pipe", { data });
  }

  function cleanSecret(val) {
    return String(val || "").replace(/[\s\u00A0\u200B-\u200F\u202A-\u202E\uFEFF]+/g, "");
  }

  function toast(msg, kind = "ok") {
    const stack = document.getElementById("toastStack");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => {
      el.style.opacity = "0";
      el.style.transform = "translateY(-8px) scale(0.95)";
      el.style.transition = "all 0.28s ease";
      setTimeout(() => el.remove(), 300);
    }, 3800);
  }

  function escapeHtml(s) {
    return String(s || "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));
  }

  function fmtMin(m) {
    const h = String(Math.floor(m / 60)).padStart(2, "0");
    const min = String(m % 60).padStart(2, "0");
    return `${h}:${min}`;
  }

  function isLockActive() {
    const acc = state.cfg.accountability || {};
    if (!state.cfg.strictTamperLock || acc.mode === "none") return false;
    if (acc.mode === "time_delay") return true;
    if (acc.mode === "partner_pin") return !!state.status.partnerPinSet;
    return acc.mode === "mobile_app" && acc.partnerLinkStatus === "active" && !!acc.partnerLinkId;
  }

  // --- Specular Pointer Tracking ---
  document.addEventListener("pointermove", (e) => {
    const card = e.target.closest(".interactive-glass");
    if (!card) return;
    const rect = card.getBoundingClientRect();
    card.style.setProperty("--mx", `${((e.clientX - rect.left) / rect.width) * 100}%`);
    card.style.setProperty("--my", `${((e.clientY - rect.top) / rect.height) * 100}%`);
  });

  // --- Window Drag & Controls ---
  ["dragZoneBrand", "dragZoneMiddle"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.addEventListener("mousedown", (e) => {
      if (e.button === 0) nativeFire("window_drag");
    });
  });
  document.getElementById("minBtn").addEventListener("click", () => nativeFire("window_minimize"));
  document.getElementById("maxBtn").addEventListener("click", () => nativeFire("window_maximize"));
  document.getElementById("closeBtn").addEventListener("click", () => nativeFire("window_close"));

  // Theme Toggle
  const themeBtn = document.getElementById("themeBtn");
  const themeIcon = document.getElementById("themeIcon");
  function syncThemeIcon() {
    const isLight = document.documentElement.getAttribute("data-theme") === "light";
    themeIcon.innerHTML = isLight
      ? '<circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>'
      : '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>';
  }
  syncThemeIcon();
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("qayd_theme", next);
    syncThemeIcon();
  });

  // --- Floating Bottom Navigation ---
  function movePillIndicator(container, indicator, activeBtn) {
    if (!container || !indicator || !activeBtn) return;
    const cRect = container.getBoundingClientRect();
    const bRect = activeBtn.getBoundingClientRect();
    indicator.style.width = `${bRect.width}px`;
    indicator.style.left = "0px";
    indicator.style.transform = `translateX(${bRect.left - cRect.left}px)`;
  }

  const nav = document.getElementById("floatingNav");
  const navInd = document.getElementById("navIndicator");
  const navBtns = Array.from(nav.querySelectorAll(".nav-btn"));
  const pages = Array.from(document.querySelectorAll(".page"));

  function switchTab(tab) {
    navBtns.forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    pages.forEach((p) => p.classList.toggle("active", p.dataset.page === tab));
    requestAnimationFrame(() => movePillIndicator(nav, navInd, nav.querySelector(`.nav-btn[data-tab="${tab}"]`)));
    if (tab === "blocks") {
      requestAnimationFrame(() => {
        const seg = document.getElementById("blocksSeg");
        movePillIndicator(seg, document.getElementById("blocksSegThumb"), seg.querySelector(".seg-btn.active"));
      });
    }
  }
  navBtns.forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  window.addEventListener("resize", () => {
    movePillIndicator(nav, navInd, nav.querySelector(".nav-btn.active"));
    const seg = document.getElementById("blocksSeg");
    movePillIndicator(seg, document.getElementById("blocksSegThumb"), seg.querySelector(".seg-btn.active"));
  });

  const blocksSeg = document.getElementById("blocksSeg");
  const blocksThumb = document.getElementById("blocksSegThumb");
  const segBtns = Array.from(blocksSeg.querySelectorAll(".seg-btn"));
  const subviews = Array.from(document.querySelectorAll(".subview"));
  segBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      segBtns.forEach((x) => x.classList.toggle("active", x === btn));
      subviews.forEach((sv) => sv.classList.toggle("active", sv.dataset.subview === btn.dataset.sub));
      movePillIndicator(blocksSeg, blocksThumb, btn);
    });
  });

  // --- Load Config (ONLY on boot, retry, or server response) ---
  function populateConfigInputs() {
    document.getElementById("inpPartnerName").value = state.cfg.accountability.partnerName || "";
    const invEmail = document.getElementById("inpInvitePartnerEmail");
    if (invEmail && !invEmail.value) invEmail.value = state.cfg.accountability.partnerAccountEmail || "";
    const invName = document.getElementById("inpInvitePartnerName");
    if (invName && !invName.value) invName.value = state.cfg.accountability.partnerName || "";
    document.getElementById("inpMotivational").value = state.cfg.motivationalMessage || "";
    document.getElementById("inpFocusCustomMins").value = state.cfg.focusDefaultMinutes || 60;
  }

  function applyServerConfig(cfgObj) {
    if (!cfgObj) return;
    state.cfg = { ...state.cfg, ...cfgObj };
    state.cfg.accountability = { ...state.cfg.accountability, ...(cfgObj.accountability || {}) };
    state.selectedDelayMins = state.cfg.accountability.timeDelayMinutes || 1440;
    render();
  }

  function updateStatusUiOnly() {
    const st = state.status;
    document.getElementById("connPill").textContent = !state.online
      ? "وضع المعاينة"
      : (st.protectionEnabled ? "يعمل بهدوء في الخلفية" : "متوقف مؤقتاً");
    const ac = st.adultDomainCount || 0;
    document.getElementById("adultCountText").textContent =
      ac > 0 ? `${ac.toLocaleString("en-US")} نطاق محظور محلياً (+ DNS العائلي 1.1.1.3)` : "حجب المواقع الضارة تلقائياً قبل فتحها (+ DNS العائلي 1.1.1.3)";

    const extAlive = !!st.extensionAlive;
    const extPill = document.getElementById("extStatusPill");
    if (extPill) {
      const brNames = { chrome: "Chrome", edge: "Edge", brave: "Brave", opera: "Opera", vivaldi: "Vivaldi", firefox: "Firefox" };
      const aliveList = Array.isArray(st.aliveBrowsers)
        ? st.aliveBrowsers.map((k) => brNames[k] || "").filter(Boolean)
        : [];
      if (extAlive) {
        extPill.textContent = aliveList.length ? `متصلة ✓ (${aliveList.join("، ")})` : "متصلة ✓";
      } else {
        extPill.textContent = "غير متصلة";
      }
      extPill.classList.toggle("connected", extAlive);
    }

    const sDot = document.getElementById("sessionDot");
    const sLabel = document.getElementById("sessionLabel");
    if (state.pendingList.length > 0) {
      sDot.classList.remove("unlocked");
      sLabel.textContent = `طلبات معلّقة (${state.pendingList.length})`;
    } else if (isLockActive()) {
      sDot.classList.remove("unlocked");
      sLabel.textContent = "محمي بشريك الأمان";
    } else {
      sDot.classList.add("unlocked");
      sLabel.textContent = "غير مقفل بعد";
    }
  }

  function parseTargetJson(item) {
    try { return item && item.targetJson ? JSON.parse(item.targetJson) : {}; }
    catch { return {}; }
  }

  function findPendingForSetting(field) {
    return state.pendingList.find((it) => it.action === "DISABLE_SETTING" && parseTargetJson(it).field === field) || null;
  }

  function findPendingForValue(action, value) {
    return state.pendingList.find((it) => it.action === action && parseTargetJson(it).value === value) || null;
  }

  function findPendingForSchedule(index) {
    return state.pendingList.find((it) =>
      (it.action === "DISABLE_FOCUS" || it.action === "REMOVE_FOCUS") &&
      parseTargetJson(it).index === index
    ) || null;
  }

  function findPendingForAction(action) {
    return state.pendingList.find((it) => it.action === action) || null;
  }

  function findPendingForExact(actionType, payload) {
    const want = JSON.stringify(payload || {});
    return state.pendingList.find((it) => {
      if (it.action !== actionType) return false;
      try {
        const a = parseTargetJson(it);
        const b = payload || {};
        const aKeys = Object.keys(a).sort();
        const bKeys = Object.keys(b).sort();
        if (aKeys.length !== bKeys.length) return false;
        return aKeys.every((k, i) => k === bKeys[i] && JSON.stringify(a[k]) === JSON.stringify(b[k]));
      } catch {
        return (it.targetJson || "{}") === want;
      }
    }) || null;
  }

  function pendingBadgeLabel(action) {
    if (action === "DISABLE_SETTING" || action === "DISABLE_FOCUS") return "طلب إيقاف معلّق";
    if (action === "REMOVE_KEYWORD" || action === "REMOVE_DOMAIN" || action === "REMOVE_APP" || action === "REMOVE_FOCUS") return "طلب حذف معلّق";
    if (action === "SWITCH_ACCOUNTABILITY_MODE") return "طلب تحويل معلّق";
    if (action === "UNLINK_PARTNER") return "طلب فك ارتباط معلّق";
    if (action === "UNINSTALL") return "طلب إزالة معلّق";
    return "طلب معلّق";
  }

  async function cancelPendingRequest(requestId) {
    if (!requestId) return;
    await pipeCall({ cmd: "CANCEL_ACTION", requestId });
    await refreshPending();
    toast("تم إلغاء الطلب المعلّق ✓", "ok");
  }

  function makeInlinePendingBadge(item) {
    const badge = document.createElement("div");
    badge.className = "pending-inline-badge";
    badge.dataset.inlinePendingId = item.requestId;
    badge.innerHTML = `<span class="p-dot"></span><span>${escapeHtml(pendingBadgeLabel(item.action))}</span><button type="button" class="p-cancel-x" title="إلغاء هذا الطلب">×</button>`;
    badge.querySelector(".p-cancel-x").addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      cancelPendingRequest(item.requestId);
    });
    return badge;
  }

  const switchFieldMap = [
    ["swAdult", "blockAdultSites"],
    ["swImgVidSearch", "blockImageVideoSearch"],
    ["swSafeGoogle", "enforceSafeSearch"],
    ["swSafeYouTube", "enforceYouTubeSafeSearch"],
    ["swShorts", "blockYouTubeShorts"],
    ["swReels", "blockInstagramReels"],
    ["swTikTok", "blockTikTok"],
    ["swWaChannels", "blockWhatsAppChannels"],
    ["swTgSearch", "blockTelegramSearch"],
    ["swStrict", "strictTamperLock"],
    ["swBrowsers", "blockUnsupportedBrowsers"],
    ["swBlockNewApps", "blockNewApps"],
    ["swBlockVms", "blockVirtualMachines"],
    ["swBlockVpns", "blockVpnApps"],
    ["swIncognito", "disableIncognito"],
    ["swExtLock", "enforceExtensionLock"],
    ["swTamperAlert", "notifyPartnerOnTamper"]
  ];

  function renderInlinePendingBadges() {
    // Reconcile badges in place so existing pending pills stay completely static across 5s polls!
    const desired = [];

    for (const [swId, field] of switchFieldMap) {
      const sw = document.getElementById(swId);
      const host = sw ? sw.closest(".group-row, .toggle-card")?.querySelector(".toggle-info") : null;
      const pend = host ? findPendingForSetting(field) : null;
      if (host && pend) desired.push({ host, pend });
    }

    const focusPend = findPendingForSetting("focusModeForceEnabled");
    const focusCopy = document.querySelector(".focus-now-copy");
    if (focusCopy && focusPend) desired.push({ host: focusCopy, pend: focusPend });

    const unlinkPend = findPendingForAction("UNLINK_PARTNER");
    const activeBox = document.getElementById("mobileLinkedActive");
    if (activeBox && unlinkPend) desired.push({ host: activeBox, pend: unlinkPend });

    const uninstallPend = findPendingForAction("UNINSTALL");
    const unlockPanelHead = document.querySelector(".unlock-panel .panel-head > div:first-child");
    if (unlockPanelHead && uninstallPend) desired.push({ host: unlockPanelHead, pend: uninstallPend });

    const switchPend = findPendingForAction("SWITCH_ACCOUNTABILITY_MODE");
    if (switchPend) {
      const targetMode = parseTargetJson(switchPend).targetMode;
      const card = document.querySelector(`#partnerModeCards .choice-card[data-mode="${targetMode}"]`);
      if (card) desired.push({ host: card, pend: switchPend });
    }

    const keepIds = new Set(desired.map((d) => d.pend.requestId));
    document.querySelectorAll(".pending-inline-badge[data-auto-injected]").forEach((el) => {
      if (!keepIds.has(el.dataset.inlinePendingId)) el.remove();
    });

    for (const { host, pend } of desired) {
      const existing = host.querySelector(`.pending-inline-badge[data-auto-injected][data-inline-pending-id="${CSS.escape(pend.requestId)}"]`);
      if (existing) continue;
      host.querySelectorAll(".pending-inline-badge[data-auto-injected]").forEach((el) => el.remove());
      const b = makeInlinePendingBadge(pend);
      b.dataset.autoInjected = "1";
      host.appendChild(b);
    }
  }

  async function refreshPending() {
    if (!state.online) return;
    const p = await pipeCall({ cmd: "GET_PENDING" });
    if (p && p.ok && Array.isArray(p.pending)) {
      state.pendingList = p.pending;
      updateStatusUiOnly();
      renderPendingList();
      renderInlinePendingBadges();
      renderChips("keywordsChips", state.cfg.globalKeywords, (val) => {
        requestLoosen("REMOVE_KEYWORD", `حذف الكلمة المحظورة «${val}»`, { value: val });
      }, "لا توجد كلمات مضافة بعد — اضغط (+ كلمة) للبدء.", (val) => findPendingForValue("REMOVE_KEYWORD", val));
      renderChips("domainsChips", state.cfg.blockedDomains, (val) => {
        requestLoosen("REMOVE_DOMAIN", `إلغاء حظر الموقع «${val}»`, { value: val });
      }, "المواقع الإباحية الأساسية محجوبة تلقائياً. أضف أي موقع إضافي هنا.", (val) => findPendingForValue("REMOVE_DOMAIN", val));
      renderChips("appsChips", state.cfg.blockedApps, (val) => {
        requestLoosen("REMOVE_APP", `إلغاء حظر التطبيق «${val}»`, { value: val });
      }, "لا توجد تطبيقات محظورة حالياً.", (val) => findPendingForValue("REMOVE_APP", val));
    }
    const bn = await pipeCall({ cmd: "GET_BLOCKED_NEW_APPS" });
    if (bn && bn.ok && Array.isArray(bn.apps)) {
      state.blockedNewApps = bn.apps;
      renderBlockedNewApps();
    }
  }

  function renderBlockedNewApps() {
    const el = document.getElementById("blockedNewAppsList");
    if (!el) return;
    if (!state.blockedNewApps.length) {
      el.innerHTML = `<div class="empty-hint">لا توجد برامج جديدة محظورة حالياً.</div>`;
      return;
    }
    el.innerHTML = state.blockedNewApps.map((item) => `
      <div class="list-row">
        <div style="min-width:0;">
          <strong>${escapeHtml(item.exe)}</strong>
          <small dir="ltr" style="word-break:break-all;">${escapeHtml(item.path || "")}</small>
        </div>
        <div class="inline-actions" style="margin:0;flex-shrink:0;">
          <button class="pill-btn primary sm" data-approve-new="${escapeHtml(item.exe)}">طلب السماح من الشريك</button>
          <button class="pill-btn soft sm" data-dismiss-new="${escapeHtml(item.exe)}">إزالة</button>
        </div>
      </div>`).join("");

    el.querySelectorAll("[data-approve-new]").forEach((b) => {
      b.addEventListener("click", () => {
        const exe = b.dataset.approveNew;
        requestLoosen("APPROVE_NEW_APP", `السماح بتثبيت وتشغيل البرنامج الجديد «${exe}»`, { exe });
      });
    });
    el.querySelectorAll("[data-dismiss-new]").forEach((b) => {
      b.addEventListener("click", async () => {
        await pipeCall({ cmd: "DISMISS_BLOCKED_NEW_APP", exe: b.dataset.dismissNew });
        await refreshPending();
      });
    });
  }

  async function refreshStatusOnly() {
    const st = await pipeCall({ cmd: "GET_STATUS" });
    if (!st || !st.ok) {
      state.online = false;
      document.getElementById("offlineBanner").classList.remove("hidden");
      document.getElementById("connPill").textContent = "وضع المعاينة";
      return;
    }
    const wasOffline = !state.online;
    state.online = true;
    state.status = st;
    document.getElementById("offlineBanner").classList.add("hidden");
    updateStatusUiOnly();
    await refreshPending();
    if (wasOffline) {
      const cfgResp = await pipeCall({ cmd: "GET_CONFIG" });
      if (cfgResp && cfgResp.ok && cfgResp.config) {
        applyServerConfig(cfgResp.config);
        state.selectedPartnerMode = normalizePartnerMode(state.cfg.accountability.mode);
        populateConfigInputs();
        render();
      }
    }
    await drainDecisionEvents();
    const upd = await pipeCall({ cmd: "GET_UPDATE_STATUS" });
    if (upd && upd.ok && upd.update) {
      applyUpdateInfo(upd.update);
    }
  }

  async function drainDecisionEvents() {
    if (!state.online) return;
    const ev = await pipeCall({ cmd: "POLL_DECISION_EVENTS" });
    if (!ev || !ev.ok || !Array.isArray(ev.events) || !ev.events.length) return;
    for (const item of ev.events) {
      const kind = item.status === "approved" || item.status === "linked" ? "ok"
        : item.status === "denied" ? "err" : "warn";
      toast(item.message || item.label || "تحديث من شريك الأمان", kind);
    }
    const cfgResp = await pipeCall({ cmd: "GET_CONFIG" });
    if (cfgResp && cfgResp.ok && cfgResp.config) {
      applyServerConfig(cfgResp.config);
    }
    await refreshPending();
  }

  async function loadAll() {
    const st = await pipeCall({ cmd: "GET_STATUS" });
    if (!st || !st.ok) {
      state.online = false;
      document.getElementById("offlineBanner").classList.remove("hidden");
      document.getElementById("connPill").textContent = "وضع المعاينة";
      populateConfigInputs();
      render();
      return;
    }
    state.online = true;
    state.status = st;
    document.getElementById("offlineBanner").classList.add("hidden");
    const cfgResp = await pipeCall({ cmd: "GET_CONFIG" });
    if (cfgResp && cfgResp.ok && cfgResp.config) {
      applyServerConfig(cfgResp.config);
      state.selectedPartnerMode = normalizePartnerMode(state.cfg.accountability.mode);
      populateConfigInputs();
    }
    await refreshPending();
    render();
  }

  // --- Atomic Tightening Helper (NO Partner Approval EVER Needed!) ---
  async function tighten(op, payload, successMsg) {
    if (!state.online) {
      toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
      return false;
    }
    const resp = await pipeCall({ cmd: "TIGHTEN_ACTION", op, payload });
    if (resp && resp.ok && resp.config) {
      applyServerConfig(resp.config);
      if (successMsg) toast(successMsg, "ok");
      return true;
    }
    toast(resp?.error || "تعذر تطبيق الإجراء.", "err");
    render();
    return false;
  }

  // --- Per-Action Approval Flow (BlockerHero-style!) ---
  async function requestLoosen(actionType, label, payload = {}) {
    if (!state.online) {
      toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
      return;
    }
    const needsApproval = isLockActive();
    if (needsApproval && findPendingForExact(actionType, payload)) {
      toast("يوجد طلب معلّق بالفعل لهذا الإجراء — يمكنك إلغاؤه من علامة X بجانبه أو من الطلبات المعلّقة.", "warn");
      return;
    }
    const confirmText = needsApproval
      ? `<p style="line-height:1.8;font-size:15px;">هل أنت متأكد أنك تريد:<br/><strong>${escapeHtml(label)}</strong>؟</p>
         <p class="muted-small" style="margin-top:10px;">سيُرسل طلب خاص بهذا الإجراء وحده فقط إلى شريك الأمان — ولن يُفتح أي إعداد آخر!</p>`
      : `<p style="line-height:1.8;font-size:15px;">هل أنت متأكد أنك تريد:<br/><strong>${escapeHtml(label)}</strong>؟</p>`;

    openModal(
      "تأكيد الإجراء",
      confirmText,
      async () => {
        const resp = await pipeCall({
          cmd: "REQUEST_ACTION",
          actionType,
          label,
          payload
        });
        if (!resp || !resp.ok) {
          toast(resp?.message || resp?.error || "تعذر إرسال الطلب.", "err");
          return true;
        }
        if (resp.appliedImmediately) {
          if (resp.uninstallAuthorized) {
            toast("تم تجهيز الإزالة — شغّل Uninstall-Qayd.bat كمسؤول.", "ok");
          } else if (resp.config) {
            applyServerConfig(resp.config);
            toast(`تم تنفيذ: ${label} ✓`, "ok");
            if (actionType === "DISABLE_SETTING" && payload?.field === "disableIncognito") {
              setTimeout(() => promptBrowserRestart(false), 200);
            }
            refreshPending();
          }
          return true;
        }
        toast(resp.message || "تم إرسال الطلب لشريك الأمان.", "ok");
        await refreshPending();
        setTimeout(() => openCodeEntryModal(resp.requestId, label, resp.delaySeconds || 0), 80);
        return true;
      },
      needsApproval ? "نعم، أرسل طلب الموافقة" : "نعم، تنفيذ"
    );
  }

  async function checkPartnerDecisionNow(triggerBtn = null) {
    if (!state.online) {
      toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
      return;
    }
    const prevText = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "جارٍ التحقق...";
    }
    try {
      const r = await pipeCall({ cmd: "CHECK_PARTNER_SYNC" });
      if (r && r.ok) {
        if (r.config) applyServerConfig(r.config);
        if (Array.isArray(r.events) && r.events.length) {
          for (const ev of r.events) {
            const kind = ev.status === "approved" || ev.status === "linked" ? "ok"
              : ev.status === "denied" ? "err" : "warn";
            toast(ev.message || ev.label, kind);
          }
          await refreshPending();
          return;
        }
        if (Array.isArray(r.pending)) {
          state.pendingList = r.pending;
          updateStatusUiOnly();
          renderPendingList();
          renderInlinePendingBadges();
        } else {
          await refreshPending();
        }
        toast("لا يزال الطلب بانتظار قرار شريك الأمان.", "ok");
      } else {
        toast("تعذّر الاتصال بخادم الموافقات.", "warn");
      }
    } finally {
      if (triggerBtn && triggerBtn.isConnected) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = prevText || "التحقق من القرار";
      }
    }
  }

  function openCodeEntryModal(requestId, label, delaySeconds = 0) {
    const mode = normalizePartnerMode(state.cfg.accountability.mode);
    if (mode === "mobile_app") {
      // Directly check decision without popping up a second confirmation modal!
      checkPartnerDecisionNow();
      return;
    }

    let hint = "اطلب من شريك الأمان إدخال الرمز السري لتنفيذ هذا الإجراء وحده:";
    let labelTxt = "الرمز السري للشريك";
    if (mode === "time_delay" && delaySeconds > 0) {
      const hrs = Math.floor(delaySeconds / 3600);
      const mins = Math.floor((delaySeconds % 3600) / 60);
      hint = `بدأ مؤقت التهدئة لهذا الطلب — المتبقي حالياً: ${hrs} ساعة و ${mins} دقيقة. يمكنك إغلاق النافذة والعودة من «طلبات معلّقة» بالأعلى.`;
      labelTxt = "اضغط تأكيد بعد انتهاء المؤقت";
    }

    openModal(
      `موافقة على طلب [${requestId}]`,
      `<div class="pending-box" style="margin:0 0 12px;">
         <div style="font-weight:700;margin-bottom:4px;">الإجراء المطلوب فقط:</div>
         <div>${escapeHtml(label)}</div>
       </div>
       <p class="muted-small" style="margin-bottom:10px;">${hint}</p>
       ${(mode === "time_delay" && delaySeconds > 0) ? "" : `
         <div class="field">
           <label>${labelTxt}</label>
           <input id="mApprovalCode" dir="ltr" autocomplete="off" placeholder="الرمز السري" />
         </div>`}`,
      async () => {
        const codeEl = document.getElementById("mApprovalCode");
        const code = codeEl ? codeEl.value.trim() : "";
        const r = await pipeCall({ cmd: "CONFIRM_ACTION", requestId, code });
        if (r && r.ok) {
          if (r.uninstallAuthorized) {
            toast("تمت الموافقة وتجهيز الإزالة — شغّل Uninstall-Qayd.bat كمسؤول.", "ok");
          } else if (r.action === "SWITCH_ACCOUNTABILITY_MODE" && r.unlockedTargetMode) {
            state.status.unlockedTargetMode = r.unlockedTargetMode;
            state.status.unlockedTargetModeRemainingSec = r.unlockedTargetModeRemainingSec || 600;
            state.selectedPartnerMode = r.unlockedTargetMode;
            const pinEl = document.getElementById("inpPartnerPin");
            if (pinEl) pinEl.value = "";
            if (r.config) applyServerConfig(r.config);
            else render();
            toast(`تم اجتياز الأمان الحالي ✓ — يمكنك الآن ضبط «${modeLabels[r.unlockedTargetMode] || r.unlockedTargetMode}» وحفظها.`, "ok");
          } else if (r.config) {
            if (r.action === "CHANGE_ACCOUNTABILITY") {
              state.status.unlockedTargetMode = "";
              state.status.unlockedTargetModeRemainingSec = 0;
              state.selectedPartnerMode = normalizePartnerMode(r.config.accountability?.mode);
            }
            applyServerConfig(r.config);
            toast(`تم تنفيذ الإجراء بنجاح: ${r.label || label} ✓`, "ok");
            if (r.action === "DISABLE_SETTING" && r.field === "disableIncognito") {
              setTimeout(() => promptBrowserRestart(false), 200);
            }
          }
          await refreshPending();
          return true;
        }
        toast(r?.error || "الرمز غير صحيح أو المؤقت ما زال جارياً.", "err");
        return false;
      },
      "تأكيد وتنفيذ هذا الإجراء فقط"
    );
  }

  function renderPendingList() {
    const el = document.getElementById("pendingListContainer");
    if (!el) return;
    if (!state.pendingList.length) {
      el.innerHTML = `<div class="empty-hint">لا توجد طلبات بانتظار الموافقة حالياً.</div>`;
      return;
    }
    el.innerHTML = state.pendingList.map((item) => {
      const isMobile = item.mode === "mobile_app";
      const rem = item.remainingSeconds > 0
        ? ` · متبقٍ ${Math.floor(item.remainingSeconds / 3600)} س ${Math.floor((item.remainingSeconds % 3600) / 60)} د`
        : "";
      return `
        <div class="list-row">
          <div>
            <strong>${escapeHtml(item.detail || item.action)}</strong>
            <small>رقم الطلب: ${escapeHtml(item.requestId)}${isMobile ? " · بانتظار قرار الشريك في الجوال" : ""}${rem}</small>
          </div>
          <div class="inline-actions" style="margin:0;">
            <button class="pill-btn primary sm" data-p-enter="${escapeHtml(item.requestId)}">${isMobile ? "التحقق من القرار" : "إدخال الرمز"}</button>
            <button class="pill-btn soft sm" data-p-cancel="${escapeHtml(item.requestId)}">إلغاء</button>
          </div>
        </div>`;
    }).join("");

    el.querySelectorAll("[data-p-enter]").forEach((b) => {
      b.addEventListener("click", () => {
        const item = state.pendingList.find((x) => x.requestId === b.dataset.pEnter);
        if (!item) return;
        if (item.mode === "mobile_app") {
          checkPartnerDecisionNow(b);
        } else {
          openCodeEntryModal(item.requestId, item.detail || item.action, item.remainingSeconds || 0);
        }
      });
    });
    el.querySelectorAll("[data-p-cancel]").forEach((b) => {
      b.addEventListener("click", () => cancelPendingRequest(b.dataset.pCancel));
    });
  }

  document.getElementById("sessionStatusBtn").addEventListener("click", () => {
    switchTab("partner");
    renderPendingList();
  });

  // --- Render UI (strictly mirrors server state!) ---
  function formatCountdown(sec) {
    const s = Math.max(0, Math.floor(sec));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${h}:${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
    return `${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
  }

  function updateFocusDurationUi() {
    const active = !!state.cfg.focusModeForceEnabled;
    const defMins = Math.max(1, Math.min(1440, parseInt(state.cfg.focusDefaultMinutes, 10) || 60));
    const untilEp = parseInt(state.cfg.focusActiveUntilEpoch, 10) || 0;
    const nowEp = Math.floor(Date.now() / 1000);
    const remSec = untilEp > 0 ? Math.max(0, untilEp - nowEp) : -1;

    document.getElementById("focusNowTitle").textContent = active
      ? "التركيز العميق نشط الآن"
      : "التركيز العميق غير مفعّل الآن";

    const descEl = document.getElementById("focusNowDesc");
    const cdEl = document.getElementById("focusCountdown");
    const undoBtn = document.getElementById("undoFocusBtn");
    const undoUntilEp = parseInt(state.cfg.focusUndoUntilEpoch, 10) || 0;
    const undoRem = (active && undoUntilEp > nowEp) ? (undoUntilEp - nowEp) : 0;
    if (undoBtn) {
      undoBtn.classList.toggle("hidden", undoRem <= 0);
      if (undoRem > 0) undoBtn.textContent = `تراجع (${undoRem} ث)`;
    }
    if (active) {
      if (remSec >= 0) {
        cdEl.classList.remove("hidden");
        cdEl.textContent = formatCountdown(remSec);
        descEl.textContent = "سيُغلق الوضع تلقائياً عند انتهاء المؤقت، أو بإذن شريك الأمان قبل ذلك.";
      } else {
        cdEl.classList.add("hidden");
        descEl.textContent = "نشط حالياً — عند إيقافه وتفعيله لاحقاً سيعمل بالمدة الافتراضية المحددة.";
      }
    } else {
      cdEl.classList.add("hidden");
      descEl.textContent = `فعّله فوراً لإبعاد المتصفحات والبرامج المشتّتة لمدة ${defMins} دقيقة تلقائياً.`;
    }

    const bar = document.getElementById("focusDurationBar");
    bar.classList.toggle("locked", active);
    document.querySelectorAll("#focusDurPills .delay-pill").forEach((p) => {
      p.classList.toggle("active", +p.dataset.mins === defMins);
      p.disabled = active;
    });
    const customInp = document.getElementById("inpFocusCustomMins");
    if (document.activeElement !== customInp) customInp.value = defMins;
    customInp.disabled = active;
    document.getElementById("applyFocusDurBtn").disabled = active;
    document.getElementById("focusDurNote").textContent = active
      ? "الوضع مفعّل الآن — لا يمكن تعديل المدة أثناء التفعيل إلا بعد إيقافه بإذن شريك الأمان."
      : "يمكنك تعديل المدة بحرية بدون إذن الشريك طالما الوضع غير مفعّل.";
  }

  function render() {
    updateStatusUiOnly();

    // Toggles strictly reflect server config
    document.getElementById("swAdult").checked = !!state.cfg.blockAdultSites;
    document.getElementById("swSafeGoogle").checked = !!state.cfg.enforceSafeSearch;
    document.getElementById("swSafeYouTube").checked = !!state.cfg.enforceYouTubeSafeSearch;
    document.getElementById("swIncognito").checked = !!state.cfg.disableIncognito;
    document.getElementById("swExtLock").checked = !!state.cfg.enforceExtensionLock;
    document.getElementById("swBrowsers").checked = !!state.cfg.blockUnsupportedBrowsers;
    document.getElementById("swStrict").checked = !!state.cfg.strictTamperLock;
    document.getElementById("swShorts").checked = !!state.cfg.blockYouTubeShorts;
    document.getElementById("swReels").checked = !!state.cfg.blockInstagramReels;
    document.getElementById("swTikTok").checked = !!state.cfg.blockTikTok;
    document.getElementById("swImgVidSearch").checked = !!state.cfg.blockImageVideoSearch;
    document.getElementById("swWaChannels").checked = !!state.cfg.blockWhatsAppChannels;
    document.getElementById("swTgSearch").checked = !!state.cfg.blockTelegramSearch;
    document.getElementById("swBlockNewApps").checked = !!state.cfg.blockNewApps;
    document.getElementById("swBlockVms").checked = !!state.cfg.blockVirtualMachines;
    document.getElementById("swBlockVpns").checked = !!state.cfg.blockVpnApps;
    document.getElementById("swShowBlockScreen").checked = state.cfg.showBlockScreen !== false;
    document.getElementById("swTamperAlert").checked = !!state.cfg.notifyPartnerOnTamper;
    document.getElementById("swFocusForce").checked = !!state.cfg.focusModeForceEnabled;
    updateFocusDurationUi();

    // Chips — clicking × NEVER deletes locally; it sends a per-action request (or cancels pending inline!)
    renderChips("keywordsChips", state.cfg.globalKeywords, (val) => {
      requestLoosen("REMOVE_KEYWORD", `حذف الكلمة المحظورة «${val}»`, { value: val });
    }, "لا توجد كلمات مضافة بعد — اضغط (+ كلمة) للبدء.", (val) => findPendingForValue("REMOVE_KEYWORD", val));

    renderChips("domainsChips", state.cfg.blockedDomains, (val) => {
      requestLoosen("REMOVE_DOMAIN", `إلغاء حظر الموقع «${val}»`, { value: val });
    }, "المواقع الإباحية الأساسية محجوبة تلقائياً. أضف أي موقع إضافي هنا.", (val) => findPendingForValue("REMOVE_DOMAIN", val));

    renderChips("appsChips", state.cfg.blockedApps, (val) => {
      requestLoosen("REMOVE_APP", `إلغاء حظر التطبيق «${val}»`, { value: val });
    }, "لا توجد تطبيقات محظورة حالياً.", (val) => findPendingForValue("REMOVE_APP", val));

    // Removing an allowed browser tightens security -> executes immediately!
    renderChips("browsersChips", state.cfg.allowedBrowsers, (val) => {
      tighten("REMOVE_ALLOWED_BROWSER", { value: val }, `تمت إزالة ${val} من المتصفحات المسموحة ✓`);
    }, "أضف المتصفحات المسموح بها.");

    // Removing an exception tightens security -> executes immediately!
    renderExceptions("domExList", state.cfg.domainExceptions, "domain", (ex) => {
      tighten("REMOVE_DOMAIN_EXCEPTION", { domain: ex.domain }, `تم حذف استثناء الموقع ${ex.domain} ✓`);
    }, "لا توجد استثناءات مواقع بعد.");

    renderExceptions("appExList", state.cfg.appExceptions, "processName", (ex) => {
      tighten("REMOVE_APP_EXCEPTION", { processName: ex.processName }, `تم حذف استثناء البرنامج ${ex.processName} ✓`);
    }, "لا توجد استثناءات برامج بعد.");

    // Focus Schedules
    const fc = document.getElementById("focusCards");
    if (!state.cfg.focusSchedules.length) {
      fc.innerHTML = `<div class="empty-hint">لا توجد جداول تركيز — اضغط (+ جدول جديد) لإنشاء روتينك اليومي.</div>`;
    } else {
      fc.innerHTML = state.cfg.focusSchedules.map((f, idx) => {
        const wl = (f.whitelistedApps || []).length ? f.whitelistedApps.join("، ") : "لا استثناءات";
        const schedPend = findPendingForSchedule(idx);
        const pendHtml = schedPend
          ? `<div class="pending-inline-badge" data-fs-pending-id="${escapeHtml(schedPend.requestId)}"><span class="p-dot"></span><span>${escapeHtml(pendingBadgeLabel(schedPend.action))}</span><button type="button" class="p-cancel-x" data-fs-cancel-pending="${escapeHtml(schedPend.requestId)}" title="إلغاء الطلب">×</button></div>`
          : "";
        return `
          <div class="glass-card schedule-card interactive-glass">
            <div class="panel-head" style="margin-bottom:4px;">
              <strong>${escapeHtml(f.name)}</strong>
              <label class="liquid-switch"><input type="checkbox" data-fs-toggle="${idx}" ${f.enabled ? "checked" : ""}/><span></span></label>
            </div>
            <div class="schedule-time">${fmtMin(f.startMinutes)} – ${fmtMin(f.endMinutes)}</div>
            <div class="muted-small">المسموح به: ${escapeHtml(wl)}</div>
            ${pendHtml}
            <div class="inline-actions" style="margin-top:12px;">
              <button class="pill-btn soft sm" data-fs-del="${idx}">حذف</button>
            </div>
          </div>`;
      }).join("");
      fc.querySelectorAll("[data-fs-cancel-pending]").forEach((btn) => {
        btn.addEventListener("click", (e) => {
          e.stopPropagation();
          cancelPendingRequest(btn.dataset.fsCancelPending);
        });
      });
      fc.querySelectorAll("[data-fs-toggle]").forEach((el) => {
        el.addEventListener("change", () => {
          const idx = +el.dataset.fsToggle;
          const sched = state.cfg.focusSchedules[idx];
          if (el.checked) {
            tighten("ENABLE_FOCUS", { index: idx }, `تم تفعيل جدول «${sched.name}» ✓`);
          } else {
            el.checked = true; // Keep UI honest until partner approves!
            requestLoosen("DISABLE_FOCUS", `تعطيل جدول التركيز «${sched.name}»`, { index: idx });
          }
        });
      });
      fc.querySelectorAll("[data-fs-del]").forEach((el) => {
        el.addEventListener("click", () => {
          const idx = +el.dataset.fsDel;
          const sched = state.cfg.focusSchedules[idx];
          if (!sched.enabled) {
            tighten("REMOVE_DISABLED_FOCUS", { index: idx }, `تم حذف الجدول «${sched.name}» ✓`);
          } else {
            requestLoosen("REMOVE_FOCUS", `حذف جدول التركيز «${sched.name}»`, { index: idx });
          }
        });
      });
    }

    // Partner Mode Cards & Strict Locked-Panel Enforcement
    const locked = isLockActive();
    const activeMode = normalizePartnerMode(state.cfg.accountability.mode);
    const unlockedMode = (locked && state.status.unlockedTargetMode && (state.status.unlockedTargetModeRemainingSec || 0) > 0)
      ? normalizePartnerMode(state.status.unlockedTargetMode)
      : "";
    const shownPanelMode = locked
      ? (unlockedMode || activeMode)
      : normalizePartnerMode(state.selectedPartnerMode || activeMode);

    document.querySelectorAll("#partnerModeCards .choice-card").forEach((c) => {
      const m = c.dataset.mode;
      c.classList.toggle("selected", m === shownPanelMode);
      c.classList.toggle("active-locked-choice", locked && m === activeMode);
      c.classList.toggle("locked-choice", locked && m !== activeMode && m !== unlockedMode);
    });

    const badgeMap = {
      mobile_app: document.getElementById("badgeModeMobile"),
      partner_pin: document.getElementById("badgeModePin"),
      time_delay: document.getElementById("badgeModeDelay")
    };
    ["mobile_app", "partner_pin", "time_delay"].forEach((m) => {
      const b = badgeMap[m];
      if (!b) return;
      b.classList.remove("hidden", "locked", "unlocked-target");
      if (!locked) {
        if (m === "mobile_app") b.textContent = "الافتراضي";
        else b.classList.add("hidden");
      } else if (m === activeMode) {
        b.textContent = "مفعّل ومقفل ✓";
      } else if (m === unlockedMode) {
        b.textContent = "مفتوح للضبط";
        b.classList.add("unlocked-target");
      } else {
        b.textContent = "مقفل 🔒";
        b.classList.add("locked");
      }
    });

    const switchBanner = document.getElementById("modeSwitchBanner");
    if (switchBanner) {
      if (unlockedMode) {
        switchBanner.classList.remove("hidden");
        const rem = Math.max(0, state.status.unlockedTargetModeRemainingSec || 0);
        document.getElementById("modeSwitchBannerTitle").textContent =
          `تم اجتياز الأمان الحالي ✓ — مفتوح الآن لضبط «${modeLabels[unlockedMode] || unlockedMode}»`;
        document.getElementById("modeSwitchBannerSub").textContent =
          `احفظ إعدادات الطريقة الجديدة خلال ${formatCountdown(rem)}، بعدها سيُقفل تلقائياً على الطريقة الجديدة.`;
      } else {
        switchBanner.classList.add("hidden");
      }
    }

    document.getElementById("modePanelMobile").classList.toggle("hidden", shownPanelMode !== "mobile_app");
    document.getElementById("modePanelPin").classList.toggle("hidden", shownPanelMode !== "partner_pin");
    document.getElementById("modePanelDelay").classList.toggle("hidden", shownPanelMode !== "time_delay");
    document.querySelectorAll("#delayPills .delay-pill").forEach((p) => {
      p.classList.toggle("active", +p.dataset.mins === state.selectedDelayMins);
    });

    // Update Mobile App Partner Panel Steps
    const acc = state.cfg.accountability || {};
    const signedIn = !!acc.ownerAccountEmail;
    const linkStatus = acc.partnerLinkStatus || "none";
    document.getElementById("mobileStepAuth").classList.toggle("hidden", signedIn);
    document.getElementById("mobileStepSignedIn").classList.toggle("hidden", !signedIn);
    if (signedIn) {
      document.getElementById("lblOwnerEmail").textContent = acc.ownerAccountEmail;
      document.getElementById("mobileInviteForm").classList.toggle("hidden", linkStatus === "pending" || linkStatus === "active");
      document.getElementById("mobileInvitePending").classList.toggle("hidden", linkStatus !== "pending");
      document.getElementById("mobileLinkedActive").classList.toggle("hidden", linkStatus !== "active");
      document.getElementById("lblPendingPartnerEmail").textContent = acc.partnerAccountEmail || "";
      document.getElementById("lblActivePartnerInfo").textContent =
        `الشريك: ${acc.partnerName ? acc.partnerName + " — " : ""}${acc.partnerAccountEmail || ""}`;
      const accountLocked = (linkStatus === "active") || (locked && activeMode === "mobile_app");
      document.getElementById("activateMobileModeBtn").classList.toggle("hidden", activeMode === "mobile_app" && !unlockedMode);
      const logoutBtn = document.getElementById("authLogoutBtn");
      logoutBtn.disabled = accountLocked;
      logoutBtn.classList.toggle("hidden", accountLocked);
      document.getElementById("authLogoutLockHint").classList.toggle("hidden", !accountLocked);
      if (linkStatus !== "pending") {
        const warnEl = document.getElementById("inviteNoAccountWarn");
        if (warnEl) { warnEl.textContent = ""; warnEl.classList.add("hidden"); }
      }
    }

    renderPendingList();
    renderInlinePendingBadges();
  }

  function renderChips(id, items, onRemove, emptyText, pendingFinder = null) {
    const el = document.getElementById(id);
    if (!el) return;
    if (!items || items.length === 0) {
      el.innerHTML = `<div class="empty-hint">${emptyText}</div>`;
      return;
    }
    el.innerHTML = items.map((t, i) => {
      const pend = pendingFinder ? pendingFinder(t) : null;
      if (pend) {
        return `<span class="tag-chip pending-chip">${escapeHtml(t)} <span class="chip-pending-txt">• طلب حذف معلّق</span><button class="chip-cancel-x" data-cancel-req="${escapeHtml(pend.requestId)}" title="إلغاء الطلب المعلّق">×</button></span>`;
      }
      return `<span class="tag-chip">${escapeHtml(t)}<button data-rm="${i}" title="إزالة">×</button></span>`;
    }).join("");
    el.querySelectorAll("button[data-rm]").forEach((b) => {
      b.addEventListener("click", () => onRemove(items[+b.dataset.rm]));
    });
    el.querySelectorAll("button[data-cancel-req]").forEach((b) => {
      b.addEventListener("click", () => cancelPendingRequest(b.dataset.cancelReq));
    });
  }

  function renderExceptions(id, items, keyField, onRemove, emptyText) {
    const el = document.getElementById(id);
    if (!items || items.length === 0) {
      el.innerHTML = `<div class="empty-hint">${emptyText}</div>`;
      return;
    }
    el.innerHTML = items.map((ex, i) => {
      const desc = ex.mode === "exempt_all_keywords"
        ? "استثناء كل الكلمات داخل هذا النطاق"
        : `كلمات مستثناة: ${(ex.keywords || []).join("، ")}`;
      return `
        <div class="list-row">
          <div><strong>${escapeHtml(ex[keyField])}</strong><small>${escapeHtml(desc)}</small></div>
          <button class="pill-btn soft sm" data-rm="${i}">إزالة</button>
        </div>`;
    }).join("");
    el.querySelectorAll("button[data-rm]").forEach((b) => {
      b.addEventListener("click", () => onRemove(items[+b.dataset.rm]));
    });
  }

  function promptBrowserRestart(openExtensions = false, reasonText = "") {
    const msg = reasonText || (openExtensions
      ? "تم تغيير إعداد قفل إضافة المتصفح. لتطبيقه فوراً داخل المتصفح (وإزالة حظر صفحة الإضافات)، يجب إعادة تشغيل المتصفح بالكامل بما في ذلك العمليات العالقة في الخلفية."
      : "تم تغيير إعداد منع التصفح الخفي. لتطبيقه فوراً داخل المتصفح، يجب إعادة تشغيل المتصفح بالكامل بما في ذلك العمليات العالقة في الخلفية.");
    openModal(
      "إعادة تشغيل المتصفح لتطبيق التغيير",
      `<p style="line-height:1.8;font-size:14.5px;">${escapeHtml(msg)}</p>
       <p class="muted-small" style="margin-top:8px;">سيُغلق المتصفح تماماً ثم يُعاد فتحه تلقائياً بعد لحظة${openExtensions ? " مع فتح صفحة الإضافات ونسخ المسار." : "."}</p>`,
      async () => {
        toast("جاري إعادة تشغيل المتصفحات...", "ok");
        const r = await nativeSend("restart_browsers", { browser: "all", openExtensions });
        if (r && r.ok) {
          toast("تمت إعادة تشغيل المتصفح وتطبيق السياسات فوراً ✓", "ok");
        }
        return true;
      },
      "إعادة تشغيل المتصفح الآن"
    );
  }

  // --- Wire Protection Toggles (ZERO Optimistic Off State!) ---
  function bindProtectionToggle(id, field, label, extraNote = "") {
    const el = document.getElementById(id);
    el.addEventListener("change", () => {
      const wantOn = el.checked;
      if (wantOn) {
        tighten("SET_BOOL_TRUE", { field }, `تم تفعيل ${label} ✓${extraNote ? " — " + extraNote : ""}`).then((ok) => {
          if (ok && field === "disableIncognito") {
            promptBrowserRestart(false, `تم تفعيل «${label}» بنجاح. لإجبار المتصفح على إخفاء وضع التصفح الخفي فوراً، يُنصح بإعادة تشغيله بالكامل الآن.`);
          }
        });
      } else {
        // Immediately revert switch visually so it reflects real active protection!
        el.checked = true;
        requestLoosen("DISABLE_SETTING", `إلغاء تفعيل ${label}`, { field });
      }
    });
  }

  bindProtectionToggle("swAdult", "blockAdultSites", "تصفية المحتوى الإباحي");
  bindProtectionToggle("swSafeGoogle", "enforceSafeSearch", "البحث الآمن في Google و Bing");
  bindProtectionToggle("swSafeYouTube", "enforceYouTubeSafeSearch", "البحث الآمن في YouTube");
  bindProtectionToggle("swIncognito", "disableIncognito", "منع التصفح الخفي");
  bindProtectionToggle("swExtLock", "enforceExtensionLock", "إلزام إضافة قَيد لتشغيل المتصفح");
  bindProtectionToggle("swBrowsers", "blockUnsupportedBrowsers", "منع المتصفحات غير المدعومة");
  bindProtectionToggle("swStrict", "strictTamperLock", "الحماية القصوى من الحذف");
  bindProtectionToggle("swBlockVms", "blockVirtualMachines", "حظر الأجهزة الافتراضية والمحاكيات");
  bindProtectionToggle("swBlockVpns", "blockVpnApps", "حظر تطبيقات VPN وكسر الحجب");
  bindProtectionToggle("swShorts", "blockYouTubeShorts", "حظر YouTube Shorts");
  bindProtectionToggle("swReels", "blockInstagramReels", "حظر Instagram Reels");
  bindProtectionToggle("swTikTok", "blockTikTok", "حظر TikTok");
  bindProtectionToggle("swImgVidSearch", "blockImageVideoSearch", "حظر البحث عن الصور والفيديوهات");
  bindProtectionToggle("swWaChannels", "blockWhatsAppChannels", "حظر قنوات واتساب");
  bindProtectionToggle("swTgSearch", "blockTelegramSearch", "حظر بحث تيليجرام");
  bindProtectionToggle("swTamperAlert", "notifyPartnerOnTamper", "تنبيه الشريك عند العبث أو 3 مخالفات");

  // Deep Focus toggle: confirmation modal + 15-second accidental-click Undo window!
  document.getElementById("swFocusForce").addEventListener("change", (e) => {
    if (e.target.checked) {
      e.target.checked = false; // Stay off until user confirms!
      const mins = Math.max(1, Math.min(1440, parseInt(state.cfg.focusDefaultMinutes, 10) || 60));
      openModal(
        "تأكيد بدء التركيز العميق",
        `<p style="line-height:1.8;font-size:15px;">هل أنت متأكد من تفعيل <strong>التركيز العميق</strong> لمدة <strong>${mins} دقيقة</strong>؟</p>
         <p class="muted-small" style="margin-top:8px;">سيغلق المتصفحات والبرامج المشتّتة حتى انتهاء المدة — ويمكنك <strong>التراجع خلال 15 ثانية</strong> إذا ضغطته بالخطأ.</p>`,
        async () => {
          await tighten("SET_BOOL_TRUE", { field: "focusModeForceEnabled", durationMinutes: mins },
            `بدأ التركيز العميق لمدة ${mins} دقيقة — متاح التراجع خلال 15 ثانية ✓`);
          return true;
        },
        "نعم، ابدأ التركيز"
      );
    } else {
      e.target.checked = true;
      requestLoosen("DISABLE_SETTING", "إلغاء تفعيل التركيز العميق", { field: "focusModeForceEnabled" });
    }
  });

  document.getElementById("undoFocusBtn").addEventListener("click", async () => {
    if (!state.online) return;
    const r = await pipeCall({ cmd: "UNDO_DEEP_FOCUS" });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast("تم التراجع عن تفعيل التركيز العميق فوراً ✓", "ok");
    } else {
      toast(r?.error || "انتهت مهلة التراجع.", "warn");
      updateFocusDurationUi();
    }
  });

  async function setFocusDuration(mins) {
    if (state.cfg.focusModeForceEnabled) {
      return toast("لا يمكن تغيير المدة أثناء تفعيل التركيز العميق.", "warn");
    }
    const val = Math.max(1, Math.min(1440, parseInt(mins, 10) || 60));
    if (!state.online) {
      state.cfg.focusDefaultMinutes = val;
      updateFocusDurationUi();
      return toast(`تم ضبط المدة على ${val} دقيقة (معاينة)`, "ok");
    }
    const r = await pipeCall({ cmd: "SET_FOCUS_DURATION", minutes: val });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast(`تم ضبط مدة التركيز العميق على ${val} دقيقة ✓`, "ok");
    } else {
      toast(r?.error || "تعذر تعديل المدة.", "err");
      updateFocusDurationUi();
    }
  }
  document.querySelectorAll("#focusDurPills .delay-pill").forEach((pill) => {
    pill.addEventListener("click", () => setFocusDuration(+pill.dataset.mins));
  });
  document.getElementById("applyFocusDurBtn").addEventListener("click", () => {
    setFocusDuration(document.getElementById("inpFocusCustomMins").value);
  });

  // New Apps Guard: snapshot ALL existing executables (including helpers & app subfolders) before enabling!
  document.getElementById("swBlockNewApps").addEventListener("change", async (e) => {
    if (e.target.checked) {
      e.target.checked = false;
      toast("جاري فحص واعتماد جميع برامجك الحالية وملحقاتها تلقائياً...", "ok");
      let exeNames = [];
      const snap = await nativeSend("snapshot_baseline_apps");
      if (snap && snap.ok && Array.isArray(snap.apps) && snap.apps.length > 0) {
        exeNames = snap.apps;
      } else {
        const apps = await getInstalledApps();
        exeNames = apps.map((a) => a.exe);
      }
      // Send in chunks of 150 so the pipe payload stays small and fast even on huge PCs
      const CHUNK = 150;
      for (let i = 0; i < exeNames.length; i += CHUNK) {
        const batch = exeNames.slice(i, i + CHUNK);
        const okBatch = await tighten("ADD_APPROVED_APPS", { apps: batch });
        if (!okBatch) return;
      }
      const okEnable = await tighten("SET_BOOL_TRUE", { field: "blockNewApps" },
        `تم اعتماد ${exeNames.length.toLocaleString("en-US")} ملفاً حالياً وتفعيل حظر البرامج الجديدة ✓`);
      if (okEnable) e.target.checked = true;
    } else {
      e.target.checked = true;
      requestLoosen("DISABLE_SETTING", "إلغاء تفعيل حظر البرامج المثبّتة حديثاً", { field: "blockNewApps" });
    }
  });

  // ALWAYS FREE UX Preferences (NO partner approval in EITHER direction!)
  document.getElementById("swShowBlockScreen").addEventListener("change", async (e) => {
    const show = e.target.checked;
    if (!state.online) {
      state.cfg.showBlockScreen = show;
      toast(show ? "تم تفعيل إظهار شاشة الحظر (معاينة)" : "تم تفعيل الإغلاق المباشر الصامت (معاينة)", "ok");
      return;
    }
    const r = await pipeCall({ cmd: "SET_UX_PREF", showBlockScreen: show });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast(show ? "سيتم إظهار شاشة الحظر عند الرصد ✓" : "سيتم إغلاق الموقع/البرنامج مباشرة بدون رسالة ✓", "ok");
    }
  });

  document.getElementById("saveQuoteBtn").addEventListener("click", async () => {
    const msg = document.getElementById("inpMotivational").value.trim();
    if (!state.online) return toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
    const r = await pipeCall({ cmd: "SET_UX_PREF", motivationalMessage: msg });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast("تم تحديث العبارة التحفيزية فوراً ✓", "ok");
    }
  });

  document.getElementById("updateBlocklistBtn").addEventListener("click", async () => {
    const btn = document.getElementById("updateBlocklistBtn");
    btn.disabled = true;
    btn.textContent = "جاري التحديث...";
    toast("جاري تحميل قائمة الحظر المفتوحة المصدر...", "ok");
    const r = await pipeCall({ cmd: "UPDATE_BLOCKLIST" });
    btn.disabled = false;
    btn.textContent = "تحديث القائمة";
    if (r && r.ok) {
      toast(`تم تحديث القائمة بنجاح (${(r.domainCount || 0).toLocaleString("en-US")} نطاق محظور) ✓`, "ok");
      await refreshStatusOnly();
    } else {
      toast("تعذر تحديث القائمة: " + (r?.error || "تحقق من الاتصال"), "err");
    }
  });

  document.getElementById("retryConnectBtn").addEventListener("click", loadAll);

  async function linkBrowserExtension(browser = "auto") {
    // Automatically grant a restricted 2-minute safe window (Extensions & Home page only!)
    if (state.online) {
      const gr = await pipeCall({ cmd: "ALLOW_EXT_REINSTALL", browser });
      if (gr && gr.ok === false) {
        toast(gr.error || "لا يمكن فتح مهلة جديدة حالياً.", "warn");
        return;
      }
    }
    const r = await nativeSend("open_chrome_extensions", { browser });
    if (r && r.ok) toast("تم منح مهلة دقيقتين (لصفحة الإضافات والصفحة الرئيسية فقط) ونسخ المسار — فعّل وضع المطور ثم «تحميل إضافة مفكوكة» ✓", "ok");
    else toast("مسار الإضافة: C:\\Program Files\\Qayd\\extension", "warn");
  }
  document.querySelectorAll("[data-ext-browser]").forEach((btn) => {
    btn.addEventListener("click", () => linkBrowserExtension(btn.dataset.extBrowser));
  });
  document.getElementById("restartBrowsersBtn").addEventListener("click", async () => {
    toast("جاري إغلاق المتصفحات العالقة في الخلفية وإعادة فتحها...", "ok");
    const r = await nativeSend("restart_browsers", { browser: "all", openExtensions: !state.cfg.enforceExtensionLock });
    if (r && r.ok) {
      toast("تمت إعادة تشغيل المتصفحات وتحديث السياسات ✓", "ok");
    }
  });

  const modeLabels = {
    mobile_app: "موافقة تطبيق قَيد (الجوال)",
    partner_pin: "رمز شريك الأمان",
    time_delay: "مؤقت التهدئة"
  };

  function normalizePartnerMode(m) {
    if (m === "partner_pin" || m === "time_delay" || m === "mobile_app") return m;
    return "mobile_app";
  }

  function isTargetModeUnlocked(targetMode) {
    return isLockActive() &&
           state.status.unlockedTargetMode === targetMode &&
           (state.status.unlockedTargetModeRemainingSec || 0) > 0;
  }

  async function saveAccountabilityViaUnlockedSwitch(targetMode, label, payload) {
    const resp = await pipeCall({
      cmd: "REQUEST_ACTION",
      actionType: "CHANGE_ACCOUNTABILITY",
      label,
      payload
    });
    if (resp && resp.ok && resp.appliedImmediately && resp.config) {
      state.status.unlockedTargetMode = "";
      state.status.unlockedTargetModeRemainingSec = 0;
      state.selectedPartnerMode = normalizePartnerMode(resp.config.accountability?.mode);
      applyServerConfig(resp.config);
      toast(`تم تفعيل «${modeLabels[targetMode] || targetMode}» وقفل باقي الطرق بنجاح ✓`, "ok");
      await refreshPending();
      return;
    }
    toast(resp?.error || "تعذّر حفظ طريقة الأمان الجديدة.", "err");
  }

  // --- Accountability Partner Wiring ---
  document.querySelectorAll("#partnerModeCards .choice-card").forEach((card) => {
    card.addEventListener("click", () => {
      const target = card.dataset.mode;
      if (!isLockActive()) {
        state.selectedPartnerMode = target;
        render();
        return;
      }
      const activeMode = normalizePartnerMode(state.cfg.accountability.mode);
      if (target === activeMode || isTargetModeUnlocked(target)) {
        state.selectedPartnerMode = target;
        render();
        return;
      }
      // Keep the other method's settings HIDDEN until the user passes the CURRENT method!
      requestLoosen(
        "SWITCH_ACCOUNTABILITY_MODE",
        `الانتقال من «${modeLabels[activeMode]}» إلى «${modeLabels[target]}» (يلزم اجتياز الأمان الحالي أولاً لفتح الإعدادات)`,
        { targetMode: target }
      );
    });
  });

  document.getElementById("cancelModeSwitchBtn").addEventListener("click", async () => {
    await pipeCall({ cmd: "CANCEL_MODE_SWITCH" });
    state.status.unlockedTargetMode = "";
    state.status.unlockedTargetModeRemainingSec = 0;
    state.selectedPartnerMode = normalizePartnerMode(state.cfg.accountability.mode);
    render();
    toast("تم إلغاء الانتقال والإبقاء على طريقة الأمان الحالية.", "ok");
  });

  document.querySelectorAll("#delayPills .delay-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      state.selectedDelayMins = +pill.dataset.mins;
      render();
    });
  });

  // --- Dedicated Full-Screen Mobile App Partner Account Auth Screen ---
  const authBackdrop = document.getElementById("authOverlayBackdrop");
  const authModeSeg = document.getElementById("authModeSeg");
  const authModeThumb = document.getElementById("authModeThumb");
  const authFormStep = document.getElementById("authFormStep");
  const authConfirmStep = document.getElementById("authConfirmStep");
  const authVerifiedStep = document.getElementById("authVerifiedStep");
  const authErrorEl = document.getElementById("authOverlayError");
  const authConfirmPassWrap = document.getElementById("authConfirmPassWrap");
  const authSubmitBtn = document.getElementById("authSubmitBtn");
  let authScreenMode = "login";
  let authBusy = false;

  function showAuthStep(step) {
    authFormStep.classList.toggle("hidden", step !== "form");
    authConfirmStep.classList.toggle("hidden", step !== "confirm");
    authVerifiedStep.classList.toggle("hidden", step !== "verified");
  }

  function setAuthError(msg) {
    if (!msg) {
      authErrorEl.classList.add("hidden");
      authErrorEl.textContent = "";
    } else {
      authErrorEl.textContent = msg;
      authErrorEl.classList.remove("hidden");
    }
  }

  function setAuthMode(mode) {
    authScreenMode = mode;
    authModeSeg.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.authMode === mode));
    authConfirmPassWrap.classList.toggle("hidden", mode !== "signup");
    authSubmitBtn.textContent = mode === "signup" ? "إنشاء الحساب والمتابعة للتأكيد" : "تسجيل الدخول وتأكيد الحساب";
    setAuthError("");
    requestAnimationFrame(() => movePillIndicator(authModeSeg, authModeThumb, authModeSeg.querySelector(".seg-btn.active")));
  }

  function openAuthOverlay() {
    const acc = state.cfg?.accountability || {};
    if (acc.partnerLinkStatus === "active") {
      toast("لا يمكن تغيير الحساب أثناء ارتباط الجهاز بشريك الأمان — اطلب فك الارتباط أولاً.", "warn");
      return;
    }
    setAuthError("");
    showAuthStep("form");
    document.getElementById("inpAuthPass").value = "";
    document.getElementById("inpAuthPassConfirm").value = "";
    authBackdrop.classList.remove("hidden");
    setAuthMode("login");
    setTimeout(() => document.getElementById("inpAuthEmail").focus(), 100);
  }

  function closeAuthOverlay() {
    if (authBusy) return;
    authBackdrop.classList.add("hidden");
  }

  async function submitAuthOverlay() {
    if (authBusy) return;
    if (!state.online) {
      setAuthError("وضع المعاينة — شغّل المثبّت أولاً لتسجيل الدخول.");
      return;
    }
    const email = document.getElementById("inpAuthEmail").value.trim();
    const password = document.getElementById("inpAuthPass").value;
    const passConfirm = document.getElementById("inpAuthPassConfirm").value;
    if (!email.includes("@") || !email.includes(".")) {
      setAuthError("أدخل بريداً إلكترونياً صحيحاً.");
      return;
    }
    if (password.length < 6) {
      setAuthError("يجب أن تتكون كلمة المرور من 6 خانات على الأقل.");
      return;
    }
    if (authScreenMode === "signup" && password !== passConfirm) {
      setAuthError("كلمتا المرور غير متطابقتين.");
      return;
    }

    authBusy = true;
    authSubmitBtn.disabled = true;
    document.getElementById("authOverlayCancelBtn").disabled = true;
    authSubmitBtn.textContent = "جارٍ التحقق...";
    setAuthError("");
    const cmd = authScreenMode === "signup" ? "AUTH_SIGNUP" : "AUTH_LOGIN";
    try {
      const r = await pipeCall({ cmd, email, password });
      document.getElementById("inpAuthPass").value = "";
      document.getElementById("inpAuthPassConfirm").value = "";
      if (!r || !r.ok) {
        setAuthError(r?.error || "تعذّر إتمام المصادقة — تحقق من البيانات والإنترنت.");
        return;
      }
      if (r.emailConfirmationRequired) {
        document.getElementById("authConfirmEmail").textContent = email;
        showAuthStep("confirm");
        return;
      }
      if (r.config) applyServerConfig(r.config);
      document.getElementById("authVerifiedEmail").textContent = r.config?.accountability?.ownerAccountEmail || email;
      showAuthStep("verified");
      toast("تم تسجيل الدخول وتأكيد الحساب بنجاح ✓", "ok");
    } finally {
      authBusy = false;
      authSubmitBtn.disabled = false;
      document.getElementById("authOverlayCancelBtn").disabled = false;
      authSubmitBtn.textContent = authScreenMode === "signup" ? "إنشاء الحساب والمتابعة للتأكيد" : "تسجيل الدخول وتأكيد الحساب";
    }
  }

  document.getElementById("openAuthScreenBtn").addEventListener("click", openAuthOverlay);
  document.getElementById("authOverlayCancelBtn").addEventListener("click", closeAuthOverlay);
  authModeSeg.querySelectorAll(".seg-btn").forEach((b) => b.addEventListener("click", () => setAuthMode(b.dataset.authMode)));
  authSubmitBtn.addEventListener("click", submitAuthOverlay);
  document.getElementById("authGoLoginBtn").addEventListener("click", () => {
    showAuthStep("form");
    setAuthMode("login");
  });
  document.getElementById("authDoneBtn").addEventListener("click", closeAuthOverlay);
  authBackdrop.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing && e.target.tagName === "INPUT") {
      e.preventDefault();
      submitAuthOverlay();
    } else if (e.key === "Escape") {
      closeAuthOverlay();
    }
  });
  document.getElementById("authLogoutBtn").addEventListener("click", async () => {
    const r = await pipeCall({ cmd: "AUTH_LOGOUT" });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast("تم تسجيل الخروج.", "ok");
    } else {
      toast(r?.error || "لا يمكن تسجيل الخروج حالياً.", "warn");
    }
  });

  document.getElementById("sendInviteBtn").addEventListener("click", async () => {
    const partnerEmail = document.getElementById("inpInvitePartnerEmail").value.trim();
    const partnerName = document.getElementById("inpInvitePartnerName").value.trim();
    if (!partnerEmail.includes("@")) return toast("أدخل بريد شريك الأمان بشكل صحيح.", "warn");
    toast("جاري إرسال دعوة الربط...", "ok");
    const r = await pipeCall({ cmd: "SEND_PARTNER_INVITE", partnerEmail, partnerName });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      const warnEl = document.getElementById("inviteNoAccountWarn");
      if (r.partnerAccountExists === false) {
        const warnMsg = r.warning || "تنبيه: لا يوجد حساب قَيد مسجّل بهذا البريد حتى الآن — تأكد من صحة الإملاء أو أن الشريك أنشأ حسابه.";
        if (warnEl) {
          warnEl.textContent = warnMsg;
          warnEl.classList.remove("hidden");
        }
        toast(warnMsg, "warn");
      } else {
        if (warnEl) {
          warnEl.textContent = "";
          warnEl.classList.add("hidden");
        }
        toast("تم إرسال دعوة الربط — اطلب من الشريك قبولها من تطبيق قَيد ✓", "ok");
      }
    } else {
      toast(r?.error || "تعذّر إرسال الدعوة.", "err");
    }
  });

  async function triggerPartnerSync() {
    if (!state.online) return;
    const r = await pipeCall({ cmd: "CHECK_PARTNER_SYNC" });
    if (r && r.ok) {
      if (r.config) applyServerConfig(r.config);
      if (Array.isArray(r.events)) {
        r.events.forEach((ev) => toast(ev.message || ev.label, ev.status === "denied" ? "err" : "ok"));
      } else {
        toast("تمت المزامنة ✓", "ok");
      }
      await refreshPending();
    } else {
      toast("تعذّر الاتصال بخادم الموافقات.", "warn");
    }
  }
  document.getElementById("syncPartnerBtn").addEventListener("click", triggerPartnerSync);
  document.getElementById("syncPendingInviteBtn").addEventListener("click", triggerPartnerSync);
  document.getElementById("syncActiveBtn").addEventListener("click", triggerPartnerSync);

  document.getElementById("cancelInviteBtn").addEventListener("click", async () => {
    const r = await pipeCall({ cmd: "CANCEL_PARTNER_INVITE" });
    if (r && r.ok && r.config) {
      applyServerConfig(r.config);
      toast("تم إلغاء دعوة الربط.", "ok");
    }
  });

  document.getElementById("activateMobileModeBtn").addEventListener("click", () => {
    const payload = { mode: "mobile_app" };
    const label = "تفعيل طريقة «موافقة تطبيق قَيد (الجوال)»";
    if (isTargetModeUnlocked("mobile_app")) {
      saveAccountabilityViaUnlockedSwitch("mobile_app", label, payload);
      return;
    }
    requestLoosen("CHANGE_ACCOUNTABILITY", label, payload);
  });

  document.getElementById("reqUnlinkBtn").addEventListener("click", () => {
    requestLoosen("UNLINK_PARTNER", "فك ارتباط شريك الأمان بهذا الجهاز", {});
  });

  document.getElementById("savePinBtn").addEventListener("click", () => {
    const pin = document.getElementById("inpPartnerPin").value.trim();
    if (pin.length < 4) return toast("اختر رمزاً من 4 خانات على الأقل.", "warn");
    const payload = {
      mode: "partner_pin",
      partnerName: document.getElementById("inpPartnerName").value.trim(),
      partnerPinPlain: pin
    };
    const label = "تغيير طريقة الأمان إلى «رمز شريك الأمان»";
    if (isTargetModeUnlocked("partner_pin")) {
      saveAccountabilityViaUnlockedSwitch("partner_pin", label, payload);
      return;
    }
    requestLoosen("CHANGE_ACCOUNTABILITY", label, payload);
  });

  document.getElementById("exportCardBtn").addEventListener("click", async () => {
    const name = document.getElementById("inpPartnerName").value.trim() || "شريك الأمان";
    const devId = state.status.deviceId || "LOCAL";
    const html = `<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8"><title>بطاقة شريك الأمان — قَيد</title><body style="font-family:Dubai,Segoe UI,sans-serif;background:#eef4fb;display:grid;place-items:center;min-height:100vh"><div style="background:#fff;padding:32px;border-radius:24px;max-width:440px;box-shadow:0 20px 50px rgba(0,0,0,.08)"><h2>🛡 بطاقة شريك الأمان — قَيد (Qayd)</h2><p>مرحباً <strong>${escapeHtml(name)}</strong>، لقد اختارك صاحب هذا الجهاز لتكون شريك أمانه.</p><p>معرّف الجهاز: <code>${escapeHtml(devId)}</code></p><p>احتفظ برمزك السري في مكان آمن على جوالك ولا تشاركه إلا عند اقتناعك بطلب التعديل.</p></div></body></html>`;
    const r = await nativeSend("save_partner_guide", { fileName: "qayd-partner-card.html", content: html });
    if (r && r.ok) toast("تم حفظ بطاقة شريك الأمان ✓", "ok");
  });

  document.getElementById("saveDelayBtn").addEventListener("click", () => {
    const payload = {
      mode: "time_delay",
      timeDelayMinutes: state.selectedDelayMins
    };
    const label = `تفعيل مؤقت تهدئة (${state.selectedDelayMins / 60} ساعة)`;
    if (isTargetModeUnlocked("time_delay")) {
      saveAccountabilityViaUnlockedSwitch("time_delay", label, payload);
      return;
    }
    requestLoosen("CHANGE_ACCOUNTABILITY", label, payload);
  });

  document.getElementById("reqUninstallBtn").addEventListener("click", () => {
    requestLoosen("UNINSTALL", "إزالة برنامج قَيد بالكامل من الجهاز", {});
  });

  document.getElementById("sendRecoveryBtn").addEventListener("click", async () => {
    if (!state.online) return toast("وضع المعاينة — شغّل المثبّت أولاً.", "warn");
    toast("جاري توليد ورفع رمز طوارئ جديد إلى تطبيق شريك الأمان...", "ok");
    const r = await pipeCall({ cmd: "REGENERATE_RECOVERY_CODE" });
    if (r && r.ok) {
      toast("تم تحديث رمز الطوارئ — سيظهر داخل تطبيق قَيد على جوال شريكك فقط ✓", "ok");
      if (r.config) applyServerConfig(r.config);
    } else {
      toast(r?.error || "تعذّر تحديث رمز الطوارئ.", "err");
    }
  });

  document.getElementById("useRecoveryBtn").addEventListener("click", () => {
    openModal(
      "استخدام رمز الطوارئ السري (بدون إنترنت)",
      `<p class="muted-small" style="margin-bottom:10px;line-height:1.7;">أدخل رمز الطوارئ المكوّن من 16 حرفاً الظاهر داخل تطبيق شريك الأمان (يُستخدم لمرة واحدة فقط):</p>
       <div class="field" style="margin-bottom:10px;">
         <label>رمز الطوارئ</label>
         <input id="mRecCode" dir="ltr" autocomplete="off" placeholder="XXXX-XXXX-XXXX-XXXX" />
       </div>
       <div class="field">
         <label>الإجراء المطلوب</label>
         <select id="mRecTarget">
           <option value="RESET_ACCOUNTABILITY">فك ارتباط الشريك لإعادة ضبط طريقة الأمان</option>
           <option value="UNINSTALL">تجهيز إزالة برنامج قَيد بالكامل</option>
         </select>
       </div>`,
      async () => {
        const code = (document.getElementById("mRecCode").value || "").trim();
        const target = document.getElementById("mRecTarget").value;
        if (!code) { toast("أدخل رمز الطوارئ أولاً.", "warn"); return false; }
        const r = await pipeCall({ cmd: "USE_RECOVERY_CODE", code, target });
        if (r && r.ok) {
          if (r.uninstallAuthorized) {
            toast("تمت الموافقة وتجهيز الإزالة برمز الطوارئ ✓", "ok");
          } else {
            if (r.config) applyServerConfig(r.config);
            toast("تم فك قفل إعدادات الشريك بنجاح — أعد ضبط البريد أو الرمز الآن ✓", "ok");
          }
          await refreshPending();
          return true;
        }
        toast(r?.error || "رمز الطوارئ غير صحيح.", "err");
        return false;
      },
      "تطبيق رمز الطوارئ"
    );
  });

  // --- Reusable Liquid Glass Modal ---
  const modalBackdrop = document.getElementById("modalBackdrop");
  let modalConfirmHandler = null;
  let modalSubmitting = false;

  function openModal(title, bodyHtml, onConfirm, confirmLabel = "إضافة وحفظ") {
    document.getElementById("modalTitle").textContent = title;
    document.getElementById("modalBody").innerHTML = bodyHtml;
    document.getElementById("modalConfirmBtn").textContent = confirmLabel;
    modalConfirmHandler = onConfirm;
    modalBackdrop.classList.remove("hidden");
    const firstInput = document.querySelector("#modalBody input");
    if (firstInput) setTimeout(() => firstInput.focus(), 80);
  }
  function closeModal() {
    modalBackdrop.classList.add("hidden");
    modalConfirmHandler = null;
  }
  async function submitModal() {
    if (!modalConfirmHandler || modalSubmitting) return;
    modalSubmitting = true;
    const confirmBtn = document.getElementById("modalConfirmBtn");
    if (confirmBtn) confirmBtn.disabled = true;
    try {
      const done = await modalConfirmHandler();
      if (done !== false) closeModal();
    } finally {
      modalSubmitting = false;
      if (confirmBtn) confirmBtn.disabled = false;
    }
  }
  document.getElementById("modalCloseBtn").addEventListener("click", closeModal);
  document.getElementById("modalCancelBtn").addEventListener("click", closeModal);
  document.getElementById("modalConfirmBtn").addEventListener("click", submitModal);
  document.getElementById("modalBody").addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.isComposing && e.target.tagName === "INPUT" && e.target.id !== "mAppSearch") {
      e.preventDefault();
      submitModal();
    }
  });

  // --- Add Modals: Tightening executes IMMEDIATELY; Loosening requests Per-Action approval ---
  document.getElementById("openAddKeywordBtn").addEventListener("click", () => {
    openModal("إضافة كلمة محظورة في كل مكان",
      `<div class="field"><label>الكلمة أو العبارة</label><input id="mVal" placeholder="مثال: كلمة سيئة"/></div>`,
      () => {
        const v = document.getElementById("mVal").value.trim();
        if (!v) return false;
        return tighten("ADD_KEYWORD", { value: v }, `تمت إضافة «${v}» لقائمة الحظر فوراً ✓`);
      });
  });

  document.getElementById("openAddDomainBtn").addEventListener("click", () => {
    openModal("حظر موقع إضافي",
      `<div class="field"><label>اسم النطاق (بدون https)</label><input id="mVal" dir="ltr" placeholder="example.com"/></div>`,
      () => {
        const v = document.getElementById("mVal").value.trim();
        if (!v) return false;
        return tighten("ADD_DOMAIN", { value: v }, `تم حظر الموقع ${v} فوراً ✓`);
      });
  });

  async function getInstalledApps() {
    if (state.installedAppsCache) return state.installedAppsCache;
    const r = await nativeSend("list_installed_apps");
    if (r && r.ok && Array.isArray(r.apps)) {
      state.installedAppsCache = r.apps;
      return r.apps;
    }
    return [];
  }

  function renderAppRowHtml(a, isSelected = false) {
    const initial = escapeHtml((a.name || a.exe || "?").trim().charAt(0).toUpperCase());
    const iconHtml = a.icon
      ? `<img class="app-picker-icon" src="${a.icon}" alt="" />`
      : `<span class="app-picker-icon-fallback">${initial}</span>`;
    return `
      <button type="button" class="app-picker-item ${isSelected ? "selected" : ""}" data-exe="${escapeHtml(a.exe)}">
        <span class="app-picker-left">
          ${iconHtml}
          <strong>${escapeHtml(a.name)}</strong>
        </span>
        <small>${escapeHtml(a.exe)}</small>
      </button>`;
  }

  async function openAppPickerModal(title, onSelect, confirmLabel = "اختيار وحفظ", extraHtml = "") {
    let selectedExe = "";
    openModal(
      title,
      `<div class="field"><input id="mAppSearch" placeholder="ابحث باسم البرنامج (مثل Discord أو Chrome)..." /></div>
       <div class="app-picker-list" id="mAppPickerList"><div class="empty-hint">جاري قراءة البرامج وشعاراتها...</div></div>
       <div class="field"><label>أو اكتب اسم الملف يدوياً (اختياري)</label><input id="mVal" dir="ltr" placeholder="example.exe" /></div>
       ${extraHtml}`,
      () => {
        const val = (document.getElementById("mVal").value.trim() || selectedExe).trim();
        if (!val) { toast("اختر برنامجاً من القائمة أو اكتب اسمه.", "warn"); return false; }
        return onSelect(val);
      },
      confirmLabel
    );

    const apps = await getInstalledApps();
    const listEl = document.getElementById("mAppPickerList");
    const searchEl = document.getElementById("mAppSearch");
    if (!listEl) return;

    function drawApps(filter = "") {
      const f = filter.toLowerCase().trim();
      const filtered = apps.filter((a) => !f || a.name.toLowerCase().includes(f) || a.exe.toLowerCase().includes(f));
      if (!filtered.length) {
        listEl.innerHTML = `<div class="empty-hint">لا توجد نتائج مطابقة — يمكنك كتابة اسم الملف يدوياً بالأسفل.</div>`;
        return;
      }
      listEl.innerHTML = filtered.map((a) => renderAppRowHtml(a, selectedExe === a.exe)).join("");
      listEl.querySelectorAll(".app-picker-item").forEach((btn) => {
        btn.addEventListener("click", () => {
          selectedExe = btn.dataset.exe;
          document.getElementById("mVal").value = selectedExe;
          listEl.querySelectorAll(".app-picker-item").forEach((x) => x.classList.toggle("selected", x === btn));
        });
      });
    }
    drawApps();
    searchEl.addEventListener("input", () => drawApps(searchEl.value));
  }

  document.getElementById("openAddAppBtn").addEventListener("click", () => {
    openAppPickerModal("اختر البرنامج المراد حظره", (v) =>
      tighten("ADD_APP", { value: v }, `تم حظر التطبيق ${v} فوراً ✓`), "حظر التطبيق");
  });

  const SUPPORTED_WIN_BROWSERS = [
    { name: "Google Chrome", exe: "chrome.exe" },
    { name: "Microsoft Edge", exe: "msedge.exe" },
    { name: "Mozilla Firefox", exe: "firefox.exe" },
    { name: "Brave Browser", exe: "brave.exe" },
    { name: "Opera", exe: "opera.exe" },
    { name: "Vivaldi", exe: "vivaldi.exe" }
  ];

  document.getElementById("openAddBrowserBtn").addEventListener("click", () => {
    const allowedSet = new Set((state.cfg.allowedBrowsers || []).map((x) => x.toLowerCase()));
    const avail = SUPPORTED_WIN_BROWSERS.filter((b) => !allowedSet.has(b.exe));
    if (!avail.length) {
      toast("جميع المتصفحات المدعومة مضافة بالفعل.", "ok");
      return;
    }
    let picked = avail[0].exe;
    openModal(
      "إضافة متصفح مدعوم (بدون Yandex)",
      `<p class="muted-small" style="margin-bottom:10px;">المتصفحات الخاضعة لمراقبة قَيد وإضافته فقط:</p>
       <div class="app-picker-list" id="mSupportedBrowsersList">
         ${avail.map((b, idx) => `
           <button type="button" class="app-picker-item ${idx === 0 ? "selected" : ""}" data-exe="${b.exe}">
             <span class="app-picker-left"><strong>${escapeHtml(b.name)}</strong></span>
             <small>${escapeHtml(b.exe)}</small>
           </button>`).join("")}
       </div>`,
      () => {
        if (!picked) return false;
        setTimeout(() => requestLoosen("ADD_ALLOWED_BROWSER", `السماح بتشغيل المتصفح «${picked}»`, { value: picked }), 60);
        return true;
      },
      "متابعة"
    );
    const listEl = document.getElementById("mSupportedBrowsersList");
    listEl?.querySelectorAll(".app-picker-item").forEach((btn) => {
      btn.addEventListener("click", () => {
        picked = btn.dataset.exe;
        listEl.querySelectorAll(".app-picker-item").forEach((x) => x.classList.toggle("selected", x === btn));
      });
    });
  });

  document.getElementById("openAddDomExBtn").addEventListener("click", () => {
    openModal("استثناء موقع موثوق من الكلمات",
      `<div class="field" style="margin-bottom:10px;"><label>الموقع الموثوق</label><input id="mDom" dir="ltr" placeholder="stackoverflow.com"/></div>
       <div class="field" style="margin-bottom:10px;"><label>نوع الاستثناء</label>
         <select id="mMode">
           <option value="exempt_keywords">استثناء كلمات محددة فقط (موصى به)</option>
           <option value="exempt_all_keywords">استثناء كل الكلمات في هذا الموقع</option>
         </select>
       </div>
       <div class="field"><label>الكلمات المستثناة (مفصولة بفاصلة)</label><input id="mKws" placeholder="كلمة1, كلمة2"/></div>`,
      () => {
        const d = document.getElementById("mDom").value.trim();
        if (!d) return false;
        const mode = document.getElementById("mMode").value;
        const kws = document.getElementById("mKws").value.split(/[,،]/).map((s) => s.trim()).filter(Boolean);
        const label = mode === "exempt_all_keywords"
          ? `استثناء الموقع «${d}» من جميع الكلمات المحظورة`
          : `استثناء الموقع «${d}» من الكلمات (${kws.join("، ")})`;
        setTimeout(() => requestLoosen("ADD_DOMAIN_EXCEPTION", label, { domain: d, mode, keywords: kws }), 60);
        return true;
      }, "متابعة");
  });

  document.getElementById("openAddAppExBtn").addEventListener("click", () => {
    openAppPickerModal(
      "استثناء برنامج موثوق من الكلمات",
      (p) => {
        const mode = document.getElementById("mMode").value;
        const kws = document.getElementById("mKws").value.split(/[,،]/).map((s) => s.trim()).filter(Boolean);
        const label = mode === "exempt_all_keywords"
          ? `استثناء البرنامج «${p}» من جميع الكلمات المحظورة`
          : `استثناء البرنامج «${p}» من الكلمات (${kws.join("، ")})`;
        setTimeout(() => requestLoosen("ADD_APP_EXCEPTION", label, { processName: p, mode, keywords: kws }), 60);
        return true;
      },
      "متابعة",
      `<div class="field" style="margin:10px 0;"><label>نوع الاستثناء</label>
         <select id="mMode">
           <option value="exempt_keywords">استثناء كلمات محددة فقط (موصى به)</option>
           <option value="exempt_all_keywords">استثناء كل الكلمات داخل البرنامج</option>
         </select>
       </div>
       <div class="field"><label>الكلمات المستثناة (مفصولة بفاصلة)</label><input id="mKws" placeholder="كلمة1, كلمة2"/></div>`
    );
  });

  document.getElementById("openAddFocusBtn").addEventListener("click", async () => {
    const selectedSet = new Set();
    openModal("إنشاء جدول تركيز جديد",
      `<div class="field" style="margin-bottom:10px;"><label>اسم الجدول</label><input id="mName" value="ساعات الدراسة"/></div>
       <div class="form-row" style="margin:0 0 10px;">
         <div class="field"><label>يبدأ الساعة</label><input id="mStart" type="time" value="22:30"/></div>
         <div class="field"><label>ينتهي الساعة</label><input id="mEnd" type="time" value="06:00"/></div>
       </div>
       <div class="field" style="margin-bottom:6px;">
         <label id="mFocusAppsLabel">اختر البرامج المسموح بها أثناء التركيز (اضغط للتحديد)</label>
         <input id="mFocusAppSearch" placeholder="ابحث بين جميع البرامج..." style="margin-bottom:6px;" />
         <div class="app-picker-list" id="mFocusAppsList" style="max-height:200px;"><div class="empty-hint">جاري تحميل جميع البرامج...</div></div>
       </div>`,
      () => {
        const parse = (t, def) => {
          const parts = (t || "").split(":");
          return parts.length === 2 ? (+parts[0]) * 60 + (+parts[1]) : def;
        };
        return tighten("ADD_FOCUS", {
          name: document.getElementById("mName").value.trim() || "جدول تركيز",
          daysMask: 127,
          startMinutes: parse(document.getElementById("mStart").value, 22 * 60 + 30),
          endMinutes: parse(document.getElementById("mEnd").value, 6 * 60),
          whitelistedApps: Array.from(selectedSet)
        }, "تمت إضافة جدول التركيز فوراً ✓");
      });

    const apps = await getInstalledApps();
    const listEl = document.getElementById("mFocusAppsList");
    const searchEl = document.getElementById("mFocusAppSearch");
    const lblEl = document.getElementById("mFocusAppsLabel");
    if (!listEl) return;

    function updateFocusAppsLabel() {
      if (lblEl) lblEl.textContent = `اختر البرامج المسموح بها أثناء التركيز (${selectedSet.size} / ${apps.length})`;
    }
    function drawFocusApps(filter = "") {
      const f = filter.toLowerCase().trim();
      const filtered = apps.filter((a) => !f || a.name.toLowerCase().includes(f) || a.exe.toLowerCase().includes(f));
      if (!filtered.length) {
        listEl.innerHTML = `<div class="empty-hint">لا توجد برامج مطابقة للبحث.</div>`;
        return;
      }
      // Show ALL matching installed apps (NO .slice(0, 60) cap!), sorted Arabic first!
      listEl.innerHTML = filtered.map((a) => renderAppRowHtml(a, selectedSet.has(a.exe))).join("");
      listEl.querySelectorAll(".app-picker-item").forEach((btn) => {
        btn.addEventListener("click", () => {
          const exe = btn.dataset.exe;
          if (selectedSet.has(exe)) selectedSet.delete(exe);
          else selectedSet.add(exe);
          btn.classList.toggle("selected", selectedSet.has(exe));
          updateFocusAppsLabel();
        });
      });
    }
    updateFocusAppsLabel();
    drawFocusApps();
    searchEl?.addEventListener("input", () => drawFocusApps(searchEl.value));
  });

  // --- Signed Auto-Update Flow ---
  const updModal = document.getElementById("updateModalBackdrop");
  const updInstallBtn = document.getElementById("updInstallBtn");
  const updLaterBtn = document.getElementById("updLaterBtn");
  const updProgressWrap = document.getElementById("updProgressWrap");

  function applyUpdateInfo(info) {
    state.updateInfo = info;
    const avail = !!(info && info.updateAvailable && info.verified);
    document.getElementById("updateDot").classList.toggle("hidden", !avail);
    const banner = document.getElementById("updateBanner");
    banner.classList.toggle("hidden", !avail);
    if (avail) {
      const cur = info.currentVersion || state.status.appVersion || "2.1.0";
      document.getElementById("updateBannerTitle").textContent = `يتوفر تحديث جديد: قَيد v${info.latestVersion}`;
      const mb = info.zipSize ? ` (${(info.zipSize / (1024 * 1024)).toFixed(1)} MB)` : "";
      document.getElementById("updateBannerSub").textContent =
        `النسخة الحالية v${cur} ← v${info.latestVersion}${mb} · موقّع رقمياً ولا يؤثر على إعداداتك.`;
    }
  }

  function formatStageAr(stage) {
    switch (stage) {
      case "checking": return "جاري التحقق من التحديثات...";
      case "downloading": return "جاري تنزيل حزمة التحديث...";
      case "verifying": return "جاري التحقق من التوقيع الرقمي وسلامة الملف...";
      case "extracting": return "جاري فك الحزمة بأمان...";
      case "swapping": return "جاري استبدال الملفات بدون حذف الإعدادات...";
      case "restarting": return "تم التحديث بنجاح! جاري إعادة تشغيل قَيد...";
      default: return "جاري التحضير...";
    }
  }

  function openUpdateModal(info) {
    if (!info) return;
    const cur = info.currentVersion || state.status.appVersion || "2.1.0";
    document.getElementById("updModalTitle").textContent = `تحديث قَيد إلى v${info.latestVersion}`;
    document.getElementById("updVersionJump").textContent = `v${cur}  ←  v${info.latestVersion}`;
    document.getElementById("updNotesBox").textContent =
      (info.notes && info.notes.trim()) ? info.notes.trim() : "تحديثات وتحسينات عامة للبرنامج.";
    updProgressWrap.classList.toggle("hidden", !info.installing);
    updInstallBtn.disabled = !!info.installing;
    updInstallBtn.textContent = info.installing ? "جاري التحديث..." : "تحديث الآن";
    updLaterBtn.disabled = !!info.installing;
    updModal.classList.remove("hidden");
  }

  function closeUpdateModal() {
    if (state.updateInfo && state.updateInfo.installing) return;
    updModal.classList.add("hidden");
  }

  document.getElementById("updCloseBtn").addEventListener("click", closeUpdateModal);
  document.getElementById("updLaterBtn").addEventListener("click", closeUpdateModal);
  document.getElementById("viewUpdateNotesBtn").addEventListener("click", () => openUpdateModal(state.updateInfo));
  document.getElementById("bannerUpdateNowBtn").addEventListener("click", () => openUpdateModal(state.updateInfo));

  document.getElementById("checkUpdateBtn").addEventListener("click", async () => {
    if (!state.online) return toast("وضع المعاينة — شغّل المثبّت أولاً للتحقق من التحديثات.", "warn");
    toast("جاري التحقق من وجود تحديثات موقّعة...", "ok");
    const r = await pipeCall({ cmd: "CHECK_UPDATE" });
    if (!r || !r.ok || !r.update) {
      return toast("تعذّر التحقق من التحديثات حالياً.", "err");
    }
    applyUpdateInfo(r.update);
    if (r.update.updateAvailable && r.update.verified) {
      openUpdateModal(r.update);
    } else if (r.update.error) {
      toast(r.update.error, "warn");
    } else {
      const cur = r.update.currentVersion || state.status.appVersion || "2.1.0";
      toast(`أنت تستخدم أحدث إصدار من قَيد (v${cur}) ✓`, "ok");
    }
  });

  function startUpdateProgressPolling() {
    if (state.updatePollingTimer) clearInterval(state.updatePollingTimer);
    state.updatePollingTimer = setInterval(async () => {
      const r = await pipeCall({ cmd: "GET_UPDATE_STATUS" });
      if (!r || !r.ok) {
        // Pipe closed briefly while QaydService swaps into the brand-new version!
        clearInterval(state.updatePollingTimer);
        state.updatePollingTimer = null;
        document.getElementById("updProgressStage").textContent = "تم التحديث بنجاح! جاري إعادة تشغيل قَيد...";
        document.getElementById("updProgressPct").textContent = "100%";
        document.getElementById("updProgressFill").style.width = "100%";
        setTimeout(() => nativeFire("restart_self"), 1600);
        return;
      }
      const u = r.update || {};
      state.updateInfo = u;
      document.getElementById("updProgressStage").textContent = formatStageAr(u.stage);
      const pct = Math.max(0, Math.min(100, u.progressPct || 0));
      document.getElementById("updProgressPct").textContent = `${pct}%`;
      document.getElementById("updProgressFill").style.width = `${pct}%`;

      if (u.stage === "error") {
        clearInterval(state.updatePollingTimer);
        state.updatePollingTimer = null;
        updInstallBtn.disabled = false;
        updInstallBtn.textContent = "إعادة المحاولة";
        updLaterBtn.disabled = false;
        toast(u.error || "تعذّر إكمال التحديث.", "err");
      } else if (u.stage === "restarting") {
        clearInterval(state.updatePollingTimer);
        state.updatePollingTimer = null;
        setTimeout(() => nativeFire("restart_self"), 1500);
      }
    }, 800);
  }

  updInstallBtn.addEventListener("click", async () => {
    if (!state.online) return;
    updInstallBtn.disabled = true;
    updInstallBtn.textContent = "جاري التحديث...";
    updLaterBtn.disabled = true;
    updProgressWrap.classList.remove("hidden");
    document.getElementById("updProgressStage").textContent = "جاري التحقق من التوقيع الرقمي...";
    document.getElementById("updProgressPct").textContent = "5%";
    document.getElementById("updProgressFill").style.width = "5%";
    const r = await pipeCall({ cmd: "INSTALL_UPDATE" });
    if (!r || !r.ok) {
      updInstallBtn.disabled = false;
      updInstallBtn.textContent = "تحديث الآن";
      updLaterBtn.disabled = false;
      toast(r?.error || "تعذّر بدء التحديث.", "err");
      return;
    }
    startUpdateProgressPolling();
  });

  // --- Privacy-First Local Diagnostics Tool ---
  const diagModal = document.getElementById("diagModalBackdrop");
  let lastDiagReportText = "";

  function diagRowHtml(title, sub, statusKind, statusLabel) {
    return `
      <div class="list-row">
        <div>
          <strong>${escapeHtml(title)}</strong>
          ${sub ? `<small>${escapeHtml(sub)}</small>` : ""}
        </div>
        <span class="diag-badge ${statusKind}">${escapeHtml(statusLabel)}</span>
      </div>`;
  }

  async function runDiagnosticsModal() {
    diagModal.classList.remove("hidden");
    const rowsEl = document.getElementById("diagRows");
    const subEl = document.getElementById("diagSubtitle");
    subEl.textContent = "جاري فحص حالة الحماية محلياً...";
    rowsEl.innerHTML = `<div class="empty-hint">جاري الفحص...</div>`;

    if (!state.online) {
      subEl.textContent = "وضع المعاينة — المحرك غير متصل";
      rowsEl.innerHTML = diagRowHtml("الخدمة الأساسية (QaydService)", "تأكد من تثبيت قَيد عبر Qayd-Setup.exe", "err", "غير متصلة");
      lastDiagReportText = "Qayd Diagnostics (anonymous)\nserviceRunning: false (offline preview)";
      return;
    }

    const r = await pipeCall({ cmd: "GET_DIAGNOSTICS" });
    if (!r || !r.ok || !r.diagnostics) {
      subEl.textContent = "تعذّر قراءة بيانات التشخيص.";
      rowsEl.innerHTML = diagRowHtml("قراءة التشخيص", "حدث خطأ محلي أثناء الاستعلام", "err", "فشل");
      return;
    }
    const d = r.diagnostics;
    subEl.textContent = `قَيد v${d.appVersion || "?"} · ${d.osSummary || "Windows"} · ${d.arch || "x64"}`;

    const adultCount = d.adultDomainCount || 0;
    const hbAge = (typeof d.extHeartbeatAgeSec === "number" && d.extHeartbeatAgeSec >= 0)
      ? `آخر نبض قبل ${d.extHeartbeatAgeSec} ث`
      : "لم يصل نبض من الإضافة بعد";
    const aliveListText = Array.isArray(d.aliveBrowsers) && d.aliveBrowsers.length
      ? ` · المتصفحات المتصلة: ${d.aliveBrowsers.join(", ")}`
      : "";

    rowsEl.innerHTML = [
      diagRowHtml("الخدمة الأساسية (QaydService)", "محرك الحماية المركزي", d.serviceRunning ? "ok" : "err", d.serviceRunning ? "يعمل ✓" : "متوقف"),
      diagRowHtml("خدمة الحراسة (QaydGuard)", "المراقبة المزدوجة وإعادة التشغيل", d.guardRunning ? "ok" : "err", d.guardRunning ? "يعمل ✓" : "متوقف"),
      diagRowHtml("وكيل النوافذ (QaydAgent)", "مراقبة البرامج والكلمات والتركيز", d.agentRunning ? "ok" : "err", d.agentRunning ? "يعمل ✓" : "متوقف"),
      diagRowHtml("فلتر الـ DNS (المنفذ 53)", d.dnsProxyRunning ? "يُصفّي IPv4 و IPv6 محلياً" : "قد يكون المنفذ 53 مشغولاً ببرنامج آخر (Docker/VPN/AdGuard)", d.dnsProxyRunning ? "ok" : "err", d.dnsProxyRunning ? "يعمل ✓" : "متعارض"),
      diagRowHtml("الواجهة المحلية للإضافة (48721)", "جسر التواصل مع المتصفح", d.localApiRunning ? "ok" : "err", d.localApiRunning ? "يعمل ✓" : "متوقف"),
      diagRowHtml("ملف مصادقة الإضافة (ext_token.json)", "حماية ضد تزوير نبض الإضافة", d.extTokenPresent ? "ok" : "warn", d.extTokenPresent ? "موجود ✓" : "غير موجود"),
      diagRowHtml("نبض إضافة المتصفح", hbAge + aliveListText, d.extAlive ? "ok" : (d.enforceExtensionLock ? "err" : "warn"), d.extAlive ? "متصلة ✓" : "غير متصلة"),
      diagRowHtml("قاعدة المواقع الإباحية المحلية", `${adultCount.toLocaleString("en-US")} نطاق محظور محلياً`, adultCount >= 500 ? "ok" : "warn", adultCount >= 500 ? "محدّثة ✓" : "أولية"),
      diagRowHtml("شريك الأمان", `الوضع: ${d.accountabilityMode || "mobile_app"} · الربط: ${d.partnerLinkStatus || "none"}`, d.partnerConfigured ? "ok" : "warn", d.partnerConfigured ? "مربوط ✓" : "غير مكتمل"),
      diagRowHtml("مزامنة تطبيق الجوال", d.supabaseConfigured ? "خادم الموافقات مهيّأ" : "بانتظار وضع مفاتيح Supabase", d.partnerSyncOnline ? "ok" : "warn", d.partnerSyncOnline ? "متصل ✓" : "غير متصل"),
      diagRowHtml("رمز الطوارئ الأوفلاين", "مُخزّن كـ Hash مقفول بـ SYSTEM فقط", d.recoveryCodeSet ? "ok" : "warn", d.recoveryCodeSet ? "جاهز ✓" : "غير مُنشأ")
    ].join("");

    // Strictly anonymous summary (zero emails, zero passwords, zero device ID, zero browsing/keywords!)
    lastDiagReportText = [
      "Qayd Anonymous Diagnostics Report",
      "---------------------------------",
      `version: ${d.appVersion}`,
      `os: ${d.osSummary} (${d.arch})`,
      `dpr: ${window.devicePixelRatio || 1}`,
      `viewport: ${window.innerWidth}x${window.innerHeight}`,
      `serviceRunning: ${!!d.serviceRunning}`,
      `guardRunning: ${!!d.guardRunning}`,
      `agentRunning: ${!!d.agentRunning}`,
      `dnsProxyRunning: ${!!d.dnsProxyRunning}`,
      `localApiRunning: ${!!d.localApiRunning}`,
      `extTokenPresent: ${!!d.extTokenPresent}`,
      `extAlive: ${!!d.extAlive} (ageSec=${d.extHeartbeatAgeSec})`,
      `adultDomainCount: ${adultCount}`,
      `protectionEnabled: ${!!d.protectionEnabled}`,
      `strictTamperLock: ${!!d.strictTamperLock}`,
      `enforceExtensionLock: ${!!d.enforceExtensionLock}`,
      `disableIncognito: ${!!d.disableIncognito}`,
      `blockNewApps: ${!!d.blockNewApps}`,
      `accountabilityMode: ${d.accountabilityMode}`,
      `partnerLinkStatus: ${d.partnerLinkStatus || "none"}`,
      `partnerSyncOnline: ${!!d.partnerSyncOnline}`,
      `supabaseConfigured: ${!!d.supabaseConfigured}`,
      `partnerConfigured: ${!!d.partnerConfigured}`,
      `recoveryCodeSet: ${!!d.recoveryCodeSet}`,
      `pendingRequestCount: ${d.pendingRequestCount || 0}`
    ].join("\n");
  }

  document.getElementById("openDiagBtn").addEventListener("click", runDiagnosticsModal);
  document.getElementById("diagRefreshBtn").addEventListener("click", runDiagnosticsModal);
  document.getElementById("diagCloseBtn").addEventListener("click", () => diagModal.classList.add("hidden"));
  document.getElementById("diagCopyBtn").addEventListener("click", async () => {
    if (!lastDiagReportText) return;
    await nativeSend("copy_text", { text: lastDiagReportText });
    toast("تم نسخ تقرير التشخيص الآمن (بدون أي بيانات شخصية) ✓", "ok");
  });

  // --- First-Time Onboarding Wizard ---
  const onbBackdrop = document.getElementById("onboardingBackdrop");
  const onbSlides = Array.from(document.querySelectorAll(".onb-slide"));
  const onbDots = Array.from(document.querySelectorAll("#onbDots span"));

  function showOnbSlide(i) {
    state.onbIndex = i;
    onbSlides.forEach((s, idx) => s.classList.toggle("active", idx === i));
    onbDots.forEach((d, idx) => d.classList.toggle("active", idx === i));
    document.getElementById("onbNextBtn").textContent = (i === onbSlides.length - 1) ? "ابدأ الآن" : "التالي";
  }
  function openOnboarding() { showOnbSlide(0); onbBackdrop.classList.remove("hidden"); }
  function closeOnboarding() {
    localStorage.setItem("qayd_onboarded", "1");
    onbBackdrop.classList.add("hidden");
  }
  document.getElementById("guideBtn").addEventListener("click", openOnboarding);
  document.getElementById("onbSkipBtn").addEventListener("click", closeOnboarding);
  document.getElementById("onbNextBtn").addEventListener("click", () => {
    if (state.onbIndex < onbSlides.length - 1) showOnbSlide(state.onbIndex + 1);
    else closeOnboarding();
  });

  const hashTab = (window.location.hash || "").replace("#", "");
  if (["home", "blocks", "focus", "partner"].includes(hashTab)) {
    switchTab(hashTab);
  } else {
    requestAnimationFrame(() => movePillIndicator(nav, navInd, nav.querySelector(".nav-btn.active")));
  }
  if (!hashTab && !localStorage.getItem("qayd_onboarded")) openOnboarding();
  loadAll();
  setInterval(refreshStatusOnly, 5000);
  setInterval(() => {
    if (state.status.unlockedTargetMode && state.status.unlockedTargetModeRemainingSec > 0) {
      state.status.unlockedTargetModeRemainingSec -= 1;
      const subEl = document.getElementById("modeSwitchBannerSub");
      if (state.status.unlockedTargetModeRemainingSec <= 0) {
        state.status.unlockedTargetMode = "";
        state.selectedPartnerMode = normalizePartnerMode(state.cfg.accountability.mode);
        render();
      } else if (subEl) {
        subEl.textContent = `احفظ إعدادات الطريقة الجديدة خلال ${formatCountdown(state.status.unlockedTargetModeRemainingSec)}، بعدها سيُقفل تلقائياً على الطريقة الجديدة.`;
      }
    }
    if (!state.cfg.focusModeForceEnabled) return;
    updateFocusDurationUi();
    const untilEp = parseInt(state.cfg.focusActiveUntilEpoch, 10) || 0;
    if (untilEp > 0 && Math.floor(Date.now() / 1000) >= untilEp) {
      loadAll();
    }
  }, 1000);
})();
