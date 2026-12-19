(function () {
  const BASE = window.location.pathname.replace(/\/index\.html$/, "").replace(/\/+$/, "");
  const PEERS_PER_PAGE = 50;

  let csrfToken = "";
  let lastOverview = null;
  let lastServerEngine = "";
  let lastRenderedNodesSig = "";
  let peersCache = [];
  let lastRenderedPeersSig = "";
  let currentPeerPage = 1;
  let searchDebounce = null;
  let discoveredSubnets = [];
  let activeTab = "dashboard";
  let chartRange = "30m";
  let formsHydrated = false;
  let pollTimer = null;
  let sessionAbort = new AbortController();
  let overviewAbort = null;
  let peersAbort = null;
  let ipsetAbort = null;
  let overviewReqId = 0;
  let ipsetReqId = 0;
  let userRefreshCount = 0;
  let apiKeyHideTimer = null;
  let touchEndTimer = null;
  let currentModalPeer = { id: "", name: "" };
  let chartPoints = [];
  let chartHoverIdx = -1;
  let chartMeta = { padT: 18, plotH: 192 };
  let chartBaseCanvas = null;
  let chartBaseW = 0;
  let chartBaseH = 0;
  let tablePointerInside = false;

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatFaDate(tsSec) {
    if (!tsSec || tsSec <= 0) return "نامحدود";
    const dt = new Date(tsSec * 1000);
    try {
      return dt.toLocaleDateString("fa-IR");
    } catch (_) {
      return dt.toISOString().slice(0, 10);
    }
  }

  function translateReason(r) {
    if (r === "expired") return "منقضی";
    if (r === "quota_exceeded") return "اتمام حجم";
    if (r === "manual") return "قطع دستی";
    return r || "";
  }

  function toast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast" + (isErr ? " err" : "");
    clearTimeout(el._t);
    el._t = setTimeout(() => el.classList.add("hidden"), 4500);
  }

  async function copyText(text) {
    if (!text) return false;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) {}
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.className = "sr-only";
      document.body.appendChild(ta);
      ta.focus({ preventScroll: true });
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand("copy");
      document.body.removeChild(ta);
      return ok;
    } catch (_) {
      return false;
    }
  }

  function downloadBlob(blob, filename) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }

  // Re-entry safe withBusy (prevents double-submit via Enter key in form inputs)
  async function withBusy(btn, busyText, fn) {
    if (!btn) return fn();
    if (btn.disabled) return;
    const orig = btn.textContent;
    btn.disabled = true;
    if (busyText) btn.textContent = busyText;
    try {
      return await fn();
    } finally {
      btn.disabled = false;
      if (busyText && btn.textContent === busyText) {
        btn.textContent = orig;
      }
    }
  }

  function openModal(id) {
    const el = $(id);
    if (!el) return;
    tablePointerInside = false;
    el.classList.remove("hidden");
    document.body.classList.add("modal-open");
  }

  function closeModal(id) {
    const el = $(id);
    if (el) el.classList.add("hidden");
    const anyOpen = Array.from(document.querySelectorAll(".modal")).some((m) => !m.classList.contains("hidden"));
    if (!anyOpen) document.body.classList.remove("modal-open");
  }

  function closeAllModals() {
    document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
    document.body.classList.remove("modal-open");
  }

  async function refreshCSRFTokenWithTimeout() {
    const c = new AbortController();
    const t = setTimeout(() => c.abort(), 5000);
    try {
      const res = await fetch(BASE + "/api/auth-check", { credentials: "same-origin", signal: c.signal });
      return await res.json().catch(() => ({}));
    } catch (_) {
      return {};
    } finally {
      clearTimeout(t);
    }
  }

  async function api(path, opts = {}, isRetry = false) {
    const method = (opts.method || "GET").toUpperCase();
    const timeoutMs = opts.timeoutMs || 15000;
    const extSignal = opts.signal;

    // Capture current sessionAbort.signal by value so showLogin() replacing sessionAbort never triggers false timeout errors!
    const mySessionSignal = (sessionAbort && path !== "/api/login" && path !== "/api/auth-check")
      ? sessionAbort.signal
      : null;

    const controller = new AbortController();
    const onAbort = () => controller.abort();
    if (mySessionSignal) {
      if (mySessionSignal.aborted) throw new DOMException("Aborted", "AbortError");
      mySessionSignal.addEventListener("abort", onAbort, { once: true });
    }
    if (extSignal) {
      if (extSignal.aborted) throw new DOMException("Aborted", "AbortError");
      extSignal.addEventListener("abort", onAbort, { once: true });
    }
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (method !== "GET" && method !== "HEAD" && csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }

    try {
      const res = await fetch(BASE + path, {
        credentials: "same-origin",
        method,
        body: opts.body,
        headers,
        signal: controller.signal,
      });
      if (res.status === 401 && path !== "/api/login") {
        showLogin();
        throw new DOMException("Unauthenticated", "AbortError");
      }
      if (res.status === 403 && !isRetry && method !== "GET" && path !== "/api/login") {
        const chk = await refreshCSRFTokenWithTimeout();
        if (chk && chk.authenticated === false) {
          showLogin();
          throw new DOMException("Unauthenticated", "AbortError");
        }
        if (chk && chk.authenticated && chk.csrf_token) {
          csrfToken = chk.csrf_token;
          return api(path, opts, true);
        }
      }
      if (opts.rawBlob) {
        if (!res.ok) {
          const errData = await res.json().catch(() => ({}));
          throw new Error(errData.error || "خطا در ارتباط با سرور");
        }
        return await res.blob();
      }
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || "خطا در ارتباط با سرور");
      }
      return data;
    } catch (err) {
      if (err && err.name === "AbortError") {
        if ((extSignal && extSignal.aborted) || (mySessionSignal && mySessionSignal.aborted)) {
          throw err;
        }
        throw new Error("پاسخ سرور با تایم‌اوت مواجه شد؛ اتصال شبکه را بررسی کنید");
      }
      throw err;
    } finally {
      clearTimeout(timer);
      if (mySessionSignal) mySessionSignal.removeEventListener("abort", onAbort);
      if (extSignal) extSignal.removeEventListener("abort", onAbort);
    }
  }

  function maskAPIKeyBox() {
    clearTimeout(apiKeyHideTimer);
    const apiBox = $("api-key-box");
    if (apiBox) {
      apiBox.type = "password";
      apiBox.value = "••••••••••••••••";
    }
  }

  function revealAPIKeyBox(key) {
    clearTimeout(apiKeyHideTimer);
    const apiBox = $("api-key-box");
    if (!apiBox) return;
    apiBox.type = "text";
    apiBox.value = key;
    apiKeyHideTimer = setTimeout(maskAPIKeyBox, 20000);
  }

  function showLogin() {
    clearTimeout(pollTimer);
    clearTimeout(touchEndTimer);
    clearTimeout(searchDebounce);
    if (overviewAbort) { overviewAbort.abort(); overviewAbort = null; }
    if (peersAbort) { peersAbort.abort(); peersAbort = null; }
    if (ipsetAbort) { ipsetAbort.abort(); ipsetAbort = null; }
    if (sessionAbort) { sessionAbort.abort(); }
    sessionAbort = new AbortController();

    csrfToken = "";
    formsHydrated = false;
    lastOverview = null;
    lastServerEngine = "";
    lastRenderedNodesSig = "";
    peersCache = [];
    lastRenderedPeersSig = "";
    discoveredSubnets = [];
    currentModalPeer = { id: "", name: "" };
    currentPeerPage = 1;
    chartPoints = [];
    chartHoverIdx = -1;
    chartBaseCanvas = null;
    tablePointerInside = false;
    userRefreshCount = 0;
    activeTab = "dashboard";
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.tab === "dashboard"));
    document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-dashboard"));

    maskAPIKeyBox();
    closeAllModals();

    ["modal-conf", "ipset-csv", "ipset-input", "backup-pass", "tg-token", "tg-chat", "tg-label", "node-token", "dp-iran-ip", "disc-ip", "pass-cur", "pass-new", "peer-search"].forEach((id) => {
      if ($(id)) $(id).value = "";
    });
    ["log-iran-tunnel", "log-iran-panel", "log-node-tunnel", "log-node-agent"].forEach((id) => {
      if ($(id)) $(id).textContent = "—";
    });
    ["modal-qr", "probe-result", "peers-tbody", "ipset-tags", "nodes-list", "iran-sys-list", "node-sys-list", "discover-list", "online-peers-datalist"].forEach((id) => {
      if ($(id)) $(id).innerHTML = "";
    });
    ["probe-result", "node-mismatch-banner", "health-warn-banner", "chart-tooltip", "discover-results"].forEach((id) => {
      if ($(id)) $(id).classList.add("hidden");
    });

    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  function showApp() {
    sessionAbort = new AbortController();
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    refreshAll(true, false);
    schedulePoll();
  }

  function schedulePoll() {
    clearTimeout(pollTimer);
    pollTimer = setTimeout(async () => {
      if (!document.hidden && !$("app-view").classList.contains("hidden") && userRefreshCount === 0) {
        await refreshAll(false, true);
      }
      if (!$("app-view").classList.contains("hidden")) {
        schedulePoll();
      }
    }, 15000);
  }

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !$("app-view").classList.contains("hidden") && userRefreshCount === 0) {
      clearTimeout(pollTimer);
      refreshAll(false, true).finally(() => {
        if (!$("app-view").classList.contains("hidden")) schedulePoll();
      });
    }
  });

  document.querySelectorAll(".modal-x").forEach((b) => {
    b.addEventListener("click", () => closeModal(b.dataset.modal));
  });
  document.querySelectorAll(".modal").forEach((m) => {
    m.addEventListener("click", (e) => {
      if (e.target === m) closeModal(m.id);
    });
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") closeAllModals();
  });

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
      btn.classList.add("active");
      tablePointerInside = false;
      activeTab = btn.dataset.tab;
      $("tab-" + activeTab).classList.add("active");
      if (activeTab === "peers") loadPeers();
      if (activeTab === "ipset") {
        loadIPSet();
        if (!peersCache.length) loadPeers(true);
        else populateOnlinePeersDatalist();
      }
      if (activeTab === "logs") loadLogs();
      if (activeTab === "dashboard" && lastOverview) drawChart(lastOverview, true);
    });
  });

  document.querySelectorAll(".range-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      chartRange = btn.dataset.range;
      chartHoverIdx = -1;
      document.querySelectorAll(".range-btn").forEach((b) => {
        b.classList.toggle("btn-primary", b === btn);
        b.classList.toggle("btn-ghost", b !== btn);
      });
      await refreshAll(false, false);
    });
  });

  window.addEventListener("resize", () => {
    if (activeTab === "dashboard" && lastOverview) {
      drawChart(lastOverview, true);
    }
  });

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await withBusy($("btn-login"), "در حال ورود...", async () => {
      try {
        const res = await api("/api/login", {
          method: "POST",
          body: JSON.stringify({
            username: $("login-user").value.trim(),
            password: $("login-pass").value,
          }),
        });
        csrfToken = res.csrf_token || "";
        $("login-pass").value = "";
        showApp();
      } catch (err) {
        toast(err.message, true);
      }
    });
  });

  $("btn-logout").addEventListener("click", async () => {
    await withBusy($("btn-logout"), "در حال خروج...", async () => {
      await api("/api/logout", { method: "POST", timeoutMs: 3000 }).catch(() => {});
      showLogin();
    });
  });

  async function refreshAll(forceHydrate = false, silent = false) {
    if (silent && userRefreshCount > 0) return;
    if (!silent) userRefreshCount++;
    if (overviewAbort) overviewAbort.abort();
    overviewAbort = new AbortController();
    const myId = ++overviewReqId;
    try {
      const ov = await api(`/api/overview?range=${encodeURIComponent(chartRange)}`, {
        signal: overviewAbort.signal,
      });
      if (myId !== overviewReqId) return;
      lastOverview = ov;
      renderDashboard(ov);
      if (!formsHydrated || forceHydrate) {
        hydrateForms(ov);
        formsHydrated = true;
        lastServerEngine = (ov.tunnel && ov.tunnel.engine) || "";
      } else if (ov.tunnel && ov.tunnel.engine && ov.tunnel.engine !== lastServerEngine) {
        // Only sync #dp-engine when server ACTUALLY switched engines (e.g. Auto-Fallback) — never clobber user selection!
        lastServerEngine = ov.tunnel.engine;
        $("dp-engine").value = ov.tunnel.engine;
        toggleAWGPort();
      }
      if (activeTab === "peers") await loadPeers(true);
      if (activeTab === "ipset") await loadIPSet(true);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (!silent) toast(err.message, true);
    } finally {
      if (!silent && userRefreshCount > 0) userRefreshCount--;
    }
  }

  function stateBadge(st) {
    if (st === "OK") return '<span class="badge badge-ok">سالم و پایدار</span>';
    if (st === "DEGRADED") return '<span class="badge badge-warn">پینگ/لاس بالا</span>';
    if (st === "DOWN") return '<span class="badge badge-err">قطع شده</span>';
    return '<span class="badge badge-muted">آماده استقرار</span>';
  }

  function renderDashboard(ov) {
    const wd = ov.watchdog || {};
    $("st-wd-state").innerHTML = stateBadge(wd.state);
    $("st-engine").textContent = "موتور: " + (ov.tunnel.deployed
      ? `${ov.tunnel.engine} (${ov.tunnel.tun_dev} → ${ov.tunnel.route_dev || ov.tunnel.tun_dev})`
      : "مستقر نشده");

    if (wd.last_checked_at) {
      $("st-ping").textContent = wd.last_rtt >= 9999 ? "TIMEOUT" : wd.last_rtt + " ms";
      $("st-loss").textContent = `Packet Loss: ${wd.last_loss}%`;
    } else {
      $("st-ping").textContent = "—";
      $("st-loss").textContent = "در انتظار تست اول";
    }

    $("st-node").innerHTML = ov.node.enabled
      ? (ov.node_online ? '<span class="badge badge-ok">متصل (TLS 1.3)</span>' : '<span class="badge badge-err">عدم پاسخ</span>')
      : '<span class="badge badge-muted">جفت نشده</span>';
    $("st-node-ip").textContent = ov.node.enabled ? `${ov.node.name} (${ov.node.ip}:${ov.node.port})` : "—";

    // System health alerts (Clock Skew > 30s or Disk >= 85%)
    const warnings = [];
    const irSys = ov.iran_system || {};
    const nh = ov.node_health || {};
    const ns = nh.system || {};
    if (ov.node_online && nh.server_time && ov.server_now) {
      const skew = Math.abs(Number(ov.server_now) - Number(nh.server_time));
      if (skew > 30) {
        warnings.push(`اختلاف ساعت بین سرور ایران و خارج (${skew} ثانیه) شناسایی شد؛ همگام‌سازی NTP را بررسی کنید.`);
      }
    }
    if (Number(irSys.disk_pct || 0) >= 85) {
      warnings.push(`فضای دیسک سرور ایران ${irSys.disk_pct}% پر شده است.`);
    }
    if (ov.node_online && Number(ns.disk_pct || 0) >= 85) {
      warnings.push(`فضای دیسک نود خارج ${ns.disk_pct}% پر شده است.`);
    }
    const warnBanner = $("health-warn-banner");
    if (warnings.length) {
      warnBanner.textContent = "⚠️ " + warnings.join(" | ");
      warnBanner.classList.remove("hidden");
    } else {
      warnBanner.classList.add("hidden");
    }

    const banner = $("node-mismatch-banner");
    const hasMismatch = ov.tunnel.deployed && ov.deployed_node_id && ov.active_node_id && (ov.deployed_node_id !== ov.active_node_id);
    if (hasMismatch) {
      const selNode = (ov.nodes || []).find((n) => n.id === ov.active_node_id);
      const depNode = (ov.nodes || []).find((n) => n.id === ov.deployed_node_id);
      $("mismatch-selected").textContent = selNode ? `${selNode.name} (${selNode.ip})` : ov.active_node_id;
      $("mismatch-deployed").textContent = depNode ? `${depNode.name} (${depNode.ip})` : ov.deployed_node_id;
      banner.classList.remove("hidden");
    } else {
      banner.classList.add("hidden");
    }

    $("st-peers").textContent = `${ov.online_peers} / ${ov.total_peers}`;
    $("st-blocked").textContent = `قفل گیم: ${ov.split_lock ? "فعال" : "خاموش"} | بلاک‌شده: ${ov.blocked_packets}`;

    $("iran-sys-list").innerHTML = `
      <li><span>آی‌پی عمومی / محلی WAN</span><strong class="ltr">${esc(ov.tunnel.iran_ip || "—")} / ${esc(ov.tunnel.iran_wan_ip || "—")}</strong></li>
      <li><span>سرویس تانل</span><strong class="ltr">${esc(ov.tunnel_service)}</strong></li>
      <li><span>سرویس وایرگارد (wg0)</span><strong class="ltr">${esc(ov.wg_service)}</strong></li>
      <li><span>ماژول AmneziaWG</span><strong>${ov.awg_ready ? "نصب و آماده" : "نصب نشده"}</strong></li>
      <li><span>صف‌بندی کرنل (Qdisc)</span><strong class="ltr">${esc(irSys.qdisc || "—")}</strong></li>
      <li><span>Load / RAM / Disk</span><strong class="ltr">${esc(irSys.load || "—")} | ${esc(irSys.mem_pct ?? 0)}% | ${esc(irSys.disk_pct ?? 0)}%</strong></li>
    `;

    $("node-sys-list").innerHTML = ov.node_online ? `
      <li><span>آی‌پی عمومی / محلی WAN</span><strong class="ltr">${esc(nh.public_ip || "—")} / ${esc(nh.wan_local_ip || "—")}</strong></li>
      <li><span>نسخه ایجنت / WAN</span><strong class="ltr">${esc(nh.version || "—")} (${esc(nh.wan_if || "—")})</strong></li>
      <li><span>سرویس تانل خارج</span><strong class="ltr">${esc(nh.service || "—")}</strong></li>
      <li><span>WaterWall / AmneziaWG</span><strong>${nh.waterwall_ready === false ? "WW ندارد" : "WW آماده"} | ${nh.awg_ready ? "AWG آماده" : "AWG ندارد"}</strong></li>
      <li><span>صف‌بندی کرنل</span><strong class="ltr">${esc(ns.qdisc || "—")}</strong></li>
      <li><span>Load / RAM / Disk</span><strong class="ltr">${esc(ns.load || "—")} | ${esc(ns.mem_pct ?? 0)}% | ${esc(ns.disk_pct ?? 0)}%</strong></li>
    ` : `<li class="muted">نود خارج متصل نیست یا هنوز جفت‌سازی نشده است.</li>`;

    renderNodesList(ov.nodes || [], ov.active_node_id, ov.deployed_node_id);
    $("tg-token-hint").textContent = ov.tg_token_set ? "ذخیره شده (برای تغییر وارد کنید)" : "تنظیم نشده";

    if (activeTab === "dashboard") {
      drawChart(ov, true);
    }
  }

  function hydrateForms(ov) {
    const t = ov.tunnel || {};
    $("dp-iran-ip").value = t.iran_ip ?? "";
    $("dp-engine").value = t.engine || "waterwall-ping";
    $("dp-tun-mtu").value = t.tun_mtu ?? 1380;
    $("dp-wg-port").value = t.wg_port ?? 51820;
    $("dp-wg-mtu").value = t.wg_mtu ?? 1280;
    $("dp-awg-port").value = (t.awg && t.awg.port) ? t.awg.port : 41523;
    toggleAWGPort();

    const wdc = ov.watchdog_config || {};
    $("wd-enabled").checked = !!wdc.enabled;
    $("wd-fallback").checked = !!wdc.auto_fallback;
    $("wd-interval").value = wdc.interval_sec ?? 15;
    $("wd-loss-warn").value = wdc.loss_warn_pct ?? 10;
    $("wd-loss-crit").value = wdc.loss_crit_pct ?? 80;
    $("wd-rtt-warn").value = wdc.rtt_warn_ms ?? 150;
    $("wd-fails").value = wdc.fail_threshold ?? 3;
    $("wd-cooldown").value = wdc.restart_cooldown ?? 120;
    $("tg-enabled").checked = !!wdc.tg_enabled;
    $("tg-via-node").checked = !!wdc.tg_via_node;
    $("tg-label").value = wdc.server_label ?? "";
    $("tg-token").value = "";
    $("tg-clear-token").checked = false;
    $("tg-chat").value = wdc.tg_chat_id ?? "";
    $("tg-base").value = wdc.tg_api_base || "https://api.telegram.org";
  }

  function renderNodesList(nodes, activeId, deployedId) {
    const sig = JSON.stringify({ activeId, deployedId, nodes: nodes.map((n) => [n.id, n.name, n.ip, n.port, n.wan_if]) });
    if (sig === lastRenderedNodesSig) return;
    lastRenderedNodesSig = sig;

    const el = $("nodes-list");
    if (!nodes.length) {
      el.innerHTML = '<div class="muted small">هنوز هیچ نود خارجی جفت‌سازی نشده است.</div>';
      return;
    }
    el.innerHTML = nodes.map((n) => {
      const isAct = n.id === activeId;
      const isDep = deployedId && n.id === deployedId;
      return `
        <div class="node-card ${isAct ? "active" : ""}">
          <div class="node-card-head">
            <strong>${esc(n.name)}</strong>
            <div class="node-badges">
              ${isDep ? '<span class="badge badge-ok">تانل زنده</span>' : ""}
              ${isAct ? '<span class="badge badge-cyan">انتخاب‌شده</span>' : '<span class="badge badge-muted">ذخیره</span>'}
            </div>
          </div>
          <div class="ltr muted node-meta">${esc(n.ip)}:${esc(n.port)} (${esc(n.wan_if || "eth0")})</div>
          <div class="row-btns node-actions">
            ${isAct ? "" : `<button type="button" class="btn btn-sm btn-primary" data-node-select="${esc(n.id)}">انتخاب</button>`}
            <button type="button" class="btn btn-sm btn-ghost" data-node-rotate="${esc(n.id)}" data-node-name="${esc(n.name)}">چرخش کلید</button>
            ${isDep ? "" : `<button type="button" class="btn btn-sm btn-danger" data-node-del="${esc(n.id)}" data-node-name="${esc(n.name)}">حذف</button>`}
          </div>
        </div>
      `;
    }).join("");
  }

  $("nodes-list").addEventListener("click", async (e) => {
    const sel = e.target.closest("[data-node-select]");
    if (sel) {
      await withBusy(sel, "...", async () => {
        try {
          await api("/api/node/select", { method: "POST", body: JSON.stringify({ id: sel.dataset.nodeSelect }) });
          $("probe-result").classList.add("hidden");
          $("probe-result").innerHTML = "";
          toast("نود انتخاب‌شده تغییر کرد. برای انتقال تانل، دکمه استقرار را بزنید.");
          await refreshAll(false, false);
        } catch (err) { toast(err.message, true); }
      });
      return;
    }
    const rot = e.target.closest("[data-node-rotate]");
    if (rot) {
      if (!confirm(`کلید امنیتی نود ${rot.dataset.nodeName} به‌صورت زنده و بدون قطعی چرخانده شود؟`)) return;
      await withBusy(rot, "...", async () => {
        try {
          await api("/api/node/rotate-secret", { method: "POST", body: JSON.stringify({ id: rot.dataset.nodeRotate }) });
          toast("کلید نود روی هر دو سرور با موفقیت چرخانده شد.");
        } catch (err) { toast(err.message, true); }
      });
      return;
    }
    const del = e.target.closest("[data-node-del]");
    if (del) {
      if (!confirm(`نود ${del.dataset.nodeName} حذف شود؟`)) return;
      await withBusy(del, "...", async () => {
        try {
          await api("/api/node/delete", { method: "POST", body: JSON.stringify({ id: del.dataset.nodeDel }) });
          toast("نود حذف شد.");
          await refreshAll(false, false);
        } catch (err) { toast(err.message, true); }
      });
    }
  });

  function formatChartAxisLabel(tsSec, crossDay) {
    const dt = new Date(tsSec * 1000);
    const hm = dt.toTimeString().slice(0, 5);
    if (!crossDay) return hm;
    const m = String(dt.getMonth() + 1).padStart(2, "0");
    const d = String(dt.getDate()).padStart(2, "0");
    return `${m}/${d} ${hm}`;
  }

  function showTooltipForIndex(idx) {
    const tip = $("chart-tooltip");
    if (idx < 0 || idx >= chartPoints.length) {
      tip.classList.add("hidden");
      return;
    }
    const best = chartPoints[idx];
    const dt = new Date(best.ts * 1000);
    const tStr = `${String(dt.getMonth() + 1).padStart(2, "0")}/${String(dt.getDate()).padStart(2, "0")} ${dt.toTimeString().slice(0, 8)}`;
    const rttStr = best.rtt >= 5000 ? "TIMEOUT" : (best.maxRtt > best.rtt ? `${best.rtt}ms (max ${best.maxRtt}ms)` : `${best.rtt}ms`);
    tip.textContent = `${tStr}  |  Ping: ${rttStr}  |  Loss: ${best.loss}%`;
    tip.classList.remove("hidden");
  }

  function drawChart(ov, rebuildBase = true) {
    const canvas = $("metrics-canvas");
    if (!canvas) return;
    const width = canvas.clientWidth;
    if (!width || width <= 0) return; // Don't render distorted 700px canvas while hidden
    const dpr = window.devicePixelRatio || 1;
    const height = 240;

    if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      rebuildBase = true;
    }

    if (rebuildBase || !chartBaseCanvas || chartBaseW !== canvas.width || chartBaseH !== canvas.height) {
      chartBaseCanvas = document.createElement("canvas");
      chartBaseCanvas.width = canvas.width;
      chartBaseCanvas.height = canvas.height;
      chartBaseW = canvas.width;
      chartBaseH = canvas.height;
      const bctx = chartBaseCanvas.getContext("2d");
      bctx.scale(dpr, dpr);
      renderChartBase(bctx, width, height, (ov && ov.metrics) || []);
      if (chartHoverIdx >= chartPoints.length) {
        chartHoverIdx = chartPoints.length - 1;
      }
      if (chartHoverIdx >= 0) showTooltipForIndex(chartHoverIdx);
    }

    const ctx = canvas.getContext("2d");
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.drawImage(chartBaseCanvas, 0, 0);

    if (chartHoverIdx >= 0 && chartHoverIdx < chartPoints.length) {
      ctx.scale(dpr, dpr);
      const hp = chartPoints[chartHoverIdx];
      ctx.save();
      ctx.strokeStyle = "rgba(148, 163, 184, 0.55)";
      ctx.setLineDash([4, 4]);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(hp.x, chartMeta.padT);
      ctx.lineTo(hp.x, chartMeta.padT + chartMeta.plotH);
      ctx.stroke();
      ctx.restore();

      if (hp.rtt < 5000) {
        ctx.fillStyle = "#f1f5f9";
        ctx.beginPath();
        ctx.arc(hp.x, hp.y, 4, 0, Math.PI * 2);
        ctx.fill();
      }
    }
  }

  function renderChartBase(ctx, width, height, rawMetrics) {
    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = "#0b1120";
    ctx.fillRect(0, 0, width, height);
    chartPoints = [];

    let pts = rawMetrics
      .map((m) => ({ ts: m.ts, loss: m.loss, rtt: m.rtt, maxRtt: m.max_rtt || m.rtt }))
      .sort((a, b) => a.ts - b.ts);

    if (pts.length > 240) {
      const bucket = Math.ceil(pts.length / 240);
      const sampled = [];
      for (let i = 0; i < pts.length; i += bucket) {
        const slice = pts.slice(i, i + bucket);
        const maxLoss = Math.max(...slice.map((s) => s.loss));
        const validRtts = slice.filter((s) => s.rtt < 5000);
        const avgRtt = validRtts.length ? Math.round(validRtts.reduce((a, b) => a + b.rtt, 0) / validRtts.length) : 9999;
        const maxRtt = validRtts.length ? Math.max(...validRtts.map((s) => s.maxRtt)) : 9999;
        sampled.push({ ts: slice[slice.length - 1].ts, loss: maxLoss, rtt: avgRtt, maxRtt });
      }
      pts = sampled;
    }

    if (pts.length < 2) {
      $("chart-tooltip").classList.add("hidden");
      chartHoverIdx = -1;
      ctx.fillStyle = "#64748b";
      ctx.font = "13px Tahoma, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("پس از استقرار تانل، نمودار زمانی پینگ و پکت‌لاس اینجا رسم می‌شود.", width / 2, height / 2);
      return;
    }

    let maxRTT = 100;
    pts.forEach((p) => { if (p.rtt < 5000 && p.rtt > maxRTT) maxRTT = p.rtt; });
    maxRTT = Math.ceil(maxRTT / 25) * 25;

    ctx.font = "11px monospace";
    const padL = Math.max(46, Math.ceil(ctx.measureText(maxRTT + "ms").width) + 12);
    const padR = 16, padT = 18, padB = 30;
    const plotW = width - padL - padR;
    const plotH = height - padT - padB;
    chartMeta = { padT, plotH };

    const minTs = pts[0].ts;
    const maxTs = Math.max(pts[pts.length - 1].ts, minTs + 1);
    const spanTs = maxTs - minTs;
    const crossDay = new Date(minTs * 1000).toDateString() !== new Date(maxTs * 1000).toDateString();
    const xForTs = (ts) => padL + ((ts - minTs) / spanTs) * plotW;

    ctx.strokeStyle = "#1e293b";
    ctx.lineWidth = 1;
    ctx.fillStyle = "#64748b";
    ctx.textAlign = "right";
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH * i) / 4;
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(width - padR, y);
      ctx.stroke();
      const val = Math.round(maxRTT - (maxRTT * i) / 4);
      ctx.fillText(val + "ms", padL - 6, y + 4);
    }

    const ticks = width < 480 ? 2 : 4;
    for (let i = 0; i <= ticks; i++) {
      const ts = minTs + Math.round((spanTs * i) / ticks);
      const x = padL + (plotW * i) / ticks;
      ctx.textAlign = i === 0 ? "left" : (i === ticks ? "right" : "center");
      ctx.fillText(formatChartAxisLabel(ts, crossDay), x, height - 8);
    }

    const barW = Math.max(3, Math.min(8, plotW / Math.max(pts.length, 20)));
    pts.forEach((p) => {
      const x = xForTs(p.ts);
      const y = p.rtt >= 5000 ? padT : padT + plotH - (p.rtt / maxRTT) * plotH;
      chartPoints.push({ x, y, ts: p.ts, rtt: p.rtt, maxRtt: p.maxRtt, loss: p.loss });
      if (p.loss > 0) {
        const barH = (Math.min(p.loss, 100) / 100) * plotH;
        const bx = Math.max(padL, Math.min(width - padR - barW, x - barW / 2));
        ctx.fillStyle = "rgba(239, 68, 68, 0.45)";
        ctx.fillRect(bx, padT + plotH - barH, barW, barH);
      }
    });

    const gapLimit = Math.max(120, (spanTs / pts.length) * 5);
    ctx.beginPath();
    ctx.strokeStyle = "#06b6d4";
    ctx.lineWidth = 2;
    let penDown = false;
    let prevTs = 0;
    const isolatedDots = [];

    pts.forEach((p, idx) => {
      if (p.rtt >= 5000) {
        penDown = false;
        return;
      }
      const x = xForTs(p.ts);
      const y = padT + plotH - (p.rtt / maxRTT) * plotH;
      const next = pts[idx + 1];
      const nextConnected = next && next.rtt < 5000 && (next.ts - p.ts) <= gapLimit;

      if (!penDown || (p.ts - prevTs) > gapLimit) {
        ctx.moveTo(x, y);
        penDown = true;
        if (!nextConnected) isolatedDots.push({ x, y });
      } else {
        ctx.lineTo(x, y);
      }
      prevTs = p.ts;
    });
    ctx.stroke();

    if (isolatedDots.length) {
      ctx.fillStyle = "#06b6d4";
      isolatedDots.forEach((d) => {
        ctx.beginPath();
        ctx.arc(d.x, d.y, 3, 0, Math.PI * 2);
        ctx.fill();
      });
    }
  }

  function updateChartHover(clientX) {
    clearTimeout(touchEndTimer);
    if (!chartPoints.length) { $("chart-tooltip").classList.add("hidden"); return; }
    const rect = $("metrics-canvas").getBoundingClientRect();
    const mx = clientX - rect.left;
    let bestIdx = 0;
    let bestDist = Math.abs(mx - chartPoints[0].x);
    for (let i = 1; i < chartPoints.length; i++) {
      const d = Math.abs(mx - chartPoints[i].x);
      if (d < bestDist) { bestDist = d; bestIdx = i; }
    }
    if (bestIdx !== chartHoverIdx) {
      chartHoverIdx = bestIdx;
      if (lastOverview) drawChart(lastOverview, false);
    }
    showTooltipForIndex(bestIdx);
  }

  function clearChartHover() {
    clearTimeout(touchEndTimer);
    $("chart-tooltip").classList.add("hidden");
    if (chartHoverIdx !== -1) {
      chartHoverIdx = -1;
      if (lastOverview) drawChart(lastOverview, false);
    }
  }

  $("metrics-canvas").addEventListener("mousemove", (e) => updateChartHover(e.clientX));
  $("metrics-canvas").addEventListener("mouseleave", clearChartHover);
  $("metrics-canvas").addEventListener("touchstart", (e) => {
    if (e.touches && e.touches[0]) updateChartHover(e.touches[0].clientX);
  }, { passive: true });
  $("metrics-canvas").addEventListener("touchmove", (e) => {
    if (e.touches && e.touches[0]) updateChartHover(e.touches[0].clientX);
  }, { passive: true });
  $("metrics-canvas").addEventListener("touchend", () => {
    clearTimeout(touchEndTimer);
    touchEndTimer = setTimeout(clearChartHover, 2000);
  }, { passive: true });

  $("btn-refresh").addEventListener("click", () => withBusy($("btn-refresh"), "...", () => refreshAll(false, false)));
  $("btn-restart-tunnel").addEventListener("click", async () => {
    if (!confirm("تانل در هر دو سرور ایران و خارج ریستارت شود؟ (اتصال پلیرها چند ثانیه قطع می‌شود)")) return;
    await withBusy($("btn-restart-tunnel"), "در حال ریستارت...", async () => {
      try {
        await api("/api/tunnel/restart", { method: "POST", timeoutMs: 80000 });
        toast("تانل در هر دو سرور ریستارت شد.");
        await refreshAll(false, false);
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-stop-tunnel").addEventListener("click", async () => {
    if (!confirm("تانل در هر دو سرور ایران و خارج متوقف و پاکسازی شود؟")) return;
    await withBusy($("btn-stop-tunnel"), "در حال توقف...", async () => {
      try {
        const res = await api("/api/tunnel/stop", { method: "POST", timeoutMs: 45000 });
        toast(res.warning ? res.warning : "تانل در هر دو سرور متوقف شد.", !!res.warning);
        await refreshAll(true, false);
      } catch (err) { toast(err.message, true); }
    });
  });

  function toggleAWGPort() {
    $("awg-port-wrap").classList.toggle("hidden", $("dp-engine").value !== "amneziawg");
  }
  $("dp-engine").addEventListener("change", toggleAWGPort);

  $("pair-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await withBusy($("btn-pair"), "در حال اتصال TLS 1.3...", async () => {
      try {
        await api("/api/node/pair", {
          method: "POST",
          body: JSON.stringify({
            name: $("node-name").value.trim(),
            token: $("node-token").value.trim(),
          }),
        });
        $("node-token").value = "";
        toast("نود خارج با موفقیت اضافه و احراز هویت شد!");
        await refreshAll(false, false);
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-probe").addEventListener("click", async () => {
    await withBusy($("btn-probe"), "در حال تست دوطرفه...", async () => {
      try {
        const res = await api("/api/node/probe", {
          method: "POST",
          timeoutMs: 75000,
          body: JSON.stringify({ iran_ip: $("dp-iran-ip").value.trim() }),
        });
        if (res.recommended_mtu) {
          $("dp-tun-mtu").value = res.recommended_mtu;
          const maxSafeWG = Math.max(1200, res.recommended_mtu - 80);
          if (Number($("dp-wg-mtu").value) > maxSafeWG) {
            $("dp-wg-mtu").value = maxSafeWG;
          }
        }
        const n2i = (res.node_to_iran && res.node_to_iran.ping) || null;
        const tp = res.tunnel_ping || null;
        const box = $("probe-result");
        box.classList.remove("hidden");
        box.innerHTML = `
          <strong>نتیجه تست دوطرفه لینک:</strong><br>
          ${res.waterwall_active && tp
            ? `داخل تانل رمزنگاری‌شده (زنده): پینگ <code>${esc(tp.avg_rtt_ms)}ms</code> | پکت‌لاس <code>${esc(tp.loss_pct)}%</code><br>
               <span class="text-warn">توجه: به دلیل فعال بودن WaterWall PingServer روی ترکیه، پینگ خام ایران ← خارج ممکن است مسدود نشان داده شود.</span><br>`
            : ""}
          ایران ← خارج (خام): پینگ <code>${esc(res.iran_to_node.avg_rtt_ms)}ms</code> | پکت‌لاس <code>${esc(res.iran_to_node.loss_pct)}%</code><br>
          خارج ← ایران (خام): ${n2i
            ? `پینگ <code>${esc(n2i.avg_rtt_ms)}ms</code> | پکت‌لاس <code>${esc(n2i.loss_pct)}%</code>`
            : `<span class="text-err">${esc(res.node_error || "ناموفق")}</span>`}<br>
          سقف Path MTU: <code>${esc(res.path_mtu || "نامشخص")}</code> ← MTU پیشنهادی در فرم ست شد: <code>${esc(res.recommended_mtu)}</code>
        `;
      } catch (err) { toast(err.message, true); }
    });
  });

  $("deploy-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tunMtu = Number($("dp-tun-mtu").value);
    const wgMtu = Number($("dp-wg-mtu").value);
    if (tunMtu < wgMtu + 80) {
      toast(`MTU تانل (${tunMtu}) باید حداقل ۸۰ بایت بزرگ‌تر از MTU پلیرها (${wgMtu}) باشد.`, true);
      return;
    }
    const awgPort = Number($("dp-awg-port").value) || 41523;
    await withBusy($("btn-deploy"), "در حال استقرار همزمان دو سرور...", async () => {
      try {
        const res = await api("/api/tunnel/deploy", {
          method: "POST",
          timeoutMs: 185000,
          body: JSON.stringify({
            engine: $("dp-engine").value,
            iran_ip: $("dp-iran-ip").value.trim(),
            tun_mtu: tunMtu,
            wg_port: Number($("dp-wg-port").value),
            wg_mtu: wgMtu,
            awg_port: awgPort,
          }),
        });
        const vp = res.verify_ping || {};
        toast(res.warning
          ? res.warning
          : `تانل ${res.engine} (${res.route_dev}) مستقر شد! پینگ تست: ${vp.avg_rtt_ms}ms (Loss: ${vp.loss_pct}%)`);
        await refreshAll(true, false);
      } catch (err) { toast(err.message, true); }
    });
  });

  function syncSplitIPv6(useGameEl, allowedEl, blockV6El) {
    const val = allowedEl.value.trim();
    const isSplit = useGameEl.checked || (val !== "" && val !== "0.0.0.0/0");
    allowedEl.disabled = useGameEl.checked;
    blockV6El.disabled = isSplit;
    if (isSplit) blockV6El.checked = false;
  }
  $("peer-use-game").addEventListener("change", () => syncSplitIPv6($("peer-use-game"), $("peer-allowed"), $("peer-block-v6")));
  $("peer-allowed").addEventListener("input", () => syncSplitIPv6($("peer-use-game"), $("peer-allowed"), $("peer-block-v6")));
  $("ep-use-game").addEventListener("change", () => syncSplitIPv6($("ep-use-game"), $("ep-allowed"), $("ep-block-v6")));
  $("ep-allowed").addEventListener("input", () => syncSplitIPv6($("ep-use-game"), $("ep-allowed"), $("ep-block-v6")));
  $("ep-clear-expiry").addEventListener("change", () => {
    $("ep-extend").disabled = $("ep-clear-expiry").checked;
    if ($("ep-clear-expiry").checked) $("ep-extend").value = "";
  });

  function populateOnlinePeersDatalist() {
    const dl = $("online-peers-datalist");
    if (!dl) return;
    const online = peersCache.filter((p) => p.enabled && p.online);
    const list = online.length ? online : peersCache.filter((p) => p.enabled).slice(0, 20);
    dl.innerHTML = list.map((p) => `<option value="${esc(p.ip)}">${esc(p.name)} (${p.online ? "آنلاین" : "آفلاین"})</option>`).join("");
  }

  // Only pause auto-poll DOM rebuild on REAL mouse hover (never gets stuck on touchscreens!)
  $("peers-tbody").addEventListener("pointerenter", (e) => {
    if (e.pointerType === "mouse") tablePointerInside = true;
  });
  $("peers-tbody").addEventListener("pointerleave", (e) => {
    if (e.pointerType === "mouse") tablePointerInside = false;
  });
  window.addEventListener("blur", () => { tablePointerInside = false; });

  function renderPeersTable(force = false) {
    if (!force && (tablePointerInside || document.body.classList.contains("modal-open"))) return;

    const tbody = $("peers-tbody");
    const q = ($("peer-search").value || "").trim().toLowerCase();
    const flt = $("peer-filter").value;
    const sortBy = $("peer-sort").value;

    const filtered = peersCache.filter((p) => {
      if (q && !p.name.toLowerCase().includes(q) && !p.ip.includes(q)) return false;
      if (flt === "online" && !(p.enabled && p.online)) return false;
      if (flt === "offline" && !(p.enabled && !p.online)) return false;
      if (flt === "disabled" && p.enabled) return false;
      return true;
    });

    filtered.sort((a, b) => {
      if (sortBy === "online") {
        const sa = a.enabled ? (a.online ? 2 : 1) : 0;
        const sb = b.enabled ? (b.online ? 2 : 1) : 0;
        if (sa !== sb) return sb - sa;
        return a.name.localeCompare(b.name);
      }
      if (sortBy === "usage") return (Number(b.used_gb) || 0) - (Number(a.used_gb) || 0);
      if (sortBy === "expiry") {
        const ea = a.expires_at > 0 ? a.expires_at : Number.MAX_SAFE_INTEGER;
        const eb = b.expires_at > 0 ? b.expires_at : Number.MAX_SAFE_INTEGER;
        return ea - eb;
      }
      return a.name.localeCompare(b.name);
    });

    const totalPages = Math.max(1, Math.ceil(filtered.length / PEERS_PER_PAGE));
    if (currentPeerPage > totalPages) currentPeerPage = totalPages;
    if (currentPeerPage < 1) currentPeerPage = 1;

    const startIdx = (currentPeerPage - 1) * PEERS_PER_PAGE;
    const pageItems = filtered.slice(startIdx, startIdx + PEERS_PER_PAGE);

    $("peer-match-count").textContent = `نمایش ${pageItems.length} از ${filtered.length} (کل: ${peersCache.length})`;

    const pager = $("peers-pager");
    if (totalPages > 1) {
      pager.classList.remove("hidden");
      $("page-info").textContent = `صفحه ${currentPeerPage} از ${totalPages}`;
      $("btn-page-prev").disabled = currentPeerPage <= 1;
      $("btn-page-next").disabled = currentPeerPage >= totalPages;
    } else {
      pager.classList.add("hidden");
    }

    const sig = JSON.stringify({
      page: currentPeerPage,
      sortBy,
      items: pageItems.map((p) => [p.id, p.enabled, p.online, p.disabled_reason, Number(p.used_gb || 0).toFixed(2), p.limit_gb, p.expires_at]),
    });
    if (!force && sig === lastRenderedPeersSig) return;
    lastRenderedPeersSig = sig;

    if (!pageItems.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">پلیری با این فیلتر یافت نشد.</td></tr>';
      return;
    }
    tbody.innerHTML = pageItems.map((p) => {
      const reasonFa = translateReason(p.disabled_reason);
      const status = !p.enabled
        ? `<span class="badge badge-err">غیرفعال ${reasonFa ? "(" + esc(reasonFa) + ")" : ""}</span>`
        : (p.online ? '<span class="badge badge-ok">آنلاین</span>' : '<span class="badge badge-muted">آفلاین</span>');
      const limit = p.limit_gb > 0 ? `${esc(p.limit_gb)} GB` : "∞";
      const usedStr = Number(p.used_gb || 0).toFixed(2);
      const exp = formatFaDate(p.expires_at);
      return `
        <tr>
          <td><strong class="ltr">${esc(p.name)}</strong></td>
          <td class="ltr">${esc(p.ip)}</td>
          <td>${status}</td>
          <td class="ltr">${usedStr} GB / ${limit}</td>
          <td>${esc(exp)}</td>
          <td>
            <button type="button" class="btn btn-ghost btn-sm" data-peer-qr="${esc(p.id)}">QR / کانفیگ</button>
            <button type="button" class="btn btn-primary btn-sm" data-peer-edit="${esc(p.id)}">تمدید/ویرایش</button>
            <button type="button" class="btn btn-warn btn-sm" data-peer-toggle="${esc(p.id)}">${p.enabled ? "قطع" : "وصل"}</button>
            <button type="button" class="btn btn-danger btn-sm" data-peer-del="${esc(p.id)}" data-peer-name="${esc(p.name)}">حذف</button>
          </td>
        </tr>
      `;
    }).join("");
  }

  $("peer-search").addEventListener("input", () => {
    clearTimeout(searchDebounce);
    searchDebounce = setTimeout(() => {
      currentPeerPage = 1;
      renderPeersTable(true);
    }, 200);
  });
  $("peer-filter").addEventListener("change", () => { currentPeerPage = 1; renderPeersTable(true); });
  $("peer-sort").addEventListener("change", () => { currentPeerPage = 1; renderPeersTable(true); });
  $("btn-page-prev").addEventListener("click", () => {
    if (currentPeerPage > 1) { currentPeerPage--; renderPeersTable(true); }
  });
  $("btn-page-next").addEventListener("click", () => {
    currentPeerPage++;
    renderPeersTable(true);
  });

  async function loadPeers(silent = false) {
    if (peersAbort) peersAbort.abort();
    peersAbort = new AbortController();
    try {
      const data = await api("/api/peers", { signal: peersAbort.signal });
      peersCache = data.peers || [];
      renderPeersTable(!silent);
      populateOnlinePeersDatalist();
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (!silent) toast(err.message, true);
    }
  }

  $("peers-tbody").addEventListener("click", async (e) => {
    const qrBtn = e.target.closest("[data-peer-qr]");
    if (qrBtn) {
      await withBusy(qrBtn, "...", () => openPeerQR(qrBtn.dataset.peerQr));
      return;
    }

    const editBtn = e.target.closest("[data-peer-edit]");
    if (editBtn) { openEditPeerModal(editBtn.dataset.peerEdit); return; }

    const togBtn = e.target.closest("[data-peer-toggle]");
    if (togBtn) {
      await withBusy(togBtn, "...", async () => {
        try {
          await api("/api/peers/toggle", { method: "POST", body: JSON.stringify({ id: togBtn.dataset.peerToggle }) });
          await loadPeers(false);
        } catch (err) { toast(err.message, true); }
      });
      return;
    }

    const delBtn = e.target.closest("[data-peer-del]");
    if (delBtn) {
      if (!confirm(`اکانت ${delBtn.dataset.peerName} حذف شود؟`)) return;
      await withBusy(delBtn, "...", async () => {
        try {
          await api("/api/peers/delete", { method: "POST", body: JSON.stringify({ id: delBtn.dataset.peerDel }) });
          toast("اکانت حذف شد.");
          await loadPeers(false);
        } catch (err) { toast(err.message, true); }
      });
    }
  });

  $("peer-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const limitRaw = $("peer-limit").value.trim();
    const daysRaw = $("peer-days").value.trim();
    await withBusy($("btn-add-peer"), "در حال ساخت...", async () => {
      try {
        const res = await api("/api/peers", {
          method: "POST",
          body: JSON.stringify({
            name: $("peer-name").value.trim(),
            limit_gb: limitRaw === "" ? 0 : Number(limitRaw),
            expire_days: daysRaw === "" ? 0 : Number(daysRaw),
            allowed_ips: $("peer-allowed").value.trim(),
            use_game_subnets: $("peer-use-game").checked,
            block_ipv6: $("peer-block-v6").checked,
          }),
        });
        $("peer-name").value = "";
        $("peer-allowed").value = "";
        $("peer-use-game").checked = false;
        $("peer-block-v6").checked = false;
        syncSplitIPv6($("peer-use-game"), $("peer-allowed"), $("peer-block-v6"));
        toast(`اکانت ${res.peer.name} بدون قطعی اضافه شد.`);
        await loadPeers(false);
        await openPeerQR(res.peer.id);
      } catch (err) { toast(err.message, true); }
    });
  });

  async function openPeerQR(id) {
    try {
      const res = await api(`/api/peers/qr?id=${encodeURIComponent(id)}`);
      currentModalPeer = { id, name: res.name };
      $("modal-title").textContent = "کانفیگ پلیر: " + res.name;
      $("modal-disabled-warn").classList.toggle("hidden", res.enabled !== false);
      const qrBox = $("modal-qr");
      qrBox.innerHTML = "";
      if (res.svg) {
        const img = document.createElement("img");
        img.alt = "WireGuard QR";
        img.onerror = () => {
          qrBox.textContent = "مرورگر نتوانست QR را نمایش دهد؛ از دکمه کپی یا دانلود .conf استفاده کنید.";
        };
        img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(res.svg);
        qrBox.appendChild(img);
      } else {
        qrBox.textContent = res.qr_error || "QR در دسترس نیست؛ فایل .conf را کپی یا دانلود کنید.";
      }
      $("modal-conf").value = res.config || "";
      openModal("modal-qr-wrap");
    } catch (err) { toast(err.message, true); }
  }

  $("modal-copy").addEventListener("click", async () => {
    const ok = await copyText($("modal-conf").value);
    toast(ok ? "کانفیگ کپی شد." : "مرورگر اجازه کپی نداد؛ دستی کپی کنید.", !ok);
  });

  $("modal-dl").addEventListener("click", () => {
    const conf = $("modal-conf").value;
    if (!conf) return;
    downloadBlob(new Blob([conf], { type: "text/plain;charset=utf-8" }), `${currentModalPeer.name || "wireguard"}.conf`);
  });

  function openEditPeerModal(id) {
    const p = peersCache.find((x) => x.id === id);
    if (!p) return;
    $("edit-peer-title").textContent = "تمدید و ویرایش: " + p.name;
    const usedStr = Number(p.used_gb || 0).toFixed(2);
    const limStr = p.limit_gb > 0 ? `${p.limit_gb} GB` : "نامحدود";
    const expStr = formatFaDate(p.expires_at);
    $("ep-summary").textContent = `مصرف فعلی: ${usedStr} GB از ${limStr} | تاریخ انقضای فعلی: ${expStr}`;
    $("ep-id").value = p.id;
    $("ep-limit").value = p.limit_gb ?? 0;
    $("ep-extend").value = "";
    $("ep-extend").disabled = false;
    $("ep-clear-expiry").checked = false;
    const isDynamicGame = p.allowed_ips === "@game";
    $("ep-use-game").checked = isDynamicGame;
    $("ep-allowed").value = isDynamicGame ? "0.0.0.0/0" : (p.allowed_ips || "0.0.0.0/0");
    $("ep-reset").checked = false;
    $("ep-enable").checked = false;
    $("ep-enable-wrap").classList.toggle("hidden", !!p.enabled);
    $("ep-block-v6").checked = !!p.block_ipv6;
    syncSplitIPv6($("ep-use-game"), $("ep-allowed"), $("ep-block-v6"));
    openModal("modal-edit-peer");
  }

  $("edit-peer-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await withBusy($("btn-ep-save"), "در حال ذخیره...", async () => {
      try {
        const body = {
          id: $("ep-id").value,
          clear_expiry: $("ep-clear-expiry").checked,
          reset_usage: $("ep-reset").checked,
          use_game_subnets: $("ep-use-game").checked,
          allowed_ips: $("ep-allowed").value.trim(),
          block_ipv6: $("ep-block-v6").checked,
        };
        if (!$("ep-enable-wrap").classList.contains("hidden") && $("ep-enable").checked) {
          body.enable = true;
        }
        const limStr = $("ep-limit").value.trim();
        if (limStr !== "") {
          body.limit_gb = Number(limStr);
        }
        const extStr = $("ep-extend").value.trim();
        if (!$("ep-clear-expiry").checked && extStr !== "") {
          body.extend_days = Number(extStr);
        }
        await api("/api/peers/update", { method: "POST", body: JSON.stringify(body) });
        closeModal("modal-edit-peer");
        toast("تغییرات پلیر بدون قطعی اعمال شد.");
        await loadPeers(false);
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-ep-rotate").addEventListener("click", async () => {
    const id = $("ep-id").value;
    if (!id) return;
    if (!confirm("کلید وایرگارد این پلیر عوض شود؟ کانفیگ قبلی بلافاصله از کار می‌افتد و باید کانفیگ جدید به مشتری بدهید.")) return;
    await withBusy($("btn-ep-rotate"), "در حال چرخش...", async () => {
      try {
        await api("/api/peers/rotate-keys", { method: "POST", body: JSON.stringify({ id }) });
        closeModal("modal-edit-peer");
        toast("کلیدهای جدید ساخته شد؛ کانفیگ جدید را به پلیر بدهید.");
        await loadPeers(false);
        await openPeerQR(id);
      } catch (err) { toast(err.message, true); }
    });
  });

  async function loadIPSet(silent = false) {
    if (ipsetAbort) ipsetAbort.abort();
    ipsetAbort = new AbortController();
    const myId = ++ipsetReqId;
    try {
      const d = await api("/api/ipset", { signal: ipsetAbort.signal });
      if (myId !== ipsetReqId) return;
      const btn = $("btn-ipset-toggle");
      btn.textContent = d.split_lock ? "قفل گیم فعال است (کلیک برای خاموش)" : "قفل گیم خاموش است (کلیک برای روشن)";
      btn.className = "btn " + (d.split_lock ? "btn-primary" : "btn-warn");
      $("ipset-csv").value = d.allowed_ips_csv || "";
      $("ipset-count").textContent = (d.subnets || []).length;
      $("ipset-tags").innerHTML = (d.subnets || []).map((s) => `
        <span class="chip ltr">${esc(s)} <button type="button" data-rm-subnet="${esc(s)}">×</button></span>
      `).join("");
    } catch (err) {
      if (err && err.name === "AbortError") return;
      if (!silent) toast(err.message, true);
    }
  }

  $("ipset-tags").addEventListener("click", async (e) => {
    const b = e.target.closest("[data-rm-subnet]");
    if (!b) return;
    await withBusy(b, "…", async () => {
      try {
        await api("/api/ipset/remove", { method: "POST", body: JSON.stringify({ subnet: b.dataset.rmSubnet }) });
        await loadIPSet();
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-ipset-toggle").addEventListener("click", async () => {
    await withBusy($("btn-ipset-toggle"), "...", async () => {
      try {
        await api("/api/ipset/toggle", { method: "POST" });
        await loadIPSet();
        toast("وضعیت قفل Split Tunneling بروزرسانی شد.");
      } catch (err) { toast(err.message, true); }
    });
  });

  $("ipset-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const lines = $("ipset-input").value.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    if (!lines.length) return;
    await withBusy($("btn-ipset-add"), "در حال ثبت...", async () => {
      try {
        const res = await api("/api/ipset/add", { method: "POST", body: JSON.stringify({ subnets: lines }) });
        $("ipset-input").value = "";
        toast(`${res.added} رنج جدید اضافه شد.`);
        await loadIPSet();
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-copy-csv").addEventListener("click", async () => {
    const ok = await copyText($("ipset-csv").value);
    toast(ok ? "رشته AllowedIPs کپی شد." : "خطا در کپی؛ دستی کپی کنید.", !ok);
  });

  $("discover-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dur = Number($("disc-sec").value) || 20;
    await withBusy($("btn-discover"), "در حال شنود ترافیک پلیر...", async () => {
      try {
        const res = await api("/api/ipset/discover", {
          method: "POST",
          timeoutMs: (dur + 15) * 1000,
          body: JSON.stringify({
            player_ip: $("disc-ip").value.trim(),
            duration: dur,
            udp_only: $("disc-udp-only").checked,
          }),
        });
        discoveredSubnets = res.subnets || [];
        $("discover-results").classList.remove("hidden");
        $("discover-list").innerHTML = discoveredSubnets.length
          ? discoveredSubnets.map((s) => `<span class="chip ltr">${esc(s)}</span>`).join("")
          : '<span class="muted">ترافیک عمومی جدیدی برای این پلیر ثبت نشد.</span>';
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-add-discovered").addEventListener("click", async () => {
    if (!discoveredSubnets.length) return;
    await withBusy($("btn-add-discovered"), "در حال افزودن...", async () => {
      try {
        const res = await api("/api/ipset/add", { method: "POST", body: JSON.stringify({ subnets: discoveredSubnets }) });
        toast(`${res.added} رنج کشف‌شده به لیست گیم اضافه شد.`);
        await loadIPSet();
      } catch (err) { toast(err.message, true); }
    });
  });

  function setLogBox(id, text) {
    const el = $(id);
    el.textContent = text || "(خالی)";
    el.scrollTop = el.scrollHeight;
  }

  async function loadLogs() {
    await withBusy($("btn-load-logs"), "در حال دریافت...", async () => {
      try {
        const res = await api("/api/logs", { timeoutMs: 20000 });
        setLogBox("log-iran-tunnel", res.iran_tunnel);
        setLogBox("log-iran-panel", (res.iran_wg || "") + "\n--- Panel ---\n" + (res.iran_panel || ""));
        setLogBox("log-node-tunnel", res.node_tunnel);
        setLogBox("log-node-agent", res.node_agent);
      } catch (err) {
        if (err && err.name === "AbortError") return;
        toast(err.message, true);
      }
    });
  }
  $("btn-load-logs").addEventListener("click", loadLogs);

  $("tab-logs").addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-copy-log]");
    if (!btn) return;
    const box = $(btn.dataset.copyLog);
    if (!box) return;
    const ok = await copyText(box.textContent);
    toast(ok ? "متن لاگ کپی شد." : "خطا در کپی لاگ.", !ok);
  });

  function readIntOrDefault(id, def) {
    const v = $(id).value.trim();
    if (v === "") return def;
    const n = Number(v);
    return Number.isFinite(n) ? n : def;
  }

  $("wd-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const lw = readIntOrDefault("wd-loss-warn", 10);
    const lc = readIntOrDefault("wd-loss-crit", 80);
    if (lc <= lw) {
      toast("آستانه بحرانی Loss باید بزرگ‌تر از آستانه هشدار باشد.", true);
      return;
    }
    await withBusy($("btn-wd-save"), "در حال ذخیره...", async () => {
      try {
        await api("/api/settings/watchdog", {
          method: "POST",
          body: JSON.stringify({
            enabled: $("wd-enabled").checked,
            auto_fallback: $("wd-fallback").checked,
            interval_sec: readIntOrDefault("wd-interval", 15),
            loss_warn_pct: readIntOrDefault("wd-loss-warn", 10),
            loss_crit_pct: readIntOrDefault("wd-loss-crit", 80),
            rtt_warn_ms: readIntOrDefault("wd-rtt-warn", 150),
            fail_threshold: readIntOrDefault("wd-fails", 3),
            restart_cooldown: readIntOrDefault("wd-cooldown", 120),
            tg_enabled: $("tg-enabled").checked,
            tg_via_node: $("tg-via-node").checked,
            server_label: $("tg-label").value.trim(),
            tg_bot_token: $("tg-token").value.trim(),
            clear_tg_token: $("tg-clear-token").checked,
            tg_chat_id: $("tg-chat").value.trim(),
            tg_api_base: $("tg-base").value.trim(),
          }),
        });
        $("tg-token").value = "";
        $("tg-clear-token").checked = false;
        toast("تنظیمات Watchdog و تلگرام ذخیره و اعمال شد.");
        await refreshAll(true, false);
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-tg-test").addEventListener("click", async () => {
    await withBusy($("btn-tg-test"), "در حال ارسال...", async () => {
      try {
        await api("/api/settings/telegram-test", { method: "POST" });
        toast("پیام تست تلگرام با موفقیت ارسال شد!");
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-reveal-apikey").addEventListener("click", async () => {
    await withBusy($("btn-reveal-apikey"), "...", async () => {
      try {
        const res = await api("/api/settings/apikey");
        revealAPIKeyBox(res.api_key);
        const ok = await copyText(res.api_key);
        toast(ok ? "کلید REST API نمایش داده و کپی شد (۲۰ ثانیه دیگر مخفی می‌شود)." : "کلید REST API نمایش داده شد.");
      } catch (err) { toast(err.message, true); }
    });
  });

  $("btn-rotate-apikey").addEventListener("click", async () => {
    if (!confirm("کلید فعلی باطل و کلید جدید ساخته شود؟")) return;
    await withBusy($("btn-rotate-apikey"), "...", async () => {
      try {
        const res = await api("/api/settings/apikey-rotate", { method: "POST" });
        revealAPIKeyBox(res.api_key);
        toast("کلید API جدید ساخته شد.");
      } catch (err) { toast(err.message, true); }
    });
  });

  // POST /api/backup saves the EXACT raw response Blob (never JSON.parse+stringify!) so SHA-256 payload bytes remain 100% intact!
  $("btn-backup").addEventListener("click", async () => {
    await withBusy($("btn-backup"), "در حال آماده‌سازی...", async () => {
      const pass = $("backup-pass").value;
      try {
        const blob = await api("/api/backup", {
          method: "POST",
          timeoutMs: 30000,
          rawBlob: true,
          body: JSON.stringify({ passphrase: pass }),
        });
        downloadBlob(blob, `ww-game-backup-${new Date().toISOString().slice(0, 10)}.json`);
        toast(pass ? "بکاپ رمزنگاری‌شده (AES-256-GCM) دانلود شد." : "فایل بکاپ کامل (با امضای SHA-256) دانلود شد.");
      } catch (err) {
        if (err && err.name === "AbortError") return;
        toast(err.message, true);
      }
    });
  });

  // POST /api/restore embeds raw validated JSON text untouched so Go's SHA-256 verification on env.Payload ALWAYS matches!
  $("restore-file").addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    e.target.value = "";
    if (!file) return;
    if (file.size > 10 * 1024 * 1024) {
      toast("حجم فایل بکاپ نباید بیش از ۱۰ مگابایت باشد.", true);
      return;
    }
    let rawTxt = "";
    try {
      rawTxt = (await file.text()).trim();
      JSON.parse(rawTxt);
    } catch (_) {
      toast("فایل انتخاب‌شده JSON معتبر نیست.", true);
      return;
    }
    if (!confirm("تمام تنظیمات و پلیرهای فعلی با این بکاپ جایگزین شوند؟")) return;
    const lbl = $("restore-label");
    lbl.classList.add("is-busy");
    try {
      const pass = $("backup-pass").value;
      const preserve = $("restore-preserve-tunnel").checked ? "?preserve_tunnel=1" : "";
      const rawBody = `{"passphrase":${JSON.stringify(pass)},"envelope":${rawTxt}}`;
      if (new Blob([rawBody]).size > 10 * 1024 * 1024) {
        toast("حجم نهایی درخواست بکاپ از سقف مجاز ۱۰ مگابایت بیشتر است.", true);
        return;
      }
      const res = await api("/api/restore" + preserve, {
        method: "POST",
        timeoutMs: 45000,
        body: rawBody,
      });
      toast(res.tunnel_redeploy_required
        ? "بکاپ بازیابی شد! پس از ورود مجدد، تنظیمات آی‌پی و استقرار تانل را تایید کنید."
        : "بکاپ با موفقیت بازیابی شد! لطفاً مجدداً وارد شوید.");
      if (res.relogin) showLogin();
      else await refreshAll(true, false);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      toast(err.message, true);
    } finally {
      lbl.classList.remove("is-busy");
    }
  });

  $("pass-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await withBusy($("btn-pass"), "در حال تغییر...", async () => {
      try {
        await api("/api/settings/password", {
          method: "POST",
          body: JSON.stringify({
            current_password: $("pass-cur").value,
            new_password: $("pass-new").value,
          }),
        });
        $("pass-cur").value = "";
        $("pass-new").value = "";
        toast("رمز عبور تغییر کرد؛ لطفاً دوباره وارد شوید.");
        showLogin();
      } catch (err) { toast(err.message, true); }
    });
  });

  api("/api/auth-check")
    .then((r) => {
      if (r.authenticated) {
        csrfToken = r.csrf_token || "";
        showApp();
      } else {
        showLogin();
      }
    })
    .catch(() => showLogin());
})();
