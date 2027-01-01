// YingShield panel enhancement. Progressive only: every page is
// readable without JavaScript (all sections stack). No appearance
// toggle — the panel follows the system light/dark setting via CSS.
// Map libraries and basemap are vendored and served same-origin;
// nothing is fetched from a CDN or tile service.
"use strict";

// The shipped pages load this file with `defer`, so the DOM is
// parsed before it runs. The self-contained preview inlines it in
// <head> instead (an inline script ignores `defer`), where
// document.body is still null. Never touch the DOM at parse time:
// wait for DOMContentLoaded whenever the document is still loading,
// so both embeddings behave identically.
function initPanel() {
  document.body.classList.add("js");

  // ---- Two-scope navigation (hash routing) ----
  // Account scope lists zones; opening a zone swaps the sidebar to
  // the zone scope (subdomains, certificates, protection modules),
  // the same information hierarchy as mature cloud consoles.
  // Legacy hashes keep working: #sites -> zone list.
  const ALIASES = { sites: "zones", zone: "zone-overview" };
  const ZONE_PAGES = new Set([
    "zone-overview", "zone-sites", "certificates", "rules", "ai",
    "endpoints", "ratelimit", "challenge", "attacks", "logs",
    "zone-settings",
  ]);
  const PAGE_TITLES = {
    overview: "概览", zones: "站点", system: "系统状态",
    settings: "设置", modules: "签名模块", "zone-overview": "概览", "zone-sites": "子域名",
    certificates: "证书管理", rules: "规则", ai: "AI 防御",
    endpoints: "端点清单", ratelimit: "限流", challenge: "人机验证",
    attacks: "攻击事件", logs: "日志", "zone-settings": "Zone 设置",
  };
  const pages = document.querySelectorAll(".page");
  const navAccount = document.getElementById("nav-account");
  const navZone = document.getElementById("nav-zone");
  const crumbPage = document.getElementById("crumb-page");
  const crumbSep1 = document.getElementById("crumb-sep-1");
  const crumbSep2 = document.getElementById("crumb-sep-2");
  const crumbZone = document.getElementById("crumb-zone");

  function showPage(rawId) {
    const id = ALIASES[rawId] || rawId;
    let found = false;
    for (const page of pages) {
      const active = page.id === "page-" + id;
      page.classList.toggle("active", active);
      if (active) found = true;
    }
    if (!found) {
      // Unknown hash falls back to overview; a page with no sections
      // at all (credits) has no overview either — stop instead of
      // recursing forever.
      if (id !== "overview") return showPage("overview");
      return;
    }
    const inZone = ZONE_PAGES.has(id);
    if (navAccount) navAccount.hidden = inZone;
    if (navZone) navZone.hidden = !inZone;
    for (const link of document.querySelectorAll(".sidebar nav a[data-page]")) {
      if (link.dataset.page === id && !link.classList.contains("nav-back")) {
        link.setAttribute("aria-current", "page");
      } else {
        link.removeAttribute("aria-current");
      }
    }
    if (crumbSep1) crumbSep1.hidden = !inZone;
    if (crumbZone) crumbZone.hidden = !inZone;
    if (crumbPage && crumbSep2) {
      const showCrumb = inZone && id !== "zone-overview";
      crumbPage.hidden = !showCrumb;
      crumbSep2.hidden = !showCrumb;
      if (showCrumb) crumbPage.textContent = PAGE_TITLES[id] || id;
    }
    document.title = (PAGE_TITLES[id] || "管理面板") +
      " · YingShield 瀛盾";
    window.scrollTo(0, 0);
  }

  function routeFromHash() {
    const id = window.location.hash.replace(/^#/, "");
    if (id.startsWith("zone-sites/")) {
      showPage("zone-sites");
      let host;
      try { host = decodeURIComponent(id.slice("zone-sites/".length)); } catch { return; }
      const detail = Array.from(document.querySelectorAll("[data-decoy-host]"))
        .find((node) => node.dataset.decoyHost === host);
      if (detail) {
        detail.open = true;
        detail.querySelector("summary").focus();
        detail.scrollIntoView({ block: "start" });
      }
      return;
    }
    if (id) showPage(id);
  }
  window.addEventListener("hashchange", routeFromHash);
  routeFromHash();

  for (const link of document.querySelectorAll("[data-page-link]")) {
    link.addEventListener("click", () => showPage(link.dataset.pageLink));
  }

  const refreshBtn = document.getElementById("refresh-btn");
  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => window.location.reload());
  }

  // ---- Modal dialogs (add zone / add subdomain) ----
  // The add forms live in modals opened from "+ 添加…" buttons in the
  // card heads, so no resident form occupies the page. Without JS
  // the buttons are inert, the backdrops stay hidden, and a
  // <noscript> note points at the config file instead.
  let openBackdrop = null;
  let modalOpener = null;

  function modalFocusables(backdrop) {
    return Array.from(backdrop.querySelectorAll(
      "a[href], button, input, select, textarea, [tabindex]"
    )).filter((el) => !el.disabled && el.tabIndex >= 0 &&
      el.type !== "hidden" && !el.hidden);
  }

  function openModal(backdrop, opener) {
    if (!backdrop) return;
    if (openBackdrop && openBackdrop !== backdrop) closeModal(false);
    openBackdrop = backdrop;
    modalOpener = opener || document.activeElement;
    backdrop.hidden = false;
    document.body.classList.add("modal-open");
    // Focus the first editable field; read-only panels fall back to
    // the first focusable control (the close button).
    const firstField = backdrop.querySelector(
      "input:not([disabled]), select:not([disabled]), textarea:not([disabled])");
    const target = firstField || modalFocusables(backdrop)[0];
    if (target) target.focus();
  }

  function closeModal(restoreFocus) {
    if (!openBackdrop) return;
    openBackdrop.hidden = true;
    openBackdrop = null;
    document.body.classList.remove("modal-open");
    if (restoreFocus !== false && modalOpener &&
        document.contains(modalOpener)) {
      modalOpener.focus();
    }
    modalOpener = null;
  }

  for (const btn of document.querySelectorAll("[data-modal-open]")) {
    btn.addEventListener("click", () => {
      openModal(document.getElementById(btn.dataset.modalOpen), btn);
    });
  }
  for (const backdrop of document.querySelectorAll(".modal-backdrop")) {
    // Click on the backdrop itself (not the dialog) dismisses.
    backdrop.addEventListener("click", (ev) => {
      if (ev.target === backdrop) closeModal();
    });
    for (const btn of backdrop.querySelectorAll("[data-modal-close]")) {
      btn.addEventListener("click", () => closeModal());
    }
    backdrop.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        closeModal();
      } else if (ev.key === "Tab") {
        // Simple focus trap: wrap Tab / Shift+Tab inside the dialog.
        const items = modalFocusables(backdrop);
        if (!items.length) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (ev.shiftKey && document.activeElement === first) {
          ev.preventDefault();
          last.focus();
        } else if (!ev.shiftKey && document.activeElement === last) {
          ev.preventDefault();
          first.focus();
        } else if (!backdrop.contains(document.activeElement)) {
          ev.preventDefault();
          first.focus();
        }
      }
    });
  }
  // Navigating away (e.g. the upgrade link inside a modal) must not
  // leave a dialog floating over the next page.
  window.addEventListener("hashchange", () => closeModal(false));
  // Escape closes even if focus somehow left the dialog.
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && openBackdrop) closeModal();
  });

  // ---- Configuration changes ----
  const csrfMeta = document.querySelector('meta[name="yingshield-csrf"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  for (const form of document.querySelectorAll("[data-feature-form]")) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = form.querySelector("button[type=submit]");
      const message = form.querySelector(".form-msg");
      if (button.disabled) return;
      const kind = form.dataset.featureForm;
      const action = form.dataset.action;
      const values = new FormData(form);
      const headers = { "X-YingShield-CSRF": csrfToken };
      let url, body, confirmation = form.dataset.confirm;
      if (kind === "import") {
        url = "/api/modules/import";
        if (!values.get("policy").name) values.delete("policy");
        body = values;
      } else if (kind === "revocation") {
        url = "/api/modules/revoke-import";
        headers["Content-Type"] = "application/json";
        headers["X-YingShield-Confirm-Revocation"] = "yes";
        body = values.get("bundle");
      } else if (kind === "module") {
        url = "/api/modules/change";
        body = { action, target: form.dataset.target || "" };
      } else {
        const detail = form.closest("[data-decoy-host]");
        const { decoyZone: zone, decoyHost: host } = detail.dataset;
        url = "/api/decoys/change";
        body = { action, zone, host };
        if (action === "configure") {
          body.mode = values.get("mode");
          if (values.has("preset")) body.preset = values.get("preset");
          const group = form.querySelector("[data-entry-group]");
          if (group) body[group.dataset.entryGroup] = Array.from(group.querySelectorAll("[data-entry]"))
            .filter((entry) => entry.querySelector("[data-entry-key]").value.trim())
            .map((entry) => Object.fromEntries(Array.from(entry.querySelectorAll("[name]"),
              (field) => [field.name, field.value.trim()])));
          if (body.mode === "active") confirmation = "将对该主机的指定空闲路径返回合成响应；Canary 模板还会签发凭证。真实路由冲突会阻止保存。继续吗？";
        } else if (action === "receiver") {
          for (const field of form.elements) {
            if (field.name) body[field.name] = field.type === "checkbox" ? field.checked : field.value.trim();
          }
          if (body.enabled) confirmation = "将在此主机保留一个 HTTPS 路径接收 Canary 提交；接收事件可能触发告警。真实路由冲突会阻止保存。继续吗？";
        } else if (action === "rotate") body.template = form.dataset.template;
        else if (action === "revoke") body.batch = form.dataset.batch;
      }
      if (confirmation && !window.confirm(confirmation)) return;
      if (kind !== "import" && kind !== "revocation") {
        body.confirmed = Boolean(confirmation);
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(body);
      }
      button.disabled = true;
      message.textContent = "处理中…";
      message.classList.remove("error");
      let success = false;
      try {
        const response = await fetch(url, { method: "POST", headers, body });
        const result = await response.json();
        success = response.ok;
        message.classList.toggle("error", !success);
        message.textContent = success ? result.message : (result.error || "操作失败。");
        if (success) {
          const detail = form.closest("[data-decoy-host]");
          if (detail) history.replaceState(null, "", "#zone-sites/" + encodeURIComponent(detail.dataset.decoyHost));
          window.setTimeout(() => window.location.reload(), 1400);
        }
      } catch {
        message.classList.add("error");
        message.textContent = "无法确认操作结果，请刷新状态后再试。";
      } finally {
        if (!success) button.disabled = false;
      }
    });
  }

  const modelDownload = document.getElementById("model-download-btn");
  const modelStatus = document.getElementById("model-status-btn");
  const modelMsg = document.getElementById("model-job-msg");
  if (modelDownload && modelStatus && modelMsg) {
    let poll;
    async function modelRequest(download) {
      window.clearTimeout(poll);
      modelDownload.disabled = modelStatus.disabled = true;
      modelMsg.textContent = download ? "正在启动下载…" : "正在检查…";
      try {
        const response = await fetch(download ? "/api/model/download" : "/api/model/status", download ? {
          method: "POST",
          headers: { "X-YingShield-CSRF": csrfToken },
        } : {});
        const data = await response.json();
        if (!response.ok || data.error) throw new Error(data.error || ("HTTP " + response.status));
        if (data.downloading) {
          modelMsg.textContent = "正在下载并校验模型与词表…";
          poll = window.setTimeout(() => modelRequest(false), 2500);
          return;
        }
        modelMsg.textContent = data.ready ? "模型与词表已验证；新安装的模型在重启后加载。" : "未找到完整的模型与词表。";
      } catch (error) {
        modelMsg.textContent = error.message;
      }
      modelDownload.disabled = modelStatus.disabled = false;
    }
    modelDownload.addEventListener("click", () => modelRequest(true));
    modelStatus.addEventListener("click", () => modelRequest(false));
  }

  const openAPIForm = document.getElementById("openapi-import-form");
  if (openAPIForm) {
    openAPIForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const file = openAPIForm.elements.document.files[0];
      const button = openAPIForm.querySelector("button");
      const message = document.getElementById("openapi-import-msg");
      if (!file || file.size > 16 * 1024 * 1024) {
        message.textContent = "请选择不超过 16 MiB 的 JSON 文件。";
        return;
      }
      button.disabled = true;
      message.textContent = "导入中…";
      try {
        const response = await fetch("/api/endpoints/import", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-YingShield-CSRF": csrfToken },
          body: file,
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || ("HTTP " + response.status));
        message.textContent = "已导入 " + data.imported + " 个端点。";
        window.setTimeout(() => window.location.reload(), 700);
      } catch (error) {
        message.textContent = "导入失败：" + error.message;
        button.disabled = false;
      }
    });
  }

  async function applyConfig(patch, msgEl, onSuccess, path = "/api/config") {
    const show = (text, isError) => {
      if (!msgEl) return;
      msgEl.textContent = text;
      msgEl.classList.toggle("error", Boolean(isError));
    };
    show("保存中…");
    try {
      const resp = await fetch(path, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-YingShield-CSRF": csrfToken,
        },
        body: JSON.stringify(patch),
      });
      const data = await resp.json().catch(() => ({}));
      if (!resp.ok) {
        show(data.error || ("保存失败（HTTP " + resp.status + "）"), true);
        return null;
      }
      show(data.restart_required
        ? "已保存，重启后生效。"
        : (data.message || "已保存并生效。"));
      if (onSuccess) onSuccess(data);
      window.setTimeout(() => window.location.reload(), 900);
      return data;
    } catch (err) {
      show("保存失败：" + err.message, true);
      return null;
    }
  }

  const reloadConfig = document.querySelector("[data-reload-config]");
  if (reloadConfig) {
    reloadConfig.addEventListener("click", async () => {
      reloadConfig.disabled = true;
      const result = await applyConfig({}, document.getElementById("config-reload-message"), null, "/api/config/reload");
      if (!result) reloadConfig.disabled = false;
    });
  }

  // Certificate issuance: POST one configured hostname; the server
  // re-checks the allowlist. Issuance is async — reload to watch
  // the state machine move.
  const certObtainBtn = document.getElementById("cert-obtain-btn");
  if (certObtainBtn) {
    certObtainBtn.addEventListener("click", async () => {
      const hostEl = document.getElementById("cert-obtain-host");
      const msgEl = document.getElementById("cert-obtain-msg");
      const show = (text, isError) => {
        if (!msgEl) return;
        msgEl.textContent = text;
        msgEl.classList.toggle("error", Boolean(isError));
      };
      certObtainBtn.disabled = true;
      show("申请中…");
      try {
        const resp = await fetch("/api/certificates/obtain", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-YingShield-CSRF": csrfToken,
          },
          body: JSON.stringify({ host: hostEl ? hostEl.value : "" }),
        });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          show(data.error || ("申请失败（HTTP " + resp.status + "）"), true);
          certObtainBtn.disabled = false;
          return;
        }
        show("已开始签发，稍后刷新查看结果。");
        window.setTimeout(() => window.location.reload(), 3000);
      } catch (err) {
        show("申请失败：" + err.message, true);
        certObtainBtn.disabled = false;
      }
    });
  }

  for (const form of document.querySelectorAll("[data-config-form]")) {
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const patch = {};
      for (const field of form.elements) {
        if (!field.name || field.disabled) continue;
        if (field.type === "checkbox") patch[field.name] = field.checked;
        else if (field.type === "number") patch[field.name] = Number(field.value);
        else patch[field.name] = field.value;
      }
      applyConfig(patch, form.querySelector(".form-msg"));
    });
  }

  // Sites: the patch carries the full hostname list; the server
  // rejects over-limit lists individually and keeps existing sites.
  function currentSites() {
    const sites = [];
    for (const btn of document.querySelectorAll("[data-remove-site]")) {
      const row = btn.closest("tr");
      const upstream = row && row.cells[1] ? row.cells[1].textContent.trim() : "";
      sites.push({ host: btn.dataset.removeSite, upstream });
    }
    return sites;
  }

  // Modal form submit: errors stay inside the modal (.form-msg);
  // on success the modal closes and the page reloads through the
  // existing applyConfig refresh. The submit button is disabled
  // while saving so a double click cannot post twice.
  async function submitModalForm(form, patch) {
    const submitBtn = form.querySelector('button[type="submit"]');
    if (submitBtn) submitBtn.disabled = true;
    const result = await applyConfig(
      patch, form.querySelector(".form-msg"),
      // Let the success message show briefly, then close; the
      // reload scheduled by applyConfig refreshes the data.
      () => window.setTimeout(() => closeModal(), 650));
    if (!result && submitBtn) submitBtn.disabled = false;
    return result;
  }

  const addSiteForm = document.getElementById("add-site-form");
  if (addSiteForm) {
    const used = Number(addSiteForm.dataset.sitesUsed || 0);
    const max = Number(addSiteForm.dataset.sitesMax || 10);
    const overLimit = used >= max;
    // Quota exhausted: inline upgrade guidance at the button's card
    // and inside the modal; only the new entry is rejected,
    // existing sites keep their protection either way.
    if (overLimit) {
      const pageNote = document.getElementById("sites-upgrade-note");
      if (pageNote) pageNote.hidden = false;
      const modalNote = document.getElementById("sites-upgrade-note-modal");
      if (modalNote) modalNote.hidden = false;
    }
    addSiteForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (overLimit) {
        const msg = addSiteForm.querySelector(".form-msg");
        if (msg) {
          msg.textContent = "主机名额度已用完，未添加新站点。";
          msg.classList.add("error");
        }
        return;
      }
      const data = new FormData(addSiteForm);
      const patch = {
        sites: currentSites().concat([{
          host: String(data.get("host") || "").trim(),
          upstream: String(data.get("upstream") || "").trim(),
        }]),
      };
      const zone = String(data.get("zone") || "").trim();
      if (zone) patch.zone = zone;
      submitModalForm(addSiteForm, patch);
    });
  }

  // First zone creation from the zone list: zone + first subdomain
  // in one patch. Community Edition allows exactly one zone; the
  // form (and its modal) only renders while no zone exists, and the
  // add button renders disabled with a quota note otherwise.
  const addZoneForm = document.getElementById("add-zone-form");
  if (addZoneForm) {
    addZoneForm.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const data = new FormData(addZoneForm);
      submitModalForm(addZoneForm, {
        zone: String(data.get("zone") || "").trim(),
        sites: [{
          host: String(data.get("host") || "").trim(),
          upstream: String(data.get("upstream") || "").trim(),
        }],
      });
    });
  }

  for (const btn of document.querySelectorAll("[data-remove-site]")) {
    btn.addEventListener("click", () => {
      const sites = currentSites().filter((s) => s.host !== btn.dataset.removeSite);
      applyConfig({ sites }, null);
    });
  }

  // ---- Log search (server-side filter over the recent sample) ----
  const logSearch = document.getElementById("log-search");
  if (logSearch) {
    logSearch.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = logSearch.querySelector(".form-msg");
      const params = new URLSearchParams({ limit: "50" });
      for (const [k, v] of new FormData(logSearch)) {
        if (String(v).trim()) params.set(k, String(v).trim());
      }
      if (msg) msg.textContent = "检索中…";
      try {
        const resp = await fetch("/api/events?" + params.toString());
        const data = await resp.json();
        renderLogResults(data.events || []);
        if (msg) {
          msg.textContent = "在最近 " + (data.sample_scope ?? 0) +
            " 条事件内找到 " + (data.events || []).length + " 条。";
        }
      } catch (err) {
        if (msg) msg.textContent = "检索失败：" + err.message;
      }
    });
  }

  function renderLogResults(events) {
    const host = document.getElementById("log-results");
    if (!host) return;
    host.textContent = "";
    if (!events.length) {
      const p = document.createElement("p");
      p.className = "empty";
      p.textContent = "没有匹配的事件。";
      host.appendChild(p);
      return;
    }
    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const table = document.createElement("table");
    const head = document.createElement("thead");
    const hrow = document.createElement("tr");
    for (const label of ["时间 (UTC)", "主机", "客户端", "请求", "动作", "模块 / 规则", "分数", "原因"]) {
      const th = document.createElement("th");
      th.textContent = label;
      hrow.appendChild(th);
    }
    head.appendChild(hrow);
    table.appendChild(head);
    const tbody = document.createElement("tbody");
    for (const e of events) {
      const tr = document.createElement("tr");
      const cells = [
        (e.time || "").replace("T", " ").replace(/Z$/, ""),
        e.host || "",
        e.client_ip || "",
        (e.method || "") + " " + (e.path || ""),
        e.action || "",
        [e.module, e.rule_id].filter(Boolean).join(" / "),
        e.score ? String(e.score) : "—",
        e.reason || "",
      ];
      for (const text of cells) {
        const td = document.createElement("td");
        td.textContent = text; // textContent only: event fields are attacker-controlled
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    host.appendChild(wrap);
  }

  // ---- Attack map ----
  // Classic threat map: vendored Natural Earth land basemap (d3-geo
  // projection), red origin dots aggregated by country over 24h, a
  // green server dot at the egress location, grey arcs between them,
  // and red dots flying along the arcs. Flight frequency scales with
  // each origin's share of attack volume. Real aggregated data only:
  // with no geo provider wired the basemap renders bare and the page
  // says so. prefers-reduced-motion disables the flying dots.
  (function attackMap() {
    const host = document.getElementById("attack-map");
    // Require the actual functions used, not just the globals:
    // d3-array alone creates window.d3 without the geo projection.
    // If anything is missing the fallback text stays in place.
    const land110m = window.YingShieldLand110m;
    if (!host || !window.d3 ||
        typeof window.d3.geoNaturalEarth1 !== "function" ||
        typeof window.d3.geoPath !== "function" ||
        !window.topojson || typeof window.topojson.feature !== "function" ||
        !land110m || !land110m.objects || !land110m.objects.land) return;

    const origins = [];
    for (const li of host.querySelectorAll(".map-origins li")) {
      const lat = Number(li.dataset.lat), lon = Number(li.dataset.lon);
      if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;
      origins.push({
        country: li.dataset.country || "",
        lat, lon,
        count: Number(li.dataset.count || 0) || 0,
      });
    }
    const serverLat = Number(host.dataset.serverLat);
    const serverLon = Number(host.dataset.serverLon);
    const server = host.dataset.serverKnown === "true" &&
        Number.isFinite(serverLat) && Number.isFinite(serverLon)
      ? { lat: serverLat, lon: serverLon,
          label: host.dataset.serverLabel || "本机" }
      : null;

    const width = 960, height = 460;
    const svgNS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(svgNS, "svg");
    svg.setAttribute("viewBox", "0 0 " + width + " " + height);
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "攻击地图：近 24 小时攻击来源国家与本机位置");
    const fallback = host.querySelector(".map-fallback");
    if (fallback) fallback.remove();
    host.appendChild(svg);

    const projection = window.d3.geoNaturalEarth1()
      .fitExtent([[8, 8], [width - 8, height - 8]],
        window.topojson.feature(land110m, land110m.objects.land));
    const path = window.d3.geoPath(projection);

    const land = document.createElementNS(svgNS, "path");
    land.setAttribute("d", path(window.topojson.feature(land110m, land110m.objects.land)));
    land.setAttribute("class", "map-land");
    svg.appendChild(land);

    const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const total = origins.reduce((sum, o) => sum + o.count, 0);
    const flyers = [];

    function arcPath(from, to) {
      const [x1, y1] = from, [x2, y2] = to;
      const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
      const dx = x2 - x1, dy = y2 - y1;
      const dist = Math.hypot(dx, dy) || 1;
      const lift = Math.min(dist * 0.28, 130);
      // Control point offset perpendicular, biased upward.
      const cx = mx - (dy / dist) * lift * 0.4;
      const cy = my - Math.abs(lift) - (dx / dist) * lift * 0.15;
      return "M" + x1 + "," + y1 + " Q" + cx + "," + cy + " " + x2 + "," + y2;
    }

    const serverXY = server ? projection([server.lon, server.lat]) : null;
    if (server && serverXY && Number.isFinite(serverXY[0]) &&
        Number.isFinite(serverXY[1])) {
      for (const origin of origins) {
        const originXY = projection([origin.lon, origin.lat]);
        if (!originXY || !Number.isFinite(originXY[0]) ||
            !Number.isFinite(originXY[1])) continue;
        const arc = document.createElementNS(svgNS, "path");
        arc.setAttribute("d", arcPath(originXY, serverXY));
        arc.setAttribute("class", "map-arc");
        svg.appendChild(arc);

        const share = total > 0 ? origin.count / total : 0;
        const dot = document.createElementNS(svgNS, "circle");
        dot.setAttribute("cx", originXY[0]);
        dot.setAttribute("cy", originXY[1]);
        dot.setAttribute("r", String(3 + Math.round(share * 5)));
        dot.setAttribute("class", "map-origin");
        const title = document.createElementNS(svgNS, "title");
        title.textContent = origin.country + "：" + origin.count + " 次攻击（24 小时）";
        dot.appendChild(title);
        svg.appendChild(dot);

        if (!reducedMotion) {
          // Flight frequency proportional to attack volume: busier
          // origins keep more dots in the air.
          const inFlight = Math.max(1, Math.min(6, Math.round(share * 12)));
          // The overview section may be hash-hidden (display:none)
          // when this runs; arc geometry can then measure as 0 or
          // throw. Never let that abort the map: fall back to an
          // estimated length and re-measure lazily once visible.
          let arcLength = 0;
          try { arcLength = arc.getTotalLength(); } catch (err) { arcLength = 0; }
          if (!Number.isFinite(arcLength) || arcLength <= 0) arcLength = 0;
          for (let i = 0; i < inFlight; i++) {
            const flyer = document.createElementNS(svgNS, "circle");
            flyer.setAttribute("r", "2.4");
            flyer.setAttribute("cx", originXY[0]);
            flyer.setAttribute("cy", originXY[1]);
            flyer.setAttribute("class", "map-flyer");
            svg.appendChild(flyer);
            flyers.push({
              el: flyer,
              arc,
              length: arcLength,
              phase: i / inFlight,
              duration: 2400 + (1 - share) * 1600,
            });
          }
        }
      }
      const serverDot = document.createElementNS(svgNS, "circle");
      serverDot.setAttribute("cx", serverXY[0]);
      serverDot.setAttribute("cy", serverXY[1]);
      serverDot.setAttribute("r", "5");
      serverDot.setAttribute("class", "map-server");
      const sTitle = document.createElementNS(svgNS, "title");
      sTitle.textContent = "本机：" + server.label;
      serverDot.appendChild(sTitle);
      svg.appendChild(serverDot);
      const label = document.createElementNS(svgNS, "text");
      label.setAttribute("x", serverXY[0] + 9);
      label.setAttribute("y", serverXY[1] + 4);
      label.setAttribute("class", "map-label");
      label.textContent = server.label;
      svg.appendChild(label);
    } else {
      // No server location: origin dots only, no invented arcs.
      for (const origin of origins) {
        const xy = projection([origin.lon, origin.lat]);
        if (!xy || !Number.isFinite(xy[0]) || !Number.isFinite(xy[1])) continue;
        const dot = document.createElementNS(svgNS, "circle");
        dot.setAttribute("cx", xy[0]);
        dot.setAttribute("cy", xy[1]);
        dot.setAttribute("r", "4");
        dot.setAttribute("class", "map-origin");
        svg.appendChild(dot);
      }
    }

    if (flyers.length) {
      let visible = true;
      if ("IntersectionObserver" in window) {
        new IntersectionObserver((entries) => {
          visible = entries.some((e) => e.isIntersecting);
        }).observe(host);
      }
      const tick = (now) => {
        if (visible && !document.hidden) {
          for (const f of flyers) {
            if (!f.length) {
              try { f.length = f.arc.getTotalLength(); } catch (err) { f.length = 0; }
              if (!f.length) continue;
            }
            const t = ((now / f.duration) + f.phase) % 1;
            let point;
            try {
              point = f.arc.getPointAtLength(t * f.length);
            } catch (err) {
              f.length = 0;
              continue;
            }
            if (!point || !Number.isFinite(point.x) ||
                !Number.isFinite(point.y)) continue;
            f.el.setAttribute("cx", point.x);
            f.el.setAttribute("cy", point.y);
            f.el.setAttribute("opacity", String(Math.sin(t * Math.PI)));
          }
        }
        window.requestAnimationFrame(tick);
      };
      window.requestAnimationFrame(tick);
    }
  })();

  // Show when this snapshot was rendered, in the footer.
  const footer = document.querySelector("footer p");
  if (footer) {
    const now = new Date();
    const pad = (v) => String(v).padStart(2, "0");
    const stamp =
      now.getFullYear() + "-" + pad(now.getMonth() + 1) + "-" + pad(now.getDate()) +
      " " + pad(now.getHours()) + ":" + pad(now.getMinutes()) + ":" + pad(now.getSeconds());
    footer.appendChild(document.createTextNode(" · 页面生成于 " + stamp));
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initPanel, { once: true });
} else {
  initPanel();
}
