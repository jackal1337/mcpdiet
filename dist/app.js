(function () {
  "use strict";

  const MAX_EVENTS = 200;
  const authToken = (function readInitialToken() {
    try {
      const params = new URLSearchParams(window.location.search);
      const tok = params.get("token");
      if (tok) {
        params.delete("token");
        const nextSearch = params.toString();
        const nextUrl =
          window.location.pathname +
          (nextSearch ? "?" + nextSearch : "") +
          window.location.hash;
        window.history.replaceState(null, "", nextUrl);
        return tok;
      }
    } catch (_) {
      // Ignore history/URL restrictions.
    }
    return null;
  })();

  const state = {
    stats: null,
    events: [],
    filter: "all",
    activeEventId: null,
    statsTimer: null,
    statsSeq: 0,
    statsAbort: null,
    sseReconnectTimer: null,
    sseSource: null,
  };

  const els = {
    dryRunBadge: document.getElementById("dry-run-badge"),
    connBadge: document.getElementById("conn-badge"),
    savedPct: document.getElementById("kpi-saved-pct"),
    savedSub: document.getElementById("kpi-saved-sub"),
    beforeAfter: document.getElementById("kpi-before-after"),
    upstream: document.getElementById("kpi-upstream"),
    schema: document.getElementById("kpi-schema"),
    schemaSub: document.getElementById("kpi-schema-sub"),
    security: document.getElementById("kpi-security"),
    securitySub: document.getElementById("kpi-security-sub"),
    toolsCount: document.getElementById("tools-count"),
    toolsList: document.getElementById("tools-list"),
    schemaCount: document.getElementById("schema-count"),
    schemaList: document.getElementById("schema-list"),
    streamCount: document.getElementById("stream-count"),
    streamList: document.getElementById("stream-list"),
    filterBtns: Array.from(document.querySelectorAll(".filter-btn")),
    modalBackdrop: document.getElementById("modal-backdrop"),
    modalClose: document.getElementById("modal-close"),
    modalTitle: document.getElementById("modal-title"),
    modalBadges: document.getElementById("modal-badges"),
    modalMeta: document.getElementById("modal-meta"),
    modalNote: document.getElementById("modal-note"),
    modalDiff: document.getElementById("modal-diff"),
    modalBefore: document.getElementById("modal-before"),
    modalAfter: document.getElementById("modal-after"),
    modalBeforeTokens: document.getElementById("modal-before-tokens"),
    modalAfterTokens: document.getElementById("modal-after-tokens"),
    modalNoPreview: document.getElementById("modal-no-preview"),
  };

  function fmtNum(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function plural(n, one, many) {
    return fmtNum(n) + " " + (Number(n) === 1 ? one : many);
  }

  function fmtPct(p) {
    return Number(p || 0).toFixed(1) + "%";
  }

  function fmtTime(tsMs) {
    if (!tsMs) return "--:--:--";
    const d = new Date(tsMs);
    return d.toTimeString().slice(0, 8);
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setConnStatus(kind, label) {
    els.connBadge.className = "badge badge-" + kind;
    els.connBadge.textContent = label;
  }

  function makeEventBadges(ev) {
    const frag = document.createDocumentFragment();
    if (ev.compacted) frag.appendChild(el("span", "badge badge-live", "Compacted"));
    if (ev.blocked) frag.appendChild(el("span", "badge badge-danger", "Blocked"));
    if (ev.redacted) frag.appendChild(el("span", "badge badge-warn", "Redacted " + ev.redactions));
    if (ev.schema) frag.appendChild(el("span", "badge badge-info", "Schema"));
    if (!ev.compacted && !ev.blocked && !ev.redacted && !ev.schema) {
      frag.appendChild(el("span", "badge", "Pass"));
    }
    return frag;
  }

  function matchesFilter(ev, filter) {
    switch (filter) {
      case "compacted":
        return Boolean(ev.compacted);
      case "blocked":
        return Boolean(ev.blocked);
      case "redacted":
        return Boolean(ev.redacted);
      case "schema":
        return Boolean(ev.schema);
      default:
        return true;
    }
  }

  function renderKpis(s) {
    els.dryRunBadge.hidden = !s.dry_run;
    els.savedPct.textContent = fmtPct(s.saved_pct);
    els.savedSub.textContent = plural(s.tokens_saved, "token", "tokens") + " saved";
    els.beforeAfter.textContent = fmtNum(s.tokens_before) + " \u2192 " + fmtNum(s.tokens_after);
    els.upstream.textContent =
      fmtNum(s.tokens_upstream) + " upstream \u00b7 " + plural(s.spills, "spill", "spills");
    els.schema.textContent = fmtNum(s.schema_tokens);
    els.schemaSub.textContent =
      plural(s.schema_tools_count, "tool", "tools") + " in tools/list";
    els.security.textContent = fmtNum(s.blocked) + " / " + fmtNum(s.redactions);
    const hiddenCount = (s.hidden_tools || []).length;
    els.securitySub.textContent = plural(hiddenCount, "hidden tool", "hidden tools");
  }

  function renderTools(tools) {
    els.toolsCount.textContent = plural(tools.length, "tool", "tools");
    els.toolsList.replaceChildren();
    if (!tools.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(el("div", "empty-state-title", "No tool calls yet"));
      empty.appendChild(el("div", "", "Tool token usage and latency will appear here."));
      els.toolsList.appendChild(empty);
      return;
    }

    const maxBefore = tools.reduce(
      (max, t) => (t.tokens_before > max ? t.tokens_before : max),
      1
    );
    for (const t of tools) {
      const row = el("div", "tool-row");

      const top = el("div", "tool-top");
      top.appendChild(el("span", "tool-name mono", t.name));
      top.appendChild(
        el(
          "span",
          "tool-tokens mono",
          fmtNum(t.tokens_before) + " \u2192 " + fmtNum(t.tokens_after)
        )
      );
      row.appendChild(top);

      const track = el("div", "bar-track");
      const totalPct = Math.min(100, (t.tokens_before / maxBefore) * 100);
      const afterPct = Math.min(totalPct, (t.tokens_after / maxBefore) * 100);
      const savedPct = Math.max(0, totalPct - afterPct);

      const fillAfter = el("div", "bar-fill-after");
      fillAfter.style.width = afterPct.toFixed(2) + "%";
      const fillSaved = el("div", "bar-fill-saved");
      fillSaved.style.width = savedPct.toFixed(2) + "%";
      track.appendChild(fillAfter);
      track.appendChild(fillSaved);
      row.appendChild(track);

      const meta = el("div", "tool-meta mono");
      meta.appendChild(el("span", "", plural(t.calls, "call", "calls")));
      meta.appendChild(el("span", "", "avg " + fmtNum(t.avg_latency_ms) + "ms"));
      if (t.saved_pct > 0) {
        meta.appendChild(el("span", "tool-saved", "-" + fmtPct(t.saved_pct)));
      }
      row.appendChild(meta);

      els.toolsList.appendChild(row);
    }
  }

  function renderSchema(schema, totalTokens) {
    els.schemaCount.textContent = plural(totalTokens, "token", "tokens");
    els.schemaList.replaceChildren();
    if (!schema || !schema.length) {
      els.schemaList.appendChild(
        el("div", "empty-state", "Waiting for tools/list response.")
      );
      return;
    }
    for (const item of schema) {
      const row = el("div", "schema-row");
      row.appendChild(el("span", "schema-name mono", item.name));
      row.appendChild(el("span", "schema-val mono", fmtNum(item.tokens) + " tok"));
      els.schemaList.appendChild(row);
    }
  }

  function renderStream() {
    const visible = state.events.filter((ev) => matchesFilter(ev, state.filter));
    els.streamCount.textContent = plural(visible.length, "event", "events");
    els.streamList.replaceChildren();

    if (!visible.length) {
      const empty = el("div", "empty-state");
      if (state.events.length === 0) {
        empty.appendChild(el("div", "empty-state-title", "Waiting for MCP traffic"));
        empty.appendChild(
          el("div", "", "JSON-RPC tool calls, schema lists, blocks, and spills will stream here live.")
        );
      } else {
        empty.appendChild(el("div", "empty-state-title", "No matching events"));
        empty.appendChild(el("div", "", "Switch filter to see other recorded events."));
      }
      els.streamList.appendChild(empty);
      return;
    }

    for (const ev of visible) {
      const btn = el("button", "event-row");
      btn.type = "button";
      btn.addEventListener("click", () => openModal(ev));

      btn.appendChild(el("span", "event-time mono", fmtTime(ev.ts_ms)));

      const main = el("div", "event-main");
      const titleLine = el("div", "event-title-line");
      titleLine.appendChild(el("span", "event-name mono", ev.tool || ev.method));
      const badges = el("span", "event-badges");
      badges.appendChild(makeEventBadges(ev));
      titleLine.appendChild(badges);
      main.appendChild(titleLine);

      if (ev.note) {
        main.appendChild(el("div", "event-note", ev.note));
      } else if (ev.spills > 0 || ev.minified > 0) {
        const parts = [];
        if (ev.spills > 0) parts.push(ev.spills + " spilled");
        if (ev.minified > 0) parts.push(ev.minified + " minified");
        main.appendChild(el("div", "event-note mono", parts.join(" \u00b7 ")));
      }
      btn.appendChild(main);

      const metrics = el("div", "event-metrics mono");
      const saved = Math.max(0, (ev.tokens_before || 0) - (ev.tokens_after || 0));
      const deltaClass = saved > 0 ? "event-delta event-delta-saved" : "event-delta";
      metrics.appendChild(
        el(
          "span",
          deltaClass,
          fmtNum(ev.tokens_before) + " \u2192 " + fmtNum(ev.tokens_after)
        )
      );
      if (ev.latency_ms !== null && ev.latency_ms !== undefined) {
        metrics.appendChild(el("span", "event-latency", fmtNum(ev.latency_ms) + "ms"));
      }
      btn.appendChild(metrics);

      const hint = el(
        "span",
        "event-hint mono",
        ev.before_preview || ev.after_preview ? "Diff \u203a" : "Info \u203a"
      );
      hint.setAttribute("aria-hidden", "true");
      btn.appendChild(hint);

      els.streamList.appendChild(btn);
    }
  }

  function openModal(ev) {
    state.activeEventId = ev.id;
    els.modalTitle.textContent = ev.tool ? ev.tool + " (" + ev.method + ")" : ev.method;
    els.modalBadges.replaceChildren(makeEventBadges(ev));

    const saved = Math.max(0, (ev.tokens_before || 0) - (ev.tokens_after || 0));
    const pct = ev.tokens_before > 0 ? (saved * 100) / ev.tokens_before : 0;
    const metaParts = [
      "Time: " + fmtTime(ev.ts_ms),
      "Tokens: " + fmtNum(ev.tokens_before) + " \u2192 " + fmtNum(ev.tokens_after) + " (-" + fmtPct(pct) + ")",
    ];
    if (ev.latency_ms !== null && ev.latency_ms !== undefined) {
      metaParts.push("Latency: " + fmtNum(ev.latency_ms) + "ms");
    }
    if (ev.spills > 0) metaParts.push("Spills: " + fmtNum(ev.spills));
    if (ev.redactions > 0) metaParts.push("Redactions: " + fmtNum(ev.redactions));

    els.modalMeta.replaceChildren();
    for (const part of metaParts) {
      els.modalMeta.appendChild(el("span", "", part));
    }

    if (ev.note) {
      els.modalNote.textContent = ev.note;
      els.modalNote.hidden = false;
    } else {
      els.modalNote.hidden = true;
    }

    const hasPreview = Boolean(ev.before_preview || ev.after_preview);
    els.modalDiff.hidden = !hasPreview;
    els.modalNoPreview.hidden = hasPreview;
    if (hasPreview) {
      els.modalBeforeTokens.textContent = fmtNum(ev.tokens_before) + " tok";
      els.modalAfterTokens.textContent = fmtNum(ev.tokens_after) + " tok";
      els.modalBefore.textContent = ev.before_preview || "(empty)";
      els.modalAfter.textContent = ev.after_preview || "(empty)";
    }

    els.modalBackdrop.hidden = false;
    els.modalClose.focus();
  }

  function closeModal() {
    state.activeEventId = null;
    els.modalBackdrop.hidden = true;
  }

  function applyStats(data) {
    state.stats = data;
    const snapEvents = Array.isArray(data.events) ? data.events : [];
    const maxSnapId = snapEvents.reduce((max, ev) => (ev.id > max ? ev.id : max), 0);
    // Preserve newer live SSE events that arrived while this /api/stats fetch was in flight.
    const newerLive = state.events.filter((ev) => ev.id > maxSnapId);
    state.events = newerLive.concat(snapEvents).slice(0, MAX_EVENTS);
    renderKpis(data);
    renderTools(data.tools || []);
    renderSchema(data.schema || [], data.schema_tokens || 0);
    renderStream();
  }

  async function fetchStats() {
    const seq = ++state.statsSeq;
    if (state.statsAbort) {
      state.statsAbort.abort();
    }
    const ctrl = new AbortController();
    state.statsAbort = ctrl;
    const headers = {};
    if (authToken) {
      headers["X-Mcpdiet-Token"] = authToken;
    }
    try {
      const resp = await fetch("/api/stats", {
        cache: "no-store",
        signal: ctrl.signal,
        headers,
      });
      if (seq !== state.statsSeq) return;
      if (resp.status === 401) {
        setConnStatus("reconnecting", "Auth required");
        return;
      }
      if (!resp.ok) return;
      const data = await resp.json();
      if (seq !== state.statsSeq) return;
      applyStats(data);
    } catch (err) {
      if (err && err.name === "AbortError") return;
      // EventSource status handles disconnect feedback.
    } finally {
      if (state.statsAbort === ctrl) {
        state.statsAbort = null;
      }
    }
  }

  function scheduleStatsRefresh() {
    if (state.statsTimer) return;
    state.statsTimer = setTimeout(() => {
      state.statsTimer = null;
      fetchStats();
    }, 150);
  }

  async function fetchSseTicket() {
    const resp = await fetch("/api/sse-ticket", {
      method: "POST",
      cache: "no-store",
      headers: { "X-Mcpdiet-Token": authToken },
    });
    if (resp.status === 401) {
      setConnStatus("reconnecting", "Auth required");
      return null;
    }
    if (!resp.ok) return null;
    const data = await resp.json();
    return typeof data.ticket === "string" && data.ticket ? data.ticket : null;
  }

  function scheduleSseReconnect() {
    if (state.sseReconnectTimer) return;
    state.sseReconnectTimer = setTimeout(() => {
      state.sseReconnectTimer = null;
      connectSse();
    }, 1500);
  }

  async function connectSse() {
    if (state.sseSource) {
      state.sseSource.close();
      state.sseSource = null;
    }
    let sseUrl = "/api/events";
    if (authToken) {
      try {
        const ticket = await fetchSseTicket();
        if (!ticket) {
          scheduleSseReconnect();
          return;
        }
        sseUrl = "/api/events?ticket=" + encodeURIComponent(ticket);
      } catch (_) {
        setConnStatus("reconnecting", "Reconnecting");
        scheduleSseReconnect();
        return;
      }
    }
    const es = new EventSource(sseUrl);
    state.sseSource = es;
    es.addEventListener("open", () => {
      setConnStatus("live", "Live");
    });
    es.addEventListener("error", () => {
      setConnStatus("reconnecting", "Reconnecting");
      if (authToken) {
        // Tickets are single-use: close so the browser does not replay the consumed ticket.
        es.close();
        if (state.sseSource === es) state.sseSource = null;
        scheduleSseReconnect();
      }
    });
    es.addEventListener("call", (e) => {
      try {
        const ev = JSON.parse(e.data);
        if (!state.events.some((existing) => existing.id === ev.id)) {
          state.events.unshift(ev);
          if (state.events.length > MAX_EVENTS) state.events.length = MAX_EVENTS;
          renderStream();
        }
        scheduleStatsRefresh();
      } catch (_) {
        scheduleStatsRefresh();
      }
    });
    es.addEventListener("resync", () => {
      fetchStats();
    });
  }

  for (const btn of els.filterBtns) {
    btn.addEventListener("click", () => {
      state.filter = btn.dataset.filter || "all";
      for (const other of els.filterBtns) {
        const active = other === btn;
        other.classList.toggle("is-active", active);
        other.setAttribute("aria-selected", active ? "true" : "false");
      }
      renderStream();
    });
  }

  els.modalClose.addEventListener("click", closeModal);
  els.modalBackdrop.addEventListener("click", (e) => {
    if (e.target === els.modalBackdrop) closeModal();
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && !els.modalBackdrop.hidden) {
      closeModal();
    }
  });

  fetchStats();
  connectSse();
})();
