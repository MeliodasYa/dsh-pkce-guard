/**
 * dsh-pkce-guard — Browser UI (Apple HIG PKCE Guard Workbench, zero external deps).
 */
window.__ModuleLoader__.load({
  id: "dsh-pkce-guard",
  factory: (require) => {
    const React = require("react");
    const { useState, useEffect, useCallback } = React;
    const h = React.createElement;

    const PANEL_ID = "dsh-pkce-guard-panel";
    const SIDE_ID = "dsh-pkce-guard-side";
    const API_BASE = "/dsh-pkce-guard/api";
    const STYLE_ID = "dsh-pkce-guard-style";

    const I18N = {
      "en": {
        "filesScanned": "Files",
        "critical": "Critical",
        "liveAlerts": "Live Alerts",
        "scanning": "Auditing...",
        "title": "PKCE Guard",
        "subtitle": "Implicit Flow · Plain/No PKCE · Missing State · Loose Redirect · Unverified ID Token",
        "auditTab": "OAuth Risks",
        "guardTab": "S256 Flow Gen",
        "hits": "OAuth Risks",
        "scanBtn": "Audit OAuth/OIDC",
        "genBtn": "Generate S256 Flow",
        "noScan": "Click Audit OAuth/OIDC to catch missing S256 PKCE, CSRF state bypasses, and loose redirect checks.",
        "cleanMsg": "OAuth 2.1 / OIDC endpoints enforce S256 PKCE, state checks, and strict redirects."
      },
      "zh": {
        "filesScanned": "已扫文件",
        "critical": "高危",
        "liveAlerts": "写入告警",
        "scanning": "正在审计...",
        "title": "PKCE Guard OAuth/OIDC 防护",
        "subtitle": "隐式流令牌 · 缺失/明文 PKCE · 缺 State 防护 · 宽松回调匹配 · 未验签 ID Token",
        "auditTab": "认证风险",
        "guardTab": "S256 流程生成",
        "hits": "认证风险",
        "scanBtn": "审计 OAuth/OIDC",
        "genBtn": "生成 S256 安全流",
        "noScan": "点击「审计 OAuth/OIDC」，抓出缺失 PKCE、缺少 state 校验与宽松回调地址匹配的隐患。",
        "cleanMsg": "未发现隐式流令牌、PKCE 降级、缺失 state 或未验签 ID Token 问题！"
      }
    };

    const CSS = `
.pk-root { --pk-bg:#f5f5f7; --pk-surface:#ffffff; --pk-glass:rgba(255,255,255,0.78); --pk-fill:rgba(118,118,128,0.12); --pk-border:rgba(60,60,67,0.12); --pk-text:#1d1d1f; --pk-text-2:rgba(29,29,31,0.68); --pk-blue:#0071e3; --pk-green:#248a3d; --pk-red:#d70015; --pk-red-tint:rgba(255,59,48,0.14); --pk-font:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC",sans-serif; --pk-mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace; font-family:var(--pk-font); color:var(--pk-text); background:var(--pk-bg); height:100%; display:flex; flex-direction:column; overflow:hidden; -webkit-font-smoothing:antialiased; }
html.dark .pk-root,[data-theme="dark"] .pk-root,[data-color-mode="dark"] .pk-root { --pk-bg:#000000; --pk-surface:#1c1c1e; --pk-glass:rgba(28,28,30,0.78); --pk-fill:rgba(118,118,128,0.24); --pk-border:rgba(255,255,255,0.12); --pk-text:#f5f5f7; --pk-text-2:rgba(245,245,247,0.70); --pk-blue:#0a84ff; --pk-green:#30d158; --pk-red:#ff453a; --pk-red-tint:rgba(255,69,58,0.18); }
@media (prefers-color-scheme:dark) { .pk-root { --pk-bg:#000000; --pk-surface:#1c1c1e; --pk-glass:rgba(28,28,30,0.78); --pk-fill:rgba(118,118,128,0.24); --pk-border:rgba(255,255,255,0.12); --pk-text:#f5f5f7; --pk-text-2:rgba(245,245,247,0.70); --pk-blue:#0a84ff; --pk-green:#30d158; --pk-red:#ff453a; --pk-red-tint:rgba(255,69,58,0.18); } }
.pk-num { font-variant-numeric:tabular-nums; }
.pk-bar { display:flex; align-items:center; justify-content:space-between; gap:10px; padding:12px 16px; background:var(--pk-glass); backdrop-filter:blur(20px) saturate(180%); border-bottom:1px solid var(--pk-border); flex-wrap:wrap; }
.pk-seg { display:inline-flex; padding:2px; gap:2px; background:var(--pk-fill); border-radius:10px; }
.pk-seg button { border:0; background:transparent; color:var(--pk-text-2); font-size:12px; font-weight:500; padding:4px 10px; border-radius:8px; cursor:pointer; }
.pk-seg button[aria-selected="true"] { background:var(--pk-surface); color:var(--pk-text); box-shadow:0 1px 3px rgba(0,0,0,0.12); }
.pk-btn { border:0; border-radius:9999px; font-size:12px; font-weight:500; padding:6px 13px; cursor:pointer; background:var(--pk-fill); color:var(--pk-text); }
.pk-btn-primary { background:var(--pk-blue); color:#fff; }
.pk-body { flex:1; overflow-y:auto; padding:14px 16px; display:flex; flex-direction:column; gap:12px; }
.pk-bento { display:grid; grid-template-columns:repeat(auto-fit,minmax(135px,1fr)); gap:10px; }
.pk-card { background:var(--pk-surface); border:1px solid var(--pk-border); border-radius:14px; padding:13px 15px; }
.pk-kpi-label { font-size:11px; color:var(--pk-text-2); font-weight:500; }
.pk-kpi-val { font-size:21px; font-weight:600; letter-spacing:-0.025em; margin-top:3px; }
.pk-pill { display:inline-flex; align-items:center; gap:6px; padding:3px 9px; border-radius:9999px; font-size:11px; font-weight:600; border:1px solid var(--pk-border); background:var(--pk-fill); cursor:pointer; }
.pk-badge { display:inline-flex; align-items:center; padding:2px 8px; border-radius:9999px; font-size:11px; font-weight:600; }
.pk-area { width:100%; min-height:110px; box-sizing:border-box; background:var(--pk-fill); border:1px solid transparent; border-radius:10px; padding:9px 11px; color:var(--pk-text); font-family:var(--pk-mono); font-size:12px; outline:none; resize:vertical; }
`;

    function ensureStyle() { if (typeof document !== "undefined" && !document.getElementById(STYLE_ID)) { const el = document.createElement("style"); el.id = STYLE_ID; el.textContent = CSS; document.head.appendChild(el); } }
    function GlyphIcon({ size = 18 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.75, strokeLinecap: "round", strokeLinejoin: "round" },
        h("path", { d: "M12 3L19 6L19 12L12 21L5 12L5 6L12 3M9.5 11.5L11.5 13.5L15 9.5" })
      );
    }
    async function apiFetch(route, opts = {}) { const res = await fetch(`${API_BASE}${route}`, { headers: { "Content-Type": "application/json", ...(opts.headers || {}) }, ...opts }); return res.json(); }
    class ErrorBoundary extends React.Component {
      constructor(props) { super(props); this.state = { error: null }; }
      static getDerivedStateFromError(error) { return { error }; }
      render() { return this.state.error ? h("div", { className: "pk-root", style: { padding: 16 } }, String(this.state.error.message || this.state.error)) : this.props.children; }
    }

    function MainPanel({ defaultLang = "zh" }) {
      const [lang, setLang] = useState(defaultLang);
      const t = I18N[lang] || I18N.en;
      const [tab, setTab] = useState("audit");
      const [state, setState] = useState(null);
      const [scan, setScan] = useState(null);
      const [ifaceIn, setIfaceIn] = useState("issuer=https://auth.example.com clientId=web-client redirectUri=https://app.example.com/oauth/callback");
      const [gRes, setGRes] = useState(null);
      const [busy, setBusy] = useState(false);

      useEffect(() => { ensureStyle(); }, []);
      const refresh = useCallback(async () => { try { const r = await apiFetch("/state"); if (r?.ok) { setState(r); if (r.lastScan) setScan(r.lastScan); } } catch {} }, []);
      useEffect(() => { refresh(); }, [refresh]);

      async function runScan() { setBusy(true); try { const r = await apiFetch("/scan", { method: "POST", body: JSON.stringify({}) }); if (r?.ok) setScan(r); } finally { setBusy(false); } }
      async function genGuard() { setBusy(true); try { setGRes(await apiFetch("/generate", { method: "POST", body: JSON.stringify({ input: ifaceIn }) })); } finally { setBusy(false); } }

      return h("div", { className: "pk-root" },
        h("div", { className: "pk-bar" },
          h("div", { style: { display: "flex", alignItems: "center", gap: 10 } }, h(GlyphIcon, { size: 19 }),
            h("div", null, h("div", { style: { fontSize: 14, fontWeight: 600, letterSpacing: "-0.02em" } }, t.title), h("div", { style: { fontSize: 11, color: "var(--pk-text-2)" } }, t.subtitle))
          ),
          h("div", { style: { display: "flex", alignItems: "center", gap: 8 } },
            h("div", { className: "pk-seg" },
              h("button", { "aria-selected": tab === "audit", onClick: () => setTab("audit") }, t.auditTab),
              h("button", { "aria-selected": tab === "guard", onClick: () => setTab("guard") }, t.guardTab)
            ),
            h("button", { className: "pk-btn", onClick: () => setLang(lang === "zh" ? "en" : "zh") }, lang === "zh" ? "EN" : "中文"),
            h("button", { className: "pk-btn pk-btn-primary", disabled: busy, onClick: runScan }, busy ? t.scanning : t.scanBtn)
          )
        ),
        h("div", { className: "pk-body" },
          h("div", { className: "pk-bento pk-num" },
            h("div", { className: "pk-card" }, h("div", { className: "pk-kpi-label" }, t.filesScanned), h("div", { className: "pk-kpi-val" }, scan?.filesScanned ?? 0)),
            h("div", { className: "pk-card" }, h("div", { className: "pk-kpi-label" }, t.hits), h("div", { className: "pk-kpi-val", style: { color: (scan?.totalFindings || 0) > 0 ? "var(--pk-red)" : "var(--pk-green)" } }, scan?.totalFindings ?? 0)),
            h("div", { className: "pk-card" }, h("div", { className: "pk-kpi-label" }, t.critical), h("div", { className: "pk-kpi-val", style: { color: (scan?.criticalCount || 0) > 0 ? "var(--pk-red)" : "var(--pk-text)" } }, scan?.criticalCount ?? 0)),
            h("div", { className: "pk-card" }, h("div", { className: "pk-kpi-label" }, t.liveAlerts), h("div", { className: "pk-kpi-val" }, state?.liveAlerts?.length ?? 0))
          ),
          tab === "audit" && (!scan ? h("div", { className: "pk-card", style: { color: "var(--pk-text-2)", fontSize: 13 } }, t.noScan)
            : scan.totalFindings === 0 ? h("div", { className: "pk-card", style: { color: "var(--pk-green)", fontSize: 13, fontWeight: 500 } }, t.cleanMsg)
            : h("div", { style: { display: "flex", flexDirection: "column", gap: 8 } },
                ...scan.findings.slice(0, 60).map((f, idx) => h("div", { key: idx, className: "pk-card" },
                  h("div", { style: { display: "flex", justifyContent: "space-between", alignItems: "center" } },
                    h("span", { style: { fontFamily: "var(--pk-mono)", fontWeight: 600, fontSize: 12.5 } }, `${f.file}:${f.line}:${f.column}`),
                    h("span", { className: "pk-badge", style: { background: "var(--pk-red-tint)", color: "var(--pk-red)" } }, `${f.severity} · ${f.ruleId}`)
                  ),
                  h("div", { style: { fontSize: 12, color: "var(--pk-text-2)", marginTop: 4 } }, f.message),
                  h("div", { style: { fontSize: 11.5, color: "var(--pk-green)", marginTop: 4 } }, f.fixHint)
                )))),
          tab === "guard" && h("div", { className: "pk-card", style: { display: "flex", flexDirection: "column", gap: 10 } },
            h("textarea", { className: "pk-area", value: ifaceIn, onChange: (e) => setIfaceIn(e.target.value) }),
            h("div", null, h("button", { className: "pk-btn pk-btn-primary", disabled: busy, onClick: genGuard }, t.genBtn)),
            gRes && h("pre", { style: { fontFamily: "var(--pk-mono)", fontSize: 11.5, background: "var(--pk-fill)", padding: "8px 10px", borderRadius: 10, margin: 0, overflowX: "auto" } }, gRes.code || JSON.stringify(gRes, null, 2))
          )
        )
      );
    }

    function HeaderPill({ onClick }) {
      const [scan, setScan] = useState(null);
      useEffect(() => { ensureStyle(); let a = true; const l = async () => { try { const r = await apiFetch("/state"); if (a && r?.ok) setScan(r.lastScan); } catch {} }; l(); const t = setInterval(l, 15000); return () => { a = false; clearInterval(t); }; }, []);
      const c = scan?.totalFindings ?? 0;
      return h("button", { className: "pk-pill pk-num", onClick, title: "Open PKCE Guard" },
        h("span", { style: { width: 7, height: 7, borderRadius: "50%", background: !scan ? "#8e8e93" : c > 0 ? "#ff3b30" : "#34c759", display: "inline-block" } }),
        h("span", null, scan ? `PKCE · ${c} risks` : "PKCE · Ready")
      );
    }

    function apply(ctx) {
      const lang = String(ctx?.locale?.current || (typeof navigator !== "undefined" ? navigator.language : "zh")).toLowerCase().startsWith("zh") ? "zh" : "en";
      const wrap = () => () => h(ErrorBoundary, null, h(MainPanel, { defaultLang: lang }));
      try {
        ctx.slots?.inject?.("main", function* () { yield ctx.slots.register({ name: "main", key: PANEL_ID }, wrap()); });
        ctx.slots?.inject?.("sidebar.panellist", () => ctx.slots.register({ name: "sidebar.panellist", id: PANEL_ID, order: 91, label: () => "PKCE Guard" }, () => h(GlyphIcon, { size: 18 })));
      } catch {}
      try {
        ctx.effect?.(() => ctx.sidebarRightTabs?.register?.({
          id: SIDE_ID, kind: SIDE_ID, priority: "extension", title: () => "PKCE Guard",
          guide: [{ id: "pkguide", order: 81, title: () => "PKCE Guard", description: () => "OAuth 2.1 & OIDC PKCE Auditor" }],
        }), "dsh-pkce-guard: side tab");
        ctx.slots?.inject?.("sidebar.right.pane.tab", () => ctx.slots.register({ name: "sidebar.right.pane.tab", key: SIDE_ID }, wrap()));
        ctx.slots?.inject?.("conversation.session.header.utilities", () => ctx.slots.register({ name: "conversation.session.header.utilities", id: "dsh-pkce-guard-hdr", order: 63 }, () =>
          h(HeaderPill, { onClick: () => ctx.sidebarRight?.open?.({ kind: SIDE_ID }) || ctx.layout?.openPanel?.(PANEL_ID) })
        ));
      } catch {}
    }

    return { apply, inject: ["slots", "locale", "sidebarRightTabs", "sidebarRight", "layout"] };
  },
});
