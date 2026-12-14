// 리치온 경제 스터디 — Cloudflare Workers + D1
// 지수 자동 수집(매시 정각) · 기사 공유 · 댓글 · 기록 보관 · 멤버 전용 로그인

const SITE_NAME = "리치온 경제 스터디";

// ───────── 지표 목록 ─────────
// 시장 지표: Yahoo Finance 차트 데이터(무료, 키 없음, 비공식이라 가끔 막힐 수 있음)
const MARKETS = [
  { key: "kospi", sym: "^KS11", name: "코스피", digits: 2 },
  { key: "kosdaq", sym: "^KQ11", name: "코스닥", digits: 2 },
  { key: "nasdaq", sym: "^IXIC", name: "나스닥", digits: 2 },
  { key: "sp500", sym: "^GSPC", name: "S&P 500", digits: 2 },
  { key: "usdkrw", sym: "KRW=X", name: "달러/원", unit: "원", digits: 2 },
  { key: "jpykrw", sym: "JPYKRW=X", name: "엔/원 (100엔)", unit: "원", mult: 100, digits: 2 },
  { key: "wti", sym: "CL=F", name: "WTI 유가", unit: "$", digits: 2 },
  { key: "gold", sym: "GC=F", name: "금 (온스)", unit: "$", digits: 1 },
  { key: "vix", sym: "^VIX", name: "VIX 공포지수", digits: 2 },
];

// 미국 경제지표: 미국 노동통계국(BLS) 공개 API (무료, 키 없음, 하루 25회 제한 → 12시간마다 1회만 호출)
const BLS_SERIES = {
  CPI_NSA: "CUUR0000SA0", // CPI 원지수(전년비 계산용)
  CPI_SA: "CUSR0000SA0", // CPI 계절조정(전월비 계산용)
  PAYROLL: "CES0000000001", // 비농업 고용(천 명)
  UNRATE: "LNS14000000", // 실업률(%)
};

// ───────── 공통 유틸 ─────────
const enc = new TextEncoder();
const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const randHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const nowIso = () => new Date().toISOString();

function kstDate(d = new Date()) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Seoul", year: "numeric", month: "2-digit", day: "2-digit" }).format(d);
}
function kstTime(iso) {
  const d = new Date(iso);
  const p = new Intl.DateTimeFormat("ko-KR", {
    timeZone: "Asia/Seoul", month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false,
  }).format(d);
  return p;
}
function dateInTz(tsSec, tz) {
  return new Intl.DateTimeFormat("en-CA", { timeZone: tz || "UTC", year: "numeric", month: "2-digit", day: "2-digit" }).format(
    new Date(tsSec * 1000)
  );
}
function fmtNum(v, digits = 2) {
  if (v == null || isNaN(v)) return "-";
  return Number(v).toLocaleString("ko-KR", { minimumFractionDigits: digits, maximumFractionDigits: digits });
}
function isHttpUrl(s) {
  try {
    const u = new URL(s);
    return u.protocol === "http:" || u.protocol === "https:";
  } catch {
    return false;
  }
}
function multiline(s) {
  return esc(s).replace(/\n/g, "<br>");
}

// ───────── 비밀번호 / 세션 ─────────
// 무료 요금제의 CPU 시간 제한(요청당 10ms)에 맞춰 반복 횟수를 정했어요.
// 예전 방식(10만 회)으로 저장된 비밀번호도 로그인되고, 로그인할 때 새 방식으로 바뀌어요.
const PW_ITER = 10000;
async function hashPassword(pw, saltHex, iterations = PW_ITER) {
  const salt = saltHex || randHex(16);
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations },
    key,
    256
  );
  return { hash: hex(bits), salt };
}
async function makeHash(pw) {
  const { hash, salt } = await hashPassword(pw);
  return { hash: "v2$" + hash, salt };
}
async function verifyPassword(pw, row) {
  if (row.pw_hash.startsWith("v2$")) {
    const { hash } = await hashPassword(pw, row.pw_salt);
    return { ok: safeEqual("v2$" + hash, row.pw_hash), legacy: false };
  }
  const { hash } = await hashPassword(pw, row.pw_salt, 100000);
  return { ok: safeEqual(hash, row.pw_hash), legacy: true };
}
function safeEqual(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
function getCookie(req, name) {
  const c = req.headers.get("Cookie") || "";
  for (const part of c.split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return decodeURIComponent(v.join("="));
  }
  return null;
}
const SESSION_DAYS = 30;
function sessionCookie(token, maxAge) {
  return `sid=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
async function currentUser(req, env) {
  const token = getCookie(req, "sid");
  if (!token) return null;
  const row = await env.DB.prepare(
    "SELECT u.id, u.username, u.name, u.is_admin, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?"
  )
    .bind(token)
    .first();
  if (!row || row.expires_at < Date.now()) return null;
  return row;
}

// ───────── DB 스키마 (처음 실행 때 자동 생성) ─────────
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  await env.DB.batch([
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
      pw_hash TEXT NOT NULL, pw_salt TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS articles (
      id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, url TEXT NOT NULL, title TEXT NOT NULL,
      summary TEXT, opinion TEXT, created_at TEXT NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS comments (
      id INTEGER PRIMARY KEY AUTOINCREMENT, article_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
      body TEXT NOT NULL, created_at TEXT NOT NULL)`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS quotes (
      key TEXT NOT NULL, date TEXT NOT NULL, value REAL NOT NULL, updated_at TEXT NOT NULL, PRIMARY KEY (key, date))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS macro (
      series TEXT NOT NULL, period TEXT NOT NULL, value REAL NOT NULL, PRIMARY KEY (series, period))`),
    env.DB.prepare(`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_comments_article ON comments(article_id)`),
    env.DB.prepare(`CREATE INDEX IF NOT EXISTS idx_articles_created ON articles(created_at)`),
  ]);
  // 지표 글 기능용 칸 (이미 있으면 그냥 넘어가요)
  for (const [t, col] of [["articles", "kind TEXT NOT NULL DEFAULT 'article'"], ["articles", "ind_key TEXT"], ["articles", "ind_snapshot TEXT"], ["articles", "updated_at TEXT"], ["comments", "updated_at TEXT"]]) {
    try { await env.DB.prepare(`ALTER TABLE ${t} ADD COLUMN ${col}`).run(); } catch {}
  }
  schemaReady = true;
}
async function getMeta(env, key) {
  const r = await env.DB.prepare("SELECT value FROM meta WHERE key = ?").bind(key).first();
  return r ? r.value : null;
}
async function setMeta(env, key, value) {
  await env.DB.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
    .bind(key, String(value))
    .run();
}

// ───────── 데이터 수집 ─────────
async function fetchMarket(env, m, have = 0) {
  const range = have < 20 ? "6mo" : "1mo"; // 처음엔 6개월치를 채워 넣어요
  const url = `https://query1.finance.yahoo.com/v8/finance/chart/${encodeURIComponent(m.sym)}?range=${range}&interval=1d`;
  const res = await fetch(url, { headers: { "User-Agent": "Mozilla/5.0 (econ-club)", Accept: "application/json" } });
  if (!res.ok) throw new Error(`${m.name}: HTTP ${res.status}`);
  const data = await res.json();
  const r = data?.chart?.result?.[0];
  if (!r) throw new Error(`${m.name}: 데이터 없음`);
  const tz = r.meta?.exchangeTimezoneName;
  const ts = r.timestamp || [];
  const closes = r.indicators?.quote?.[0]?.close || [];
  const mult = m.mult || 1;
  const rows = new Map();
  ts.forEach((t, i) => {
    if (closes[i] != null) rows.set(dateInTz(t, tz), closes[i] * mult);
  });
  // 오늘(장중) 값은 현재가로 덮어써요
  if (r.meta?.regularMarketPrice != null && r.meta?.regularMarketTime) {
    rows.set(dateInTz(r.meta.regularMarketTime, tz), r.meta.regularMarketPrice * mult);
  }
  const stamp = nowIso();
  const stmts = [...rows].map(([date, value]) =>
    env.DB.prepare(
      "INSERT INTO quotes (key, date, value, updated_at) VALUES (?, ?, ?, ?) ON CONFLICT(key, date) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"
    ).bind(m.key, date, value, stamp)
  );
  if (stmts.length) await env.DB.batch(stmts);
  return rows.size;
}

async function fetchBls(env) {
  const res = await fetch("https://api.bls.gov/publicAPI/v1/timeseries/data/", {
    method: "POST",
    headers: { "Content-Type": "application/json", "User-Agent": "econ-club" },
    body: JSON.stringify({ seriesid: Object.values(BLS_SERIES) }),
  });
  if (!res.ok) throw new Error(`BLS: HTTP ${res.status}`);
  const data = await res.json();
  if (data.status !== "REQUEST_SUCCEEDED") throw new Error(`BLS: ${(data.message || []).join(" ") || data.status}`);
  const stmts = [];
  for (const s of data.Results?.series || []) {
    for (const d of s.data || []) {
      if (!/^M(0[1-9]|1[0-2])$/.test(d.period)) continue;
      const v = parseFloat(d.value);
      if (isNaN(v)) continue;
      stmts.push(
        env.DB.prepare(
          "INSERT INTO macro (series, period, value) VALUES (?, ?, ?) ON CONFLICT(series, period) DO UPDATE SET value = excluded.value"
        ).bind(s.seriesID, `${d.year}-${d.period.slice(1)}`, v)
      );
    }
  }
  if (stmts.length) await env.DB.batch(stmts);
  return stmts.length;
}

async function updateAll(env, force = false) {
  await ensureSchema(env);
  const log = [];
  // 무료 요금제는 한 번 실행에 외부 요청·DB 조회를 합쳐 50번까지라서 조회 수를 줄여 둬요
  const { results: counts } = await env.DB.prepare("SELECT key, COUNT(*) AS n FROM quotes GROUP BY key").all();
  const have = Object.fromEntries(counts.map((r) => [r.key, r.n]));
  for (const m of MARKETS) {
    try {
      const n = await fetchMarket(env, m, have[m.key] || 0);
      log.push(`✔ ${m.name} (${n}일치)`);
    } catch (e) {
      log.push(`✕ ${e.message}`);
    }
  }
  const last = Number((await getMeta(env, "bls_at")) || 0);
  if (force || Date.now() - last > 12 * 3600 * 1000) {
    try {
      const n = await fetchBls(env);
      await setMeta(env, "bls_at", Date.now());
      log.push(`✔ 미국 CPI·고용 (${n}건)`);
    } catch (e) {
      log.push(`✕ ${e.message}`);
    }
  }
  await setMeta(env, "updated_at", nowIso());
  await setMeta(env, "update_log", log.join("\n"));
  return log;
}

// ───────── 지표 화면용 계산 ─────────
async function marketSummary(env) {
  const out = [];
  for (const m of MARKETS) {
    const { results } = await env.DB.prepare("SELECT date, value FROM quotes WHERE key = ? ORDER BY date DESC LIMIT 30")
      .bind(m.key)
      .all();
    const hist = results.reverse();
    const last = hist[hist.length - 1];
    const prev = hist[hist.length - 2];
    out.push({
      ...m,
      date: last?.date,
      value: last?.value,
      change: last && prev ? last.value - prev.value : null,
      pct: last && prev ? ((last.value - prev.value) / prev.value) * 100 : null,
      hist: hist.map((h) => h.value),
    });
  }
  return out;
}
async function macroRows(env, series, limit = 26) {
  const { results } = await env.DB.prepare("SELECT period, value FROM macro WHERE series = ? ORDER BY period DESC LIMIT ?")
    .bind(series, limit)
    .all();
  return results; // 최신순
}
function prevYearPeriod(p) {
  const [y, m] = p.split("-");
  return `${Number(y) - 1}-${m}`;
}
const MACRO_INDS = [
  { key: "cpi_yoy", name: "미국 CPI (전년비)" },
  { key: "cpi_mom", name: "미국 CPI (전월비)" },
  { key: "payroll", name: "미국 비농업 고용" },
  { key: "unrate", name: "미국 실업률" },
];
const ALL_INDS = [...MARKETS.map((m) => ({ key: m.key, name: m.name })), ...MACRO_INDS];
const SHORT = { kospi: "코스피", kosdaq: "코스닥", nasdaq: "나스닥", sp500: "S&P500", usdkrw: "달러", jpykrw: "엔화", wti: "유가", gold: "금", vix: "VIX", cpi_yoy: "CPI", cpi_mom: "CPI", payroll: "고용", unrate: "실업률" };
const indName = (k) => ALL_INDS.find((i) => i.key === k)?.name || k;

// 글 쓸 때 지표 값을 같이 기록해 두는 문구
async function indicatorSnapshot(env, key) {
  const m = MARKETS.find((x) => x.key === key);
  if (m) {
    const s = (await marketSummary(env)).find((x) => x.key === key);
    if (!s || s.value == null) return "";
    const chg = s.pct == null ? "" : ` (${s.pct >= 0 ? "+" : ""}${s.pct.toFixed(2)}%)`;
    return `${m.unit === "$" ? "$" : ""}${fmtNum(s.value, m.digits)}${m.unit && m.unit !== "$" ? m.unit : ""}${chg} · ${s.date}`;
  }
  const x = (await macroSummary(env)).find((i) => i.key === key);
  return x ? `${x.text} · ${x.period} 기준` : "";
}

async function macroSummary(env) {
  const nsa = await macroRows(env, BLS_SERIES.CPI_NSA);
  const sa = await macroRows(env, BLS_SERIES.CPI_SA, 3);
  const pay = await macroRows(env, BLS_SERIES.PAYROLL, 3);
  const un = await macroRows(env, BLS_SERIES.UNRATE, 3);
  const map = new Map(nsa.map((r) => [r.period, r.value]));
  const yoy = (p) => (map.has(p) && map.has(prevYearPeriod(p)) ? (map.get(p) / map.get(prevYearPeriod(p)) - 1) * 100 : null);
  const items = [];
  if (nsa[0]) {
    const p0 = nsa[0].period;
    const p1 = nsa[1]?.period;
    const y0 = yoy(p0);
    const y1 = p1 ? yoy(p1) : null;
    items.push({ key: "cpi_yoy", name: "미국 CPI (전년비)", period: p0, text: y0 == null ? "-" : `${y0.toFixed(1)}%`, sub: y1 == null ? "" : `전월 발표 ${y1.toFixed(1)}%` });
  }
  if (sa[0] && sa[1]) {
    const mom = (sa[0].value / sa[1].value - 1) * 100;
    items.push({ key: "cpi_mom", name: "미국 CPI (전월비)", period: sa[0].period, text: `${mom >= 0 ? "+" : ""}${mom.toFixed(1)}%`, sub: "계절조정" });
  }
  if (pay[0] && pay[1]) {
    const d = pay[0].value - pay[1].value;
    const d2 = pay[2] ? pay[1].value - pay[2].value : null;
    items.push({
      key: "payroll",
      name: "미국 비농업 고용",
      period: pay[0].period,
      text: `${d >= 0 ? "+" : ""}${Math.round(d).toLocaleString("ko-KR")}천 명`,
      sub: d2 == null ? "" : `전월 ${d2 >= 0 ? "+" : ""}${Math.round(d2).toLocaleString("ko-KR")}천 명`,
    });
  }
  if (un[0]) {
    items.push({ key: "unrate", name: "미국 실업률", period: un[0].period, text: `${un[0].value.toFixed(1)}%`, sub: un[1] ? `전월 ${un[1].value.toFixed(1)}%` : "" });
  }
  return items;
}
function sparkline(values, up) {
  if (!values || values.length < 2) return "";
  const w = 120, h = 32;
  const min = Math.min(...values), max = Math.max(...values);
  const span = max - min || 1;
  const pts = values.map((v, i) => `${((i / (values.length - 1)) * w).toFixed(1)},${(h - 2 - ((v - min) / span) * (h - 4)).toFixed(1)}`).join(" ");
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><polyline points="${pts}" fill="none" stroke="${up ? "var(--up)" : "var(--down)"}" stroke-width="1.6" vector-effect="non-scaling-stroke"/></svg>`;
}
function postBadge(n) {
  return n ? `<span class="badge">📝 ${n}</span>` : "";
}
function marketCard(m, n = 0) {
  const up = (m.change ?? 0) >= 0;
  const cls = m.change == null ? "" : up ? "up" : "down";
  const sign = m.change == null ? "" : up ? "▲" : "▼";
  return `<a class="card ind" href="/i/${m.key}">
    <div class="ind-name">${esc(m.name)}${postBadge(n)}</div>
    <div class="ind-val">${m.unit === "$" ? "$" : ""}${fmtNum(m.value, m.digits)}${m.unit && m.unit !== "$" ? `<small>${esc(m.unit)}</small>` : ""}</div>
    <div class="ind-chg ${cls}">${m.change == null ? "&nbsp;" : `${sign} ${fmtNum(Math.abs(m.change), m.digits)} (${up ? "+" : ""}${m.pct.toFixed(2)}%)`}</div>
    ${sparkline(m.hist, up)}
    <div class="ind-date">${m.date ? esc(m.date) : "아직 데이터 없음"}</div>
  </a>`;
}
function macroCard(x, n = 0) {
  return `<a class="card ind" href="/i/${x.key}">
    <div class="ind-name">${esc(x.name)}${postBadge(n)}</div>
    <div class="ind-val">${esc(x.text)}</div>
    <div class="ind-chg">${esc(x.sub)}</div>
    <div class="ind-date">${esc(x.period)} 기준</div>
  </a>`;
}

// ───────── 화면 틀 ─────────
const CSS = `
:root{--bg:#f6f7f9;--card:#fff;--text:#1d2129;--muted:#6b7280;--line:#e5e7eb;--brand:#2554c7;--up:#d6293e;--down:#1f6fd1}
@media (prefers-color-scheme:dark){:root{--bg:#121417;--card:#1c1f24;--text:#e8eaed;--muted:#9aa0a6;--line:#2c3036;--brand:#7aa2ff;--up:#ff6b7d;--down:#6aa8ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 -apple-system,BlinkMacSystemFont,"Apple SD Gothic Neo","Malgun Gothic",sans-serif}
a{color:var(--brand);text-decoration:none}
header{background:var(--card);border-bottom:1px solid var(--line);position:sticky;top:0;z-index:5}
.nav{max-width:960px;margin:0 auto;display:flex;align-items:center;gap:14px;padding:10px 16px;flex-wrap:wrap}
.nav .logo{font-weight:700;color:var(--text);margin-right:auto}
@media (max-width:480px){.nav{gap:11px;font-size:14px;padding:10px 12px}.nav .logo{font-size:14px}}
.nav a.on{font-weight:700}
main{max-width:960px;margin:0 auto;padding:16px}
h1{font-size:20px;margin:8px 0 14px}h2{font-size:17px;margin:24px 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:10px}
.ind-name{font-size:13px;color:var(--muted)}.ind-val{font-size:20px;font-weight:700}.ind-val small{font-size:13px;margin-left:2px;font-weight:500}
.ind-chg{font-size:13px;min-height:20px;color:var(--muted)}.ind-chg.up{color:var(--up)}.ind-chg.down{color:var(--down)}
a.ind{color:inherit;display:block}a.ind:active{opacity:.7}.badge{float:right;font-size:11px;color:var(--brand)}
.tag{display:inline-block;font-size:12px;background:var(--bg);border:1px solid var(--line);border-radius:999px;padding:1px 8px;margin-right:6px;color:var(--brand)}
.tabs{display:flex;gap:8px;margin-bottom:12px}.tabs a{flex:1;text-align:center;padding:10px;border:1px solid var(--line);border-radius:10px;background:var(--card);color:var(--text)}.tabs a.on{border-color:var(--brand);color:var(--brand);font-weight:700}
select{width:100%;padding:10px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--text);font:inherit}
.cal{display:grid;grid-template-columns:repeat(7,1fr);gap:3px}.cal .h{font-size:12px;text-align:center;color:var(--muted);padding:4px 0}
.cal a.d{display:block;min-height:74px;background:var(--card);border:1px solid var(--line);border-radius:8px;padding:3px;color:var(--text);overflow:hidden}
.cal a.d.empty{visibility:hidden}.cal a.d.today .n{background:var(--brand);color:#fff;border-radius:999px;padding:0 5px}.cal a.d.sel{border:2px solid var(--brand)}
.cal .n{font-size:12px;font-weight:600}.cal .sun .n{color:var(--up)}.cal .sat .n{color:var(--down)}
.chip{display:block;font-size:10px;line-height:1.35;border-radius:4px;padding:1px 3px;margin-top:2px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.chip .wide{display:none}@media (min-width:700px){.chip .wide{display:inline}}
.chip.art{background:#e8efff;color:#2554c7}.chip.ind{background:#fff0e0;color:#b45309}
@media (prefers-color-scheme:dark){.chip.art{background:#1e2a4a;color:#9db8ff}.chip.ind{background:#3a2a14;color:#f5b25a}}
@media (min-width:700px){.cal a.d{min-height:96px;padding:5px}.chip{font-size:12px}}
.ind-date{font-size:11px;color:var(--muted)}.spark{width:100%;height:32px;display:block;margin:4px 0}
.list{display:flex;flex-direction:column;gap:10px}
.item .t{font-weight:600;font-size:16px}.meta{font-size:12px;color:var(--muted)}
.item p{margin:6px 0 0}
.btn{display:inline-block;background:var(--brand);color:#fff;border:0;border-radius:10px;padding:10px 16px;font-size:15px;cursor:pointer}
.btn.sub{background:transparent;color:var(--brand);border:1px solid var(--line)}.btn.danger{background:transparent;color:var(--up);border:1px solid var(--line);padding:4px 10px;font-size:13px}
form.inline{display:inline}
label{display:block;font-size:13px;color:var(--muted);margin:12px 0 4px}
input,textarea{width:100%;padding:10px;border:1px solid var(--line);border-radius:10px;background:var(--bg);color:var(--text);font:inherit}
textarea{min-height:90px;resize:vertical}
.comment{border-top:1px solid var(--line);padding:10px 0}.comment:first-child{border-top:0}
.box-op{background:var(--bg);border-radius:10px;padding:10px 12px;margin-top:8px}
.err{color:var(--up);margin:8px 0}.ok{color:#15803d;margin:8px 0}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:6px 8px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}th:first-child,td:first-child{text-align:left}
.scroll{overflow-x:auto}.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.spacer{flex:1}
.day{font-size:13px;color:var(--muted);margin:18px 0 6px;font-weight:600}
pre{white-space:pre-wrap;font-size:13px}
.mtable{padding:0}.mtable table{font-variant-numeric:tabular-nums}.mtable td.mk{line-height:1.3;padding:6px 10px}
.pc-chg{display:block;font-size:11px;color:var(--muted)}.pc-chg.up{color:var(--up)}.pc-chg.down{color:var(--down)}
.mtable th:first-child,.mtable td:first-child{position:sticky;left:0;background:var(--card);z-index:1;border-right:1px solid var(--line)}.top-gap{margin-top:24px}.pc{display:none}
@media (min-width:1000px){
  .nav,main{max-width:1240px}main{padding:24px}
  .split{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(0,1fr);gap:28px;align-items:start}
  .split>section:last-child{position:sticky;top:76px;max-height:calc(100vh - 96px);overflow-y:auto;padding-right:4px}
  .split .top-gap{margin-top:8px}
  .art-split{grid-template-columns:minmax(0,1.25fr) minmax(0,1fr)}.art-split .cmt-h{margin-top:0}
  .cal-split{grid-template-columns:minmax(0,2fr) minmax(0,1fr)}.cal-split h2{margin-top:0}
  .grid{grid-template-columns:repeat(auto-fill,minmax(175px,1fr));gap:12px}
  .cal a.d{min-height:112px}
  .pc{display:inline}
  form.card,.card.narrow{max-width:760px}
}
`;
function page(title, body, user, active = "") {
  const nav = user
    ? `<a class="logo" href="/">${SITE_NAME}</a>
       <a href="/" class="${active === "home" ? "on" : ""}">홈</a>
       <a href="/calendar" class="${active === "calendar" ? "on" : ""}">달력</a>
       <a href="/archive" class="${active === "archive" ? "on" : ""}">기록</a>
       <a href="/markets" class="${active === "markets" ? "on" : ""}">지표</a>
       ${user.is_admin ? `<a href="/admin" class="${active === "admin" ? "on" : ""}">관리</a>` : ""}
       <a href="/me" class="${active === "me" ? "on" : ""}" title="${esc(user.name)}">👤<span class="pc"> ${esc(user.name)}</span></a>`
    : `<span class="logo">${SITE_NAME}</span>`;
  return new Response(
    `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>${esc(title)} · ${SITE_NAME}</title>
<link rel="manifest" href="/manifest.json"><meta name="theme-color" content="#2554c7"><style>${CSS}</style></head>
<body><header><div class="nav">${nav}</div></header><main>${body}</main></body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store" } }
  );
}
const redirect = (to, headers = {}) => new Response(null, { status: 303, headers: { Location: to, ...headers } });

// ───────── 기사 제목 자동 가져오기 ─────────
function decodeEntities(s) {
  return s
    .replace(/&#(\d+);/g, (_, n) => String.fromCodePoint(+n))
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCodePoint(parseInt(n, 16)))
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
}
async function fetchTitle(url) {
  try {
    const res = await fetch(url, { headers: { "User-Agent": "Mozilla/5.0" }, redirect: "follow", signal: AbortSignal.timeout(6000) });
    if (!res.ok) return null;
    const buf = await res.arrayBuffer();
    let text = new TextDecoder("utf-8").decode(buf.slice(0, 300000));
    const cs = (res.headers.get("content-type") || "").match(/charset=([\w-]+)/i)?.[1] || text.match(/<meta[^>]+charset=["']?([\w-]+)/i)?.[1];
    if (cs && !/utf-?8/i.test(cs)) {
      try { text = new TextDecoder(cs).decode(buf.slice(0, 300000)); } catch {}
    }
    const og = text.match(/<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']+)["']/i) || text.match(/<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:title["']/i);
    const t = og?.[1] || text.match(/<title[^>]*>([^<]+)<\/title>/i)?.[1];
    return t ? decodeEntities(t).trim().slice(0, 200) : null;
  } catch {
    return null;
  }
}

// ───────── 페이지들 ─────────
async function homePage(env, user) {
  const markets = await marketSummary(env);
  const macro = await macroSummary(env);
  const updated = await getMeta(env, "updated_at");
  const { results: arts } = await env.DB.prepare(
    `SELECT a.*, COALESCE(u.name, '(탈퇴한 멤버)') AS author, (SELECT COUNT(*) FROM comments c WHERE c.article_id = a.id) AS ccount
     FROM articles a LEFT JOIN users u ON u.id = a.user_id ORDER BY a.created_at DESC LIMIT 15`
  ).all();
  // 최근 7일 동안 지표별로 쓴 글 수
  const { results: pc } = await env.DB.prepare(
    "SELECT ind_key, COUNT(*) AS n FROM articles WHERE kind = 'indicator' AND created_at >= ? GROUP BY ind_key"
  ).bind(new Date(Date.now() - 7 * 86400000).toISOString()).all();
  const pcount = Object.fromEntries(pc.map((r) => [r.ind_key, r.n]));
  return page(
    "홈",
    `<div class="split"><section><div class="row"><h1>오늘의 지표</h1><span class="spacer"></span><span class="meta">${updated ? `업데이트 ${esc(kstTime(updated))}` : "아직 지표 데이터가 없어요. 매시 정각에 자동으로 받아요."}</span></div>
    <div class="meta" style="margin:-6px 0 8px">지표를 누르면 추이와 관련 글을 보고, 그 지표로 글을 쓸 수 있어요.</div>
    <div class="grid">${markets.map((m) => marketCard(m, pcount[m.key])).join("")}${macro.map((x) => macroCard(x, pcount[x.key])).join("")}</div>
    </section><section><div class="row top-gap"><h2 style="margin:0">최근 글</h2><span class="spacer"></span><a class="btn sub" href="/new?type=indicator">+ 지표 이야기</a><a class="btn" href="/new">+ 기사 공유</a></div>
    <div class="list" style="margin-top:10px">${arts.length ? arts.map(articleItem).join("") : `<div class="card meta">아직 올라온 글이 없어요. 첫 글을 올려 보세요!</div>`}</div></section></div>`,
    user,
    "home"
  );
}
function articleItem(a) {
  return `<a class="card item" href="/a/${a.id}" style="color:inherit">
    <div class="t">${a.kind === "indicator" ? `<span class="tag">📈 ${esc(indName(a.ind_key))}</span>` : ""}${esc(a.title)}</div>
    ${a.opinion ? `<p>${esc(a.opinion.length > 90 ? a.opinion.slice(0, 90) + "…" : a.opinion)}</p>` : ""}
    <div class="meta">${esc(a.author)} · ${esc(kstTime(a.created_at))} · 💬 ${a.ccount}</div></a>`;
}

async function articlePage(env, user, id, msg = "") {
  const a = await env.DB.prepare("SELECT a.*, COALESCE(u.name, '(탈퇴한 멤버)') AS author FROM articles a LEFT JOIN users u ON u.id = a.user_id WHERE a.id = ?").bind(id).first();
  if (!a) return page("없음", `<p>글을 찾을 수 없어요.</p><a href="/">홈으로</a>`, user);
  const { results: cs } = await env.DB.prepare(
    "SELECT c.*, COALESCE(u.name, '(탈퇴한 멤버)') AS author FROM comments c LEFT JOIN users u ON u.id = c.user_id WHERE c.article_id = ? ORDER BY c.created_at"
  ).bind(id).all();
  const canEdit = user.is_admin || user.id === a.user_id;
  let host = "";
  try { host = new URL(a.url).hostname.replace(/^www\./, ""); } catch {}
  return page(
    a.title,
    `<div class="split art-split"><section><div class="card">
      <div class="t" style="font-size:18px;font-weight:700">${esc(a.title)}</div>
      <div class="meta">${esc(a.author)} · ${esc(kstTime(a.created_at))}${a.updated_at ? ` · 수정됨 ${esc(kstTime(a.updated_at))}` : ""}</div>
      ${a.kind === "indicator" ? `<p><a class="tag" href="/i/${esc(a.ind_key)}">📈 ${esc(indName(a.ind_key))}</a><span class="meta">글 쓸 때: ${esc(a.ind_snapshot || "-")}</span></p>` : ""}
      ${a.url ? `<p><a href="${esc(a.url)}" target="_blank" rel="noopener noreferrer">🔗 ${a.kind === "indicator" ? "참고 링크" : "기사 원문 열기"} (${esc(host)})</a></p>` : ""}
      ${a.summary ? `<label>기사 요약</label><div>${multiline(a.summary)}</div>` : ""}
      ${a.opinion ? (a.kind === "indicator" ? `<div class="box-op" style="margin-top:10px">${multiline(a.opinion)}</div>` : `<label>${esc(a.author)}의 의견</label><div class="box-op">${multiline(a.opinion)}</div>`) : ""}
      ${canEdit ? `<div class="row" style="margin-top:12px">${user.id === a.user_id ? `<a class="btn danger" style="color:var(--brand)" href="/a/${a.id}/edit">글 수정</a>` : ""}<form class="inline" method="post" action="/a/${a.id}/delete" onsubmit="return confirm('이 글과 댓글을 모두 지울까요?')"><button class="btn danger">글 삭제</button></form></div>` : ""}
    </div>
    </section><section><h2 class="cmt-h">의견 ${cs.length}개</h2>
    <div class="card">${cs.length ? cs.map((c) => `<div class="comment">
        <div class="row"><b>${esc(c.author)}</b><span class="meta">${esc(kstTime(c.created_at))}${c.updated_at ? " · 수정됨" : ""}</span><span class="spacer"></span>
        ${user.id === c.user_id ? `<a class="btn danger" style="color:var(--brand)" href="/c/${c.id}/edit">수정</a>` : ""}
        ${user.is_admin || user.id === c.user_id ? `<form class="inline" method="post" action="/c/${c.id}/delete" onsubmit="return confirm('댓글을 지울까요?')"><button class="btn danger">삭제</button></form>` : ""}</div>
        <div>${multiline(c.body)}</div></div>`).join("") : `<div class="meta">첫 의견을 남겨 보세요.</div>`}
    </div>
    ${msg ? `<div class="err">${esc(msg)}</div>` : ""}
    <form method="post" action="/a/${a.id}/comments" class="card" style="margin-top:10px">
      <textarea name="body" placeholder="이 글에 대한 생각을 남겨 주세요" required maxlength="3000"></textarea>
      <div style="margin-top:8px;text-align:right"><button class="btn">의견 남기기</button></div>
    </form></section></div>`,
    user
  );
}

function newPage(user, msg = "", v = {}, editId = null) {
  const ind = v.type === "indicator";
  const tabs = editId ? "" : `<div class="tabs"><a href="/new" class="${ind ? "" : "on"}">📰 기사 공유</a><a href="/new?type=indicator" class="${ind ? "on" : ""}">📈 지표 이야기</a></div>`;
  const form = ind
    ? `<input type="hidden" name="type" value="indicator">
      <label>어떤 지표인가요? *</label>
      ${editId ? `<input type="hidden" name="ind_key" value="${esc(v.ind_key)}"><div class="tag" style="font-size:14px">📈 ${esc(indName(v.ind_key))}</div>` : `<select name="ind_key" required>${ALL_INDS.map((i) => `<option value="${i.key}" ${i.key === v.ind_key ? "selected" : ""}>${esc(i.name)}</option>`).join("")}</select>`}
      <label>제목 *</label><input name="title" required maxlength="200" placeholder="예) 달러/원 1,450 돌파, 어디까지 갈까?" value="${esc(v.title)}">
      <label>내용 *</label><textarea name="opinion" required maxlength="5000" style="min-height:140px" placeholder="눈에 띈 움직임, 이유, 앞으로 볼 점 등">${esc(v.opinion)}</textarea>
      <label>참고 링크 (선택)</label><input name="url" type="url" placeholder="https://..." value="${esc(v.url)}">
      <p class="meta">${editId ? "글 쓸 때 기록된 지표 값은 바뀌지 않아요." : "글을 올리면 지금 지표 값이 같이 기록돼요."}</p>`
    : `<label>기사 주소 (URL) *</label><input name="url" type="url" required placeholder="https://..." value="${esc(v.url)}">
      <label>제목 (비워 두면 자동으로 가져와요)</label><input name="title" maxlength="200" value="${esc(v.title)}">
      <label>기사 요약</label><textarea name="summary" maxlength="5000" placeholder="핵심 내용을 2~3줄로">${esc(v.summary)}</textarea>
      <label>내 의견</label><textarea name="opinion" maxlength="5000" placeholder="이 기사를 어떻게 보세요?">${esc(v.opinion)}</textarea>`;
  return page(
    editId ? "글 수정" : "글쓰기",
    `<h1>${editId ? "글 수정" : "글쓰기"}</h1>${tabs}
    <form method="post" action="${editId ? `/a/${editId}/edit` : "/articles"}" class="card">
      ${msg ? `<div class="err">${esc(msg)}</div>` : ""}${form}
      <div class="row" style="margin-top:12px">${editId ? `<a class="btn sub" href="/a/${editId}">취소</a>` : ""}<span class="spacer"></span><button class="btn">${editId ? "저장" : "올리기"}</button></div>
    </form>`,
    user
  );
}

function commentEditPage(user, c, msg = "") {
  return page(
    "댓글 수정",
    `<h1>댓글 수정</h1>
    <form method="post" action="/c/${c.id}/edit" class="card">
      ${msg ? `<div class="err">${esc(msg)}</div>` : ""}
      <textarea name="body" required maxlength="3000" style="min-height:140px">${esc(c.body)}</textarea>
      <div class="row" style="margin-top:12px"><a class="btn sub" href="/a/${c.article_id}">취소</a><span class="spacer"></span><button class="btn">저장</button></div>
    </form>`,
    user
  );
}

async function indicatorPage(env, user, key) {
  const ind = ALL_INDS.find((i) => i.key === key);
  if (!ind) return redirect("/");
  const m = MARKETS.find((x) => x.key === key);
  let top = "";
  if (m) {
    const { results } = await env.DB.prepare("SELECT date, value FROM quotes WHERE key = ? ORDER BY date DESC LIMIT 120").bind(key).all();
    const hist = results.slice().reverse();
    const s = (await marketSummary(env)).find((x) => x.key === key);
    const up = (s.change ?? 0) >= 0;
    const big = hist.length > 1 ? sparkline(hist.map((h) => h.value), up).replace('class="spark"', 'class="spark" style="height:120px"') : "";
    const hi = hist.length ? Math.max(...hist.map((h) => h.value)) : null, lo = hist.length ? Math.min(...hist.map((h) => h.value)) : null;
    top = `<div class="card">${marketCard(s).replace(/^<a [^>]+>/, "<div>").replace(/<\/a>$/, "</div>").replace(/<svg[\s\S]*?<\/svg>/, "")}
      ${big}<div class="row meta"><span>${hist[0]?.date || ""}</span><span class="spacer"></span><span>${hist.length}일 · 최고 ${fmtNum(hi, m.digits)} · 최저 ${fmtNum(lo, m.digits)}</span></div></div>`;
  } else {
    const x = (await macroSummary(env)).find((i) => i.key === key);
    top = x ? `<div class="card">${macroCard(x).replace(/^<a [^>]+>/, "<div>").replace(/<\/a>$/, "</div>")}</div>` : `<div class="card meta">아직 데이터가 없어요.</div>`;
    top += `<p class="meta"><a href="/markets">월별 기록 전체 보기 →</a></p>`;
  }
  const { results: posts } = await env.DB.prepare(
    `SELECT a.*, COALESCE(u.name, '(탈퇴한 멤버)') AS author, (SELECT COUNT(*) FROM comments c WHERE c.article_id = a.id) AS ccount
     FROM articles a LEFT JOIN users u ON u.id = a.user_id WHERE a.kind = 'indicator' AND a.ind_key = ? ORDER BY a.created_at DESC LIMIT 100`
  ).bind(key).all();
  return page(
    ind.name,
    `<h1>${esc(ind.name)}</h1>${top}
    <div class="row" style="margin-top:24px"><h2 style="margin:0">이 지표 이야기 ${posts.length}개</h2><span class="spacer"></span><a class="btn" href="/new?type=indicator&ind=${key}">+ 이 지표로 글쓰기</a></div>
    <div class="list" style="margin-top:10px">${posts.length ? posts.map((a) => articleItem(a).replace('<div class="meta">', `<div class="meta">글 쓸 때 ${esc(a.ind_snapshot || "-")} · `)).join("") : `<div class="card meta">아직 이 지표에 대한 글이 없어요.</div>`}</div>`,
    user,
    "home"
  );
}

async function calendarPage(env, user, url) {
  const today = kstDate();
  let ym = url.searchParams.get("ym") || today.slice(0, 7);
  if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(ym)) ym = today.slice(0, 7);
  const [Y, M] = ym.split("-").map(Number);
  const pad = (n) => String(n).padStart(2, "0");
  const nextYm = M === 12 ? `${Y + 1}-01` : `${Y}-${pad(M + 1)}`;
  const prevYm = M === 1 ? `${Y - 1}-12` : `${Y}-${pad(M - 1)}`;
  const start = new Date(`${ym}-01T00:00:00+09:00`).toISOString();
  const end = new Date(`${nextYm}-01T00:00:00+09:00`).toISOString();
  const { results } = await env.DB.prepare(
    `SELECT a.*, COALESCE(u.name, '(탈퇴한 멤버)') AS author, (SELECT COUNT(*) FROM comments c WHERE c.article_id = a.id) AS ccount
     FROM articles a LEFT JOIN users u ON u.id = a.user_id WHERE a.created_at >= ? AND a.created_at < ? ORDER BY a.created_at`
  ).bind(start, end).all();
  const byDay = {};
  for (const a of results) (byDay[kstDate(new Date(a.created_at))] ||= []).push(a);

  const sel = url.searchParams.get("d") || (today.startsWith(ym) ? today : "");
  const days = new Date(Date.UTC(Y, M, 0)).getUTCDate();
  const firstDow = new Date(Date.UTC(Y, M - 1, 1)).getUTCDay();
  let cells = ["일", "월", "화", "수", "목", "금", "토"].map((d) => `<div class="h">${d}</div>`).join("");
  for (let i = 0; i < firstDow; i++) cells += `<a class="d empty"></a>`;
  for (let d = 1; d <= days; d++) {
    const date = `${ym}-${pad(d)}`;
    const list = byDay[date] || [];
    const nArt = list.filter((a) => a.kind !== "indicator").length;
    const inds = {};
    for (const a of list) if (a.kind === "indicator") inds[SHORT[a.ind_key] || a.ind_key] = (inds[SHORT[a.ind_key] || a.ind_key] || 0) + 1;
    const chips =
      (nArt ? `<span class="chip art"><span class="wide">경제</span>기사 ${nArt}</span>` : "") +
      Object.entries(inds).map(([k, n]) => `<span class="chip ind">${esc(k)}${n > 1 ? ` ${n}` : ""}</span>`).join("");
    const dow = (firstDow + d - 1) % 7;
    cells += `<a class="d ${dow === 0 ? "sun" : dow === 6 ? "sat" : ""} ${date === today ? "today" : ""} ${date === sel ? "sel" : ""}" href="/calendar?ym=${ym}&d=${date}"><span class="n">${d}</span>${chips}</a>`;
  }
  const selList = sel ? byDay[sel] || [] : [];
  const nArtMonth = results.filter((a) => a.kind !== "indicator").length;
  return page(
    "달력",
    `<div class="split cal-split"><section><div class="row"><a class="btn sub" href="/calendar?ym=${prevYm}">‹</a><h1 style="margin:0;flex:1;text-align:center">${Y}년 ${M}월</h1><a class="btn sub" href="/calendar?ym=${nextYm}">›</a></div>
    <p class="meta" style="text-align:center">이번 달 경제기사 ${nArtMonth}건 · 지표 이야기 ${results.length - nArtMonth}건${ym !== today.slice(0, 7) ? ` · <a href="/calendar">이번 달로</a>` : ""}</p>
    <div class="cal">${cells}</div></section><section>
    ${sel ? `<h2>${Number(sel.slice(5, 7))}월 ${Number(sel.slice(8))}일 기록 ${selList.length}건</h2>
      <div class="list">${selList.length ? selList.map(articleItem).join("") : `<div class="card meta">이날은 기록이 없어요.</div>`}</div>` : `<p class="meta">날짜를 누르면 그날 올라온 글이 보여요.</p>`}</section></div>`,
    user,
    "calendar"
  );
}

async function archivePage(env, user, url) {
  const q = (url.searchParams.get("q") || "").trim();
  const month = url.searchParams.get("m") || "";
  const type = url.searchParams.get("t") || "";
  let sql = `SELECT a.*, COALESCE(u.name, '(탈퇴한 멤버)') AS author, (SELECT COUNT(*) FROM comments c WHERE c.article_id = a.id) AS ccount
             FROM articles a LEFT JOIN users u ON u.id = a.user_id WHERE 1=1`;
  const args = [];
  if (q) {
    sql += ` AND (a.title LIKE ? OR a.summary LIKE ? OR a.opinion LIKE ? OR a.id IN (SELECT article_id FROM comments WHERE body LIKE ?))`;
    const like = `%${q}%`;
    args.push(like, like, like, like);
  }
  if (type === "article" || type === "indicator") { sql += " AND a.kind = ?"; args.push(type); }
  sql += " ORDER BY a.created_at DESC LIMIT 300";
  const { results } = await env.DB.prepare(sql).bind(...args).all();
  const filtered = month ? results.filter((a) => kstDate(new Date(a.created_at)).startsWith(month)) : results;
  const months = [...new Set(results.map((a) => kstDate(new Date(a.created_at)).slice(0, 7)))];
  let html = "", lastDay = "";
  for (const a of filtered) {
    const d = kstDate(new Date(a.created_at));
    if (d !== lastDay) { html += `<div class="day">${d}</div>`; lastDay = d; }
    html += articleItem(a);
  }
  return page(
    "기록",
    `<h1>지난 기록</h1>
    <form class="row" method="get" action="/archive">
      <input name="q" value="${esc(q)}" placeholder="제목·요약·의견·댓글 검색" style="flex:1;min-width:180px">
      <button class="btn">검색</button>
    </form>
    <div class="tabs" style="margin-top:10px">${[["", "전체"], ["article", "📰 기사"], ["indicator", "📈 지표 이야기"]].map(([t, l]) => `<a href="/archive?t=${t}${q ? `&q=${encodeURIComponent(q)}` : ""}" class="${t === type ? "on" : ""}">${l}</a>`).join("")}</div>
    <div class="row" style="margin-top:10px;font-size:13px">
      <a href="/archive${q ? `?q=${encodeURIComponent(q)}` : ""}" style="${!month ? "font-weight:700" : ""}">전체</a>
      ${months.map((m) => `<a href="/archive?m=${m}${type ? `&t=${type}` : ""}${q ? `&q=${encodeURIComponent(q)}` : ""}" style="${m === month ? "font-weight:700" : ""}">${m}</a>`).join("")}
    </div>
    <div class="list">${html || `<div class="card meta" style="margin-top:10px">해당하는 기록이 없어요.</div>`}</div>`,
    user,
    "archive"
  );
}

async function marketsPage(env, user) {
  const { results } = await env.DB.prepare("SELECT key, date, value FROM quotes WHERE date >= ? ORDER BY date DESC").bind(
    kstDate(new Date(Date.now() - 45 * 86400000))
  ).all();
  const dates = [...new Set(results.map((r) => r.date))].sort().reverse().slice(0, 30);
  const val = new Map(results.map((r) => [`${r.key}|${r.date}`, r.value]));
  // 지표마다 바로 전 거래일과 비교한 등락률 (나라별 휴일이 달라서 지표별로 따로 계산해요)
  const pct = new Map();
  for (const m of MARKETS) {
    const rows = results.filter((r) => r.key === m.key).sort((x, y) => (x.date < y.date ? -1 : 1));
    for (let i = 1; i < rows.length; i++) pct.set(`${m.key}|${rows[i].date}`, (rows[i].value / rows[i - 1].value - 1) * 100);
  }
  const dow = (d) => "일월화수목금토"[new Date(d + "T00:00:00Z").getUTCDay()];
  const cell = (m, d) => {
    const k = `${m.key}|${d}`;
    if (!val.has(k)) return `<td class="mk">-</td>`;
    const p = pct.get(k);
    const chg = p == null ? "" : `<span class="pc-chg ${p > 0 ? "up" : p < 0 ? "down" : ""}">${p > 0 ? "▲" : p < 0 ? "▼" : ""}${Math.abs(p).toFixed(2)}%</span>`;
    return `<td class="mk">${fmtNum(val.get(k), m.digits)}${chg}</td>`;
  };
  const table = `<div class="card scroll mtable"><table><tr><th>날짜</th>${MARKETS.map((m) => `<th>${esc(m.name)}</th>`).join("")}</tr>
    ${dates.map((d) => `<tr><td>${d.slice(5)} (${dow(d)})</td>${MARKETS.map((m) => cell(m, d)).join("")}</tr>`).join("")}
  </table></div>`;

  const nsa = await macroRows(env, BLS_SERIES.CPI_NSA, 26);
  const sa = await macroRows(env, BLS_SERIES.CPI_SA, 14);
  const pay = await macroRows(env, BLS_SERIES.PAYROLL, 14);
  const un = await macroRows(env, BLS_SERIES.UNRATE, 14);
  const mNsa = new Map(nsa.map((r) => [r.period, r.value]));
  const mSa = new Map(sa.map((r) => [r.period, r.value]));
  const mPay = new Map(pay.map((r) => [r.period, r.value]));
  const mUn = new Map(un.map((r) => [r.period, r.value]));
  const prevMonth = (p) => { const [y, m] = p.split("-").map(Number); return m === 1 ? `${y - 1}-12` : `${y}-${String(m - 1).padStart(2, "0")}`; };
  const periods = [...new Set([...nsa, ...pay].map((r) => r.period))].sort().reverse().slice(0, 12);
  const f = (v, s = "") => (v == null || isNaN(v) ? "-" : v.toFixed(1) + s);
  const macroTable = `<div class="card scroll"><table><tr><th>발표 기준월</th><th>CPI 전년비</th><th>CPI 전월비</th><th>비농업 고용 증감</th><th>실업률</th></tr>
    ${periods.map((p) => {
      const yoy = mNsa.has(p) && mNsa.has(prevYearPeriod(p)) ? (mNsa.get(p) / mNsa.get(prevYearPeriod(p)) - 1) * 100 : null;
      const mom = mSa.has(p) && mSa.has(prevMonth(p)) ? (mSa.get(p) / mSa.get(prevMonth(p)) - 1) * 100 : null;
      const dp = mPay.has(p) && mPay.has(prevMonth(p)) ? mPay.get(p) - mPay.get(prevMonth(p)) : null;
      return `<tr><td>${p}</td><td>${f(yoy, "%")}</td><td>${f(mom, "%")}</td><td>${dp == null ? "-" : `${dp >= 0 ? "+" : ""}${Math.round(dp).toLocaleString("ko-KR")}천 명`}</td><td>${f(mUn.get(p), "%")}</td></tr>`;
    }).join("")}
  </table></div>`;
  return page(
    "지표 기록",
    `<h1>지표 기록</h1><h2>시장 지표 (최근 30일, 종가 기준)</h2><p class="meta" style="margin-top:-6px">아래 작은 숫자는 바로 전 거래일보다 오르고(▲) 내린(▼) 비율이에요. 표는 옆으로 밀어서 볼 수 있어요.</p>${table}
     <h2>미국 경제지표 (BLS 발표)</h2>${macroTable}
     <p class="meta">시장 지표는 매시 정각, 미국 지표는 12시간마다 자동으로 받아와요. 무료 데이터라 실시간보다 늦을 수 있어요.</p>`,
    user,
    "markets"
  );
}

async function adminPage(env, user, msg = "", ok = "") {
  const { results: users } = await env.DB.prepare("SELECT id, username, name, is_admin, created_at FROM users ORDER BY id").all();
  const log = (await getMeta(env, "update_log")) || "";
  const updated = await getMeta(env, "updated_at");
  return page(
    "관리",
    `<h1>멤버 관리</h1>
    ${msg ? `<div class="err">${esc(msg)}</div>` : ""}${ok ? `<div class="ok">${esc(ok)}</div>` : ""}
    <div class="card"><table><tr><th>이름</th><th>아이디</th><th></th></tr>
    ${users.map((u) => `<tr><td>${esc(u.name)}${u.is_admin ? " (관리자)" : ""}</td><td>${esc(u.username)}</td><td>
      <form class="inline" method="post" action="/admin/reset" onsubmit="var p=prompt('새 비밀번호 (6자 이상)');if(!p)return false;this.pw.value=p;">
        <input type="hidden" name="id" value="${u.id}"><input type="hidden" name="pw"><button class="btn danger" style="color:var(--brand)">비번 재설정</button></form>
      ${u.id !== user.id ? `<form class="inline" method="post" action="/admin/delete" onsubmit="return confirm('이 멤버를 삭제할까요? (쓴 글·댓글은 남아요)')"><input type="hidden" name="id" value="${u.id}"><button class="btn danger">삭제</button></form>` : ""}
    </td></tr>`).join("")}</table></div>
    <h2>멤버 추가</h2>
    <form method="post" action="/admin/users" class="card">
      <label>이름 (화면에 보이는 이름)</label><input name="name" required maxlength="20">
      <label>아이디 (영어·숫자)</label><input name="username" required pattern="[a-zA-Z0-9_.-]{3,20}" maxlength="20">
      <label>처음 비밀번호 (6자 이상, 멤버가 로그인 후 바꿀 수 있어요)</label><input name="pw" required minlength="6">
      <label style="display:flex;gap:6px;align-items:center"><input type="checkbox" name="is_admin" value="1" style="width:auto"> 관리자로 만들기</label>
      <div style="margin-top:12px;text-align:right"><button class="btn">추가하기</button></div>
    </form>
    <h2>지표 데이터</h2>
    <div class="card"><div class="meta">마지막 업데이트: ${updated ? esc(kstTime(updated)) : "-"}</div><pre>${esc(log)}</pre>
      <form method="post" action="/admin/refresh"><button class="btn sub">지금 업데이트</button></form></div>`,
    user,
    "admin"
  );
}

function mePage(user, msg = "", ok = "") {
  return page(
    "내 정보",
    `<h1>${esc(user.name)}님</h1>
    <form method="post" action="/me/password" class="card">
      ${msg ? `<div class="err">${esc(msg)}</div>` : ""}${ok ? `<div class="ok">${esc(ok)}</div>` : ""}
      <label>지금 비밀번호</label><input name="old" type="password" required>
      <label>새 비밀번호 (6자 이상)</label><input name="pw" type="password" required minlength="6">
      <label>새 비밀번호 한 번 더</label><input name="pw2" type="password" required minlength="6">
      <div style="margin-top:12px;text-align:right"><button class="btn">비밀번호 바꾸기</button></div>
    </form>
    <form method="post" action="/logout" style="margin-top:16px"><button class="btn sub">로그아웃</button></form>`,
    user,
    "me"
  );
}

function loginPage(msg = "") {
  return page(
    "로그인",
    `<form method="post" action="/login" class="card" style="max-width:380px;margin:40px auto">
      <h1>로그인</h1>${msg ? `<div class="err">${esc(msg)}</div>` : ""}
      <label>아이디</label><input name="username" required autocomplete="username" autocapitalize="off">
      <label>비밀번호</label><input name="pw" type="password" required autocomplete="current-password">
      <div style="margin-top:14px"><button class="btn" style="width:100%">들어가기</button></div>
      <p class="meta">멤버 전용이에요. 계정은 관리자에게 받아 주세요.</p>
    </form>`,
    null
  );
}
function setupPage(msg = "") {
  return page(
    "처음 설정",
    `<form method="post" action="/setup" class="card" style="max-width:420px;margin:30px auto">
      <h1>처음 설정: 관리자 계정 만들기</h1>
      <p class="meta">이 계정으로 나머지 멤버를 추가해요.</p>${msg ? `<div class="err">${esc(msg)}</div>` : ""}
      <label>이름</label><input name="name" required maxlength="20">
      <label>아이디 (영어·숫자)</label><input name="username" required pattern="[a-zA-Z0-9_.-]{3,20}" autocapitalize="off">
      <label>비밀번호 (6자 이상)</label><input name="pw" type="password" required minlength="6">
      <label>비밀번호 한 번 더</label><input name="pw2" type="password" required minlength="6">
      <div style="margin-top:14px"><button class="btn" style="width:100%">만들기</button></div>
    </form>`,
    null
  );
}

// ───────── 요청 처리 ─────────
async function createSession(env, userId) {
  const token = randHex(32);
  await env.DB.prepare("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(token, userId, Date.now() + SESSION_DAYS * 86400000)
    .run();
  await env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?").bind(Date.now()).run();
  return sessionCookie(token, SESSION_DAYS * 86400);
}
function validUsername(u) {
  return /^[a-zA-Z0-9_.-]{3,20}$/.test(u);
}

async function handle(req, env, ctx) {
  await ensureSchema(env);
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;

  if (path === "/manifest.json") {
    return Response.json({
      name: SITE_NAME, short_name: "리치온", start_url: "/", display: "standalone",
      background_color: "#f6f7f9", theme_color: "#2554c7",
      icons: [{ src: "/icon.svg", sizes: "any", type: "image/svg+xml" }],
    });
  }
  if (path === "/icon.svg") {
    return new Response(
      `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" rx="22" fill="#2554c7"/><polyline points="18,68 40,46 56,58 82,30" fill="none" stroke="#fff" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/></svg>`,
      { headers: { "Content-Type": "image/svg+xml", "Cache-Control": "public, max-age=86400" } }
    );
  }

  // 다른 사이트에서 보낸 POST는 막아요
  if (method === "POST") {
    const origin = req.headers.get("Origin");
    if (origin && origin !== url.origin) return new Response("Forbidden", { status: 403 });
  }

  // 처음 설정
  const userCount = (await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first()).n;
  if (userCount === 0) {
    if (path === "/setup" && method === "POST") {
      const f = await req.formData();
      const name = String(f.get("name") || "").trim();
      const username = String(f.get("username") || "").trim().toLowerCase();
      const pw = String(f.get("pw") || "");
      if (!name || !validUsername(username)) return setupPage("이름과 아이디(영어·숫자 3~20자)를 확인해 주세요.");
      if (pw.length < 6 || pw !== f.get("pw2")) return setupPage("비밀번호가 6자 미만이거나 두 번 입력한 값이 달라요.");
      const { hash, salt } = await makeHash(pw);
      await env.DB.prepare("INSERT INTO users (username, name, pw_hash, pw_salt, is_admin, created_at) VALUES (?, ?, ?, ?, 1, ?)")
        .bind(username, name, hash, salt, nowIso())
        .run();
      const u = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
      const cookie = await createSession(env, u.id);
      return redirect("/admin?first=1", { "Set-Cookie": cookie });
    }
    return path === "/setup" ? setupPage() : redirect("/setup");
  }

  if (path === "/login" && method === "POST") {
    const f = await req.formData();
    const username = String(f.get("username") || "").trim().toLowerCase();
    const pw = String(f.get("pw") || "");
    const u = await env.DB.prepare("SELECT * FROM users WHERE username = ?").bind(username).first();
    if (u) {
      const v = await verifyPassword(pw, u);
      if (v.ok) {
        if (v.legacy) {
          const n = await makeHash(pw);
          await env.DB.prepare("UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?").bind(n.hash, n.salt, u.id).run();
        }
        return redirect("/", { "Set-Cookie": await createSession(env, u.id) });
      }
    } else {
      await makeHash(pw); // 아이디 존재 여부가 응답 시간으로 드러나지 않게
    }
    return loginPage("아이디 또는 비밀번호가 맞지 않아요.");
  }

  const user = await currentUser(req, env);
  if (!user) return path === "/login" ? loginPage() : redirect("/login");
  if (path === "/login" || path === "/setup") return redirect("/");

  if (path === "/logout" && method === "POST") {
    const token = getCookie(req, "sid");
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token = ?").bind(token).run();
    return redirect("/login", { "Set-Cookie": sessionCookie("", 0) });
  }

  if (path === "/" && method === "GET") {
    return homePage(env, user);
  }
  if (path === "/new" && method === "GET") return newPage(user, "", { type: url.searchParams.get("type"), ind_key: url.searchParams.get("ind") });
  if (path === "/articles" && method === "POST") {
    const f = await req.formData();
    const v = {
      type: String(f.get("type") || ""),
      ind_key: String(f.get("ind_key") || ""),
      url: String(f.get("url") || "").trim(),
      title: String(f.get("title") || "").trim(),
      summary: String(f.get("summary") || "").trim(),
      opinion: String(f.get("opinion") || "").trim(),
    };
    let kind = "article", title, snapshot = null, indKey = null;
    if (v.type === "indicator") {
      if (!ALL_INDS.some((i) => i.key === v.ind_key)) return newPage(user, "지표를 골라 주세요.", v);
      if (!v.title || !v.opinion) return newPage(user, "제목과 내용을 써 주세요.", v);
      if (v.url && !isHttpUrl(v.url)) return newPage(user, "참고 링크는 http:// 또는 https://로 시작해야 해요.", v);
      kind = "indicator"; title = v.title; indKey = v.ind_key; v.summary = "";
      snapshot = await indicatorSnapshot(env, indKey);
    } else {
      if (!isHttpUrl(v.url)) return newPage(user, "기사 주소(http:// 또는 https://로 시작)를 확인해 주세요.", v);
      title = v.title || (await fetchTitle(v.url)) || v.url;
    }
    const r = await env.DB.prepare(
      "INSERT INTO articles (user_id, url, title, summary, opinion, created_at, kind, ind_key, ind_snapshot) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(user.id, v.url, title.slice(0, 200), v.summary.slice(0, 5000), v.opinion.slice(0, 5000), nowIso(), kind, indKey, snapshot)
      .run();
    return redirect(`/a/${r.meta.last_row_id}`);
  }

  let m;
  if ((m = path.match(/^\/i\/([a-z0-9_]+)$/)) && method === "GET") return indicatorPage(env, user, m[1]);
  if ((m = path.match(/^\/a\/(\d+)$/)) && method === "GET") return articlePage(env, user, Number(m[1]));
  if ((m = path.match(/^\/a\/(\d+)\/comments$/)) && method === "POST") {
    const id = Number(m[1]);
    const body = String((await req.formData()).get("body") || "").trim();
    if (!body) return articlePage(env, user, id, "내용을 입력해 주세요.");
    const exists = await env.DB.prepare("SELECT id FROM articles WHERE id = ?").bind(id).first();
    if (!exists) return redirect("/");
    await env.DB.prepare("INSERT INTO comments (article_id, user_id, body, created_at) VALUES (?, ?, ?, ?)")
      .bind(id, user.id, body.slice(0, 3000), nowIso())
      .run();
    return redirect(`/a/${id}#c`);
  }
  if ((m = path.match(/^\/a\/(\d+)\/edit$/))) {
    const id = Number(m[1]);
    const a = await env.DB.prepare("SELECT * FROM articles WHERE id = ?").bind(id).first();
    if (!a || a.user_id !== user.id) return redirect(a ? `/a/${id}` : "/");
    const type = a.kind === "indicator" ? "indicator" : "";
    if (method === "GET") return newPage(user, "", { ...a, type }, id);
    const f = await req.formData();
    const v = {
      type, ind_key: a.ind_key,
      url: String(f.get("url") || "").trim(),
      title: String(f.get("title") || "").trim(),
      summary: String(f.get("summary") || "").trim(),
      opinion: String(f.get("opinion") || "").trim(),
    };
    if (type === "indicator") {
      if (!v.title || !v.opinion) return newPage(user, "제목과 내용을 써 주세요.", v, id);
      if (v.url && !isHttpUrl(v.url)) return newPage(user, "참고 링크는 http:// 또는 https://로 시작해야 해요.", v, id);
    } else {
      if (!isHttpUrl(v.url)) return newPage(user, "기사 주소(http:// 또는 https://로 시작)를 확인해 주세요.", v, id);
      if (!v.title) v.title = (v.url === a.url ? a.title : await fetchTitle(v.url)) || v.url;
    }
    await env.DB.prepare("UPDATE articles SET url = ?, title = ?, summary = ?, opinion = ?, updated_at = ? WHERE id = ?")
      .bind(v.url, v.title.slice(0, 200), v.summary.slice(0, 5000), v.opinion.slice(0, 5000), nowIso(), id)
      .run();
    return redirect(`/a/${id}`);
  }
  if ((m = path.match(/^\/c\/(\d+)\/edit$/))) {
    const c = await env.DB.prepare("SELECT * FROM comments WHERE id = ?").bind(Number(m[1])).first();
    if (!c || c.user_id !== user.id) return redirect(c ? `/a/${c.article_id}` : "/");
    if (method === "GET") return commentEditPage(user, c);
    const body = String((await req.formData()).get("body") || "").trim();
    if (!body) return commentEditPage(user, c, "내용을 입력해 주세요.");
    await env.DB.prepare("UPDATE comments SET body = ?, updated_at = ? WHERE id = ?").bind(body.slice(0, 3000), nowIso(), c.id).run();
    return redirect(`/a/${c.article_id}`);
  }
  if ((m = path.match(/^\/a\/(\d+)\/delete$/)) && method === "POST") {
    const id = Number(m[1]);
    const a = await env.DB.prepare("SELECT user_id FROM articles WHERE id = ?").bind(id).first();
    if (a && (user.is_admin || a.user_id === user.id)) {
      await env.DB.batch([
        env.DB.prepare("DELETE FROM comments WHERE article_id = ?").bind(id),
        env.DB.prepare("DELETE FROM articles WHERE id = ?").bind(id),
      ]);
    }
    return redirect("/");
  }
  if ((m = path.match(/^\/c\/(\d+)\/delete$/)) && method === "POST") {
    const c = await env.DB.prepare("SELECT * FROM comments WHERE id = ?").bind(Number(m[1])).first();
    if (c && (user.is_admin || c.user_id === user.id)) await env.DB.prepare("DELETE FROM comments WHERE id = ?").bind(c.id).run();
    return redirect(c ? `/a/${c.article_id}` : "/");
  }

  if (path === "/archive") return archivePage(env, user, url);
  if (path === "/calendar") return calendarPage(env, user, url);
  if (path === "/markets") return marketsPage(env, user);

  if (path === "/me" && method === "GET") return mePage(user);
  if (path === "/me/password" && method === "POST") {
    const f = await req.formData();
    const u = await env.DB.prepare("SELECT * FROM users WHERE id = ?").bind(user.id).first();
    if (!(await verifyPassword(String(f.get("old") || ""), u)).ok) return mePage(user, "지금 비밀번호가 맞지 않아요.");
    const pw = String(f.get("pw") || "");
    if (pw.length < 6 || pw !== f.get("pw2")) return mePage(user, "새 비밀번호가 6자 미만이거나 두 번 입력한 값이 달라요.");
    const n = await makeHash(pw);
    await env.DB.prepare("UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?").bind(n.hash, n.salt, user.id).run();
    return mePage(user, "", "비밀번호를 바꿨어요.");
  }

  // 관리자 전용
  if (path.startsWith("/admin")) {
    if (!user.is_admin) return redirect("/");
    if (path === "/admin" && method === "GET") {
      if (url.searchParams.get("first")) return adminPage(env, user, "", "관리자 계정을 만들었어요. 아래 '지금 업데이트'를 눌러 첫 지표 데이터를 받아 주세요.");
      const done = url.searchParams.get("updated");
      return adminPage(env, user, "", done != null ? `업데이트 완료: ${done}개 성공` : "");
    }
    if (method !== "POST") return redirect("/admin");
    const f = await req.formData();
    if (path === "/admin/users") {
      const name = String(f.get("name") || "").trim();
      const username = String(f.get("username") || "").trim().toLowerCase();
      const pw = String(f.get("pw") || "");
      if (!name || !validUsername(username)) return adminPage(env, user, "이름과 아이디(영어·숫자 3~20자)를 확인해 주세요.");
      if (pw.length < 6) return adminPage(env, user, "비밀번호는 6자 이상이어야 해요.");
      const dup = await env.DB.prepare("SELECT id FROM users WHERE username = ?").bind(username).first();
      if (dup) return adminPage(env, user, "이미 있는 아이디예요.");
      const { hash, salt } = await makeHash(pw);
      await env.DB.prepare("INSERT INTO users (username, name, pw_hash, pw_salt, is_admin, created_at) VALUES (?, ?, ?, ?, ?, ?)")
        .bind(username, name, hash, salt, f.get("is_admin") ? 1 : 0, nowIso())
        .run();
      return adminPage(env, user, "", `${name}님(${username})을 추가했어요.`);
    }
    if (path === "/admin/reset") {
      const id = Number(f.get("id"));
      const pw = String(f.get("pw") || "");
      if (pw.length < 6) return adminPage(env, user, "비밀번호는 6자 이상이어야 해요.");
      const { hash, salt } = await makeHash(pw);
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?").bind(hash, salt, id),
        env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id),
      ]);
      return adminPage(env, user, "", "비밀번호를 재설정했어요.");
    }
    if (path === "/admin/delete") {
      const id = Number(f.get("id"));
      if (id === user.id) return adminPage(env, user, "본인 계정은 지울 수 없어요.");
      await env.DB.batch([
        env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id),
        env.DB.prepare("DELETE FROM users WHERE id = ?").bind(id),
      ]);
      return adminPage(env, user, "", "멤버를 삭제했어요.");
    }
    if (path === "/admin/refresh") {
      const log = await updateAll(env, true);
      return redirect(`/admin?updated=${log.filter((l) => l.startsWith("✔")).length}`);
    }
    return redirect("/admin");
  }

  return new Response("Not found", { status: 404 });
}

export default {
  async fetch(req, env, ctx) {
    try {
      return await handle(req, env, ctx);
    } catch (e) {
      console.error(e);
      return new Response("잠시 문제가 생겼어요. 새로고침해 주세요.\n\n" + (e?.message || e), {
        status: 500,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(updateAll(env));
  },
};
