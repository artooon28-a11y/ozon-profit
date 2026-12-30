"""Прибыль на Ozon — small server: the page, plus read-only Ozon Seller API connections.

- GET  /                 the page (file mode: everything is calculated in the browser)
- GET  /d/{token}        the same page in API mode for one connected seller
- POST /api/connect      check Client-Id + Api-Key with Ozon, store them encrypted, return a personal token
- GET  /api/data/{token} accruals + products for the last months (cached, refreshed on demand)
- DELETE /api/connect/{token}  forget the keys and the cached data
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ozon import OzonClient, OzonError, to_lines

DATA_DIR = Path(os.environ.get("DATA_DIR", "/data"))
DB_PATH = DATA_DIR / "app.db"
FERNET = Fernet(os.environ["FERNET_KEY"].encode())
TG_USERNAME = os.environ.get("TG_USERNAME", "").lstrip("@").strip()
MONTHS_BACK = int(os.environ.get("MONTHS_BACK", "3"))
CACHE_HOURS = float(os.environ.get("CACHE_HOURS", "6"))
MIN_REFRESH_SECONDS = 300
# cached dashboards made by an older version of the accrual parser are refetched once, so fixes reach users at once
PARSER_VERSION = hashlib.sha256((Path(__file__).parent / "ozon.py").read_bytes()).hexdigest()[:12]
INDEX = (Path(__file__).parent / "static" / "index.html").read_text(encoding="utf-8")
# changes whenever the page changes: open tabs compare it with /api/version and offer to reload
VERSION = hashlib.sha256(INDEX.encode()).hexdigest()[:12]

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("ozon-profit")
logging.getLogger("httpx").setLevel(logging.WARNING)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static/assets", StaticFiles(directory=Path(__file__).parent / "static" / "assets"), name="assets")


# ---------- storage ----------
def db() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB_PATH)
    con.execute("PRAGMA secure_delete = ON")  # deleted keys are overwritten in the file, not just unlinked
    con.execute("""CREATE TABLE IF NOT EXISTS connections (
        token_hash TEXT PRIMARY KEY, client_id_enc BLOB, api_key_enc BLOB,
        created_at REAL, fetched_at REAL, cache_enc BLOB)""")
    cols = {r[1] for r in con.execute("PRAGMA table_info(connections)")}
    if "consent_version" not in cols:
        con.execute("ALTER TABLE connections ADD COLUMN consent_version TEXT")
        con.execute("ALTER TABLE connections ADD COLUMN consent_at REAL")
    if "timer_key_enc" not in cols:  # «Ограничение для акций»: a second key that may renew the timer, and its journal
        con.execute("ALTER TABLE connections ADD COLUMN timer_key_enc BLOB")
        con.execute("ALTER TABLE connections ADD COLUMN timer_auto INTEGER DEFAULT 0")
        con.execute("ALTER TABLE connections ADD COLUMN timer_state TEXT")
    if "client_hash" not in cols:  # lets us tell one cabinet from another without storing the Client-Id in clear
        con.execute("ALTER TABLE connections ADD COLUMN client_hash TEXT")
        for tok, cid in con.execute("SELECT token_hash, client_id_enc FROM connections").fetchall():
            try:
                con.execute("UPDATE connections SET client_hash = ? WHERE token_hash = ?", (client_hash(FERNET.decrypt(cid).decode()), tok))
            except Exception:  # unreadable row: leave it
                pass
    return con


def client_hash(client_id: str) -> str:
    return hmac.new(os.environ["FERNET_KEY"].encode(), client_id.strip().encode(), hashlib.sha256).hexdigest()


def h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def enc(s: str) -> bytes:
    return FERNET.encrypt(s.encode())


def dec(b: bytes) -> str:
    return FERNET.decrypt(b).decode()


def load(token: str):
    with db() as con:
        row = con.execute("SELECT client_id_enc, api_key_enc, fetched_at, cache_enc FROM connections WHERE token_hash=?", (h(token),)).fetchone()
    if not row:
        raise HTTPException(404, "Подключение не найдено. Возможно, его отключили — подключите кабинет заново.")
    try:
        return dec(row[0]), dec(row[1]), row[2], (json.loads(dec(row[3])) if row[3] else None)
    except InvalidToken:
        raise HTTPException(500, "Не удалось расшифровать данные подключения. Подключите кабинет заново.")


# ---------- simple per-IP limit for /api/connect ----------
_hits: dict[str, deque] = defaultdict(deque)


def limit(ip: str, n: int = 10, per: int = 3600):
    q = _hits[ip]
    now = time.time()
    while q and now - q[0] > per:
        q.popleft()
    if len(q) >= n:
        raise HTTPException(429, "Слишком много попыток подключения. Попробуйте через час.")
    q.append(now)


_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)


# ---------- page ----------
def page() -> HTMLResponse:
    html = INDEX.replace("@@TG_USERNAME@@", TG_USERNAME).replace("@@VERSION@@", VERSION)
    return HTMLResponse(html, headers={
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",  # the /d/ link is personal: never leak it in Referer
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    })


# ---------- anonymous visit statistics ----------
# Only daily totals are stored. Page views are counted by the page itself (so link previews, bots and the owner's
# own visits do not count); «unique today» is a mark the visitor's browser keeps, nothing about the visitor reaches us.
BOT_RE = ("bot", "crawl", "spider", "slurp", "preview", "headless", "curl", "wget", "python", "monitor", "lighthouse")
MSK = dt.timezone(dt.timedelta(hours=3), 'MSK')  # the server container runs in UTC; show Moscow time
EVENTS = {"home", "dashboard", "file", "api_connect", "api_reconnect", "feedback", "share_vk", "share_tg", "share_wa", "share_ig", "share_copy"}


def stats_db() -> sqlite3.Connection:
    con = db()
    con.execute("CREATE TABLE IF NOT EXISTS stats (day TEXT, event TEXT, hits INTEGER DEFAULT 0, uniq INTEGER DEFAULT 0, PRIMARY KEY (day, event))")
    return con


def count(event: str, request: Request | None = None, uniq: bool = False) -> None:
    if event not in EVENTS:
        return
    ua = (request.headers.get("user-agent", "") if request else "").lower()
    if request is not None and (not ua or any(b in ua for b in BOT_RE)):
        return
    day = dt.datetime.now(MSK).date().isoformat()
    new = 1 if uniq else 0
    try:
        with stats_db() as con:
            con.execute("INSERT INTO stats (day, event, hits, uniq) VALUES (?,?,1,?) "
                        "ON CONFLICT(day, event) DO UPDATE SET hits = hits + 1, uniq = uniq + excluded.uniq", (day, event, new))
    except sqlite3.Error:
        log.exception("stats write failed")


def stats_key() -> str:
    f = DATA_DIR / "stats_key"
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if not f.exists():
        f.write_text(secrets.token_urlsafe(18))
    return f.read_text().strip()


@app.on_event("startup")
def announce_stats():
    log.info("Статистика посещений: https://<ваш-домен>/stats/%s", stats_key())


# ---------- search engines ----------
YANDEX_VERIFICATION = "ce4a8563e8d0d592"


@app.get("/yandex_%s.html" % YANDEX_VERIFICATION, response_class=HTMLResponse, include_in_schema=False)
def yandex_verification():
    return HTMLResponse('<html>\n    <head>\n        <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">\n    </head>\n'
                        '    <body>Verification: %s</body>\n</html>\n' % YANDEX_VERIFICATION)


@app.get("/robots.txt", include_in_schema=False)
def robots():
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse("User-agent: *\nDisallow: /d/\nDisallow: /stats/\nDisallow: /api/\n\n"
                             "Sitemap: https://seller-profit.online/sitemap.xml\n")


@app.get("/sitemap.xml", include_in_schema=False)
def sitemap():
    urls = ["", "privacy", "consent", "consent-contact", "terms"]
    body = "".join(f"<url><loc>https://seller-profit.online/{u}</loc><priority>{'1.0' if not u else '0.3'}</priority></url>" for u in urls)
    return HTMLResponse('<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">' + body + "</urlset>",
                        media_type="application/xml")


@app.get("/api/version")
def version():
    return JSONResponse({"version": VERSION}, headers={"Cache-Control": "no-store"})


@app.get("/", response_class=HTMLResponse)
def index():
    return page()


class EventIn(BaseModel):
    name: str = Field(max_length=20)
    uniq: bool = False  # the browser says this is its first such visit today


@app.post("/api/event", status_code=204)
def event(body: EventIn, request: Request):
    if body.name in ("home", "dashboard", "file") or body.name.startswith("share_"):
        count(body.name, request, uniq=body.uniq and body.name in ("home", "dashboard"))


# ---------- report self-check: accrual types the service does not know yet ----------
# Only Ozon's accrual type names are stored (no amounts, products or seller data) so the owner sees format changes.
_rc_hits: dict[str, deque] = defaultdict(deque)
ISSUE_KINDS = {"unknown": "Незнакомый тип начисления", "no_sales": "Продажи не распознаны"}


def issues_table(con: sqlite3.Connection) -> None:
    con.execute("CREATE TABLE IF NOT EXISTS report_issues (name TEXT, kind TEXT, source TEXT, first_seen REAL, last_seen REAL, hits INTEGER, PRIMARY KEY (name, kind))")


def record_issues(kind: str, names: list[str], source: str) -> None:
    now = time.time()
    with db() as con:
        issues_table(con)
        for n in names:
            con.execute("INSERT INTO report_issues VALUES (?,?,?,?,?,1) ON CONFLICT(name, kind) DO UPDATE SET last_seen = excluded.last_seen, "
                        "hits = hits + 1, source = CASE WHEN instr(source, excluded.source) THEN source ELSE source || ', ' || excluded.source END",
                        (n, kind, source, now, now))


class ReportCheckIn(BaseModel):
    kind: str = Field(max_length=20)
    names: list[str] = Field(default_factory=list, max_length=20)
    source: str = Field(default="file", max_length=10)


@app.post("/api/report-check", status_code=204)
def report_check(body: ReportCheckIn, request: Request):
    if body.kind not in ISSUE_KINDS:
        return
    ip = request.client.host if request.client else "?"
    q = _rc_hits[ip]; now = time.time()
    while q and now - q[0] > 3600:
        q.popleft()
    if len(q) >= 30:
        return
    q.append(now)
    names = [" ".join(str(n).split())[:120] for n in body.names if str(n).strip()][:20]
    if names:
        record_issues(body.kind, names, "API" if body.source == "api" else "файл")


@app.post("/stats/{key}/issue/delete")
async def issue_delete(key: str, request: Request):
    if not secrets.compare_digest(key, stats_key()):
        raise HTTPException(404, "Not Found")
    from urllib.parse import parse_qs
    form = parse_qs((await request.body()).decode("utf-8", "replace"))
    with db() as con:
        issues_table(con)
        con.execute("DELETE FROM report_issues WHERE name = ? AND kind = ?", ((form.get("name") or [""])[0], (form.get("kind") or [""])[0]))
    return HTMLResponse('<meta http-equiv="refresh" content="0; url=../../%s#issues">' % key)


# ---------- anonymous suggestions ----------
# Stored: text, time and which mode the visitor was in. No name, e-mail, IP or browser data.
_fb_hits: dict[str, deque] = defaultdict(deque)
_fb_tokens: dict[int, tuple[str, float]] = {}  # message id -> (one-time token, expiry): only the sender can add a contact


def fb_table(con: sqlite3.Connection) -> None:
    con.execute("CREATE TABLE IF NOT EXISTS feedback (id INTEGER PRIMARY KEY, at REAL, text TEXT, mode TEXT)")
    if "contact" not in {r[1] for r in con.execute("PRAGMA table_info(feedback)")}:
        con.execute("ALTER TABLE feedback ADD COLUMN contact TEXT")
    # contacts are kept at most 6 months (as the consent says)
    con.execute("UPDATE feedback SET contact = NULL WHERE contact IS NOT NULL AND at < ?", (time.time() - 183 * 86400,))


class FeedbackIn(BaseModel):
    text: str = Field(min_length=1, max_length=4000)
    mode: str = Field(default="", max_length=10)
    website: str = Field(default="", max_length=200)  # honeypot: people never fill it


@app.post("/api/feedback")
def feedback(body: FeedbackIn, request: Request):
    text = body.text.strip()
    if body.website or len(text) < 3:
        return {"id": 0, "token": ""}  # bots and empty messages: pretend success
    ip = request.client.host if request.client else "?"
    q = _fb_hits[ip]; now = time.time()
    while q and now - q[0] > 3600:
        q.popleft()
    if len(q) >= 5:
        raise HTTPException(429, "Вы уже отправили несколько сообщений. Попробуйте через час.")
    q.append(now)
    mode = body.mode if body.mode in ("demo", "file", "api") else ""
    with db() as con:
        fb_table(con)
        fid = con.execute("INSERT INTO feedback (at, text, mode) VALUES (?,?,?)", (now, text[:2000], mode)).lastrowid
    count("feedback")
    for k in [k for k, (_, exp) in _fb_tokens.items() if exp < now]:
        _fb_tokens.pop(k, None)
    tok = secrets.token_urlsafe(16)
    _fb_tokens[fid] = (tok, now + 1800)
    return {"id": fid, "token": tok}


class ContactIn(BaseModel):
    token: str = Field(max_length=64)
    contact: str = Field(min_length=3, max_length=200)
    consent: bool = False


@app.post("/api/feedback/{fid}/contact", status_code=204)
def feedback_contact(fid: int, body: ContactIn):
    saved = _fb_tokens.get(fid)
    if not saved or saved[1] < time.time() or not secrets.compare_digest(saved[0], body.token):
        raise HTTPException(410, "Время для добавления контакта вышло. Отправьте сообщение ещё раз и сразу оставьте контакт.")
    if not body.consent:
        raise HTTPException(400, "Отметьте согласие на обработку контакта.")
    with db() as con:
        fb_table(con)
        con.execute("UPDATE feedback SET contact = ? WHERE id = ?", (body.contact.strip()[:200], fid))
    _fb_tokens.pop(fid, None)


@app.post("/stats/{key}/feedback/{fid}/delete")
def feedback_delete(key: str, fid: int):
    if not secrets.compare_digest(key, stats_key()):
        raise HTTPException(404, "Not Found")
    with db() as con:
        fb_table(con)
        con.execute("DELETE FROM feedback WHERE id = ?", (fid,))
    return HTMLResponse('<meta http-equiv="refresh" content="0; url=../../../%s#feedback">' % key)


@app.get("/stats/{key}", response_class=HTMLResponse)
def stats(key: str):
    if not secrets.compare_digest(key, stats_key()):
        raise HTTPException(404, "Not Found")
    since = (dt.datetime.now(MSK).date() - dt.timedelta(days=59)).isoformat()
    with stats_db() as con:
        rows = con.execute("SELECT day, event, hits, uniq FROM stats WHERE day >= ? ORDER BY day DESC", (since,)).fetchall()
        active = con.execute("SELECT COUNT(DISTINCT COALESCE(client_hash, token_hash)) FROM connections").fetchone()[0]
        links = con.execute("SELECT COUNT(*) FROM connections").fetchone()[0]
        fb_table(con)
        fbs = con.execute("SELECT id, at, text, mode, contact FROM feedback ORDER BY at DESC LIMIT 200").fetchall()
        issues_table(con)
        iss = con.execute("SELECT name, kind, source, first_seen, last_seen, hits FROM report_issues ORDER BY last_seen DESC").fetchall()
    import html as _html
    modes = {"demo": "смотрел пример", "file": "загрузил файл", "api": "подключён по API"}
    _d = lambda t: dt.datetime.fromtimestamp(t, MSK).strftime('%d.%m.%Y %H:%M')
    iss_html = "".join(
        f"<div class=fb><div class=fbh><span>{ISSUE_KINDS.get(k, k)} · {_html.escape(src)} · впервые {_d(f)}, последний раз {_d(l)} · {n} раз</span>"
        f"<form method=post action='{key}/issue/delete'><input type=hidden name=name value=\"{_html.escape(nm)}\"><input type=hidden name=kind value=\"{_html.escape(k)}\">"
        f"<button>Отметить исправленным</button></form></div><p><span class=wait>Ждёт исправления</span> <b>{_html.escape(nm)}</b></p></div>" for nm, k, src, f, l, n in iss) or "<p class=m>Сейчас всё распознаётся — исправлять нечего.</p>"
    fb_html = "".join(
        f"<div class=fb><div class=fbh><span>{dt.datetime.fromtimestamp(at, MSK).strftime('%d.%m.%Y %H:%M')}"
        f"{' · ' + modes[m] if m in modes else ''}</span><form method=post action='{key}/feedback/{i}/delete' onsubmit=\"return confirm('Удалить это сообщение?')\">"
        f"<button>Удалить</button></form></div><p>{_html.escape(t)}</p>"
        f"{f'<p class=fbc>Контакт для ответа: <b>{_html.escape(c)}</b></p>' if c else ''}</div>" for i, at, t, m, c in fbs) or "<p class=m>Пока сообщений нет.</p>"
    by: dict[str, dict] = {}
    for day, ev, hits, uniq in rows:
        by.setdefault(day, {})[ev] = (hits, uniq)
    cols = [("home", "Посещения главной", True), ("dashboard", "Открытия дашбордов", True), ("file", "Загрузили отчёт", False), ("api_connect", "Подключили API", False), ("share", "Поделились", False), ("feedback", "Предложения", False)]
    for d in by.values():  # all share buttons in one column
        sh = [v for k, v in d.items() if k.startswith("share_")]
        if sh:
            d["share"] = (sum(x[0] for x in sh), 0)
    def cell(d, ev, uq):
        h, u = d.get(ev, (0, 0))
        return f"<td>{h}<span>{f' · {u} чел.' if uq and h else ''}</span></td>"
    tot = {ev: [sum(by[d].get(ev, (0, 0))[i] for d in by) for i in (0, 1)] for ev, _, _ in cols}
    body = "".join(f"<tr><td>{dt.date.fromisoformat(d).strftime('%d.%m.%Y')}</td>{''.join(cell(by[d], ev, uq) for ev, _, uq in cols)}</tr>" for d in sorted(by, reverse=True))
    head = "".join(f"<th>{t}</th>" for _, t, _ in cols)
    cards = "".join(f"<div class=k><b>{tot[ev][0]}</b><span>{t}{f'<br>{tot[ev][1]} уникальных за дни' if uq else ''}</span></div>" for ev, t, uq in cols)
    html = f"""<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>Статистика — seller-profit.online</title><link rel="icon" href="/favicon.ico">
<link rel="stylesheet" href="/static/assets/fonts.css"><style>
:root{{--bg:#f4f6f2;--panel:#fff;--fg:#16201b;--muted:#5b675f;--line:#dde3dc;--accent:#0d7350}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0e1411;--panel:#151d19;--fg:#e5ece7;--muted:#95a39a;--line:#26322c;--accent:#3fc48f;color-scheme:dark}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font-family:"Golos Text",system-ui,sans-serif;font-size:15px}}
.w{{max-width:900px;margin:0 auto;padding:24px 16px 48px}} h1{{font-family:Unbounded,sans-serif;font-weight:600;font-size:26px;margin:0 0 4px}}
.m{{color:var(--muted);font-size:14px;margin:0 0 18px}} .ks{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:18px}}
.k{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;display:grid;gap:2px}} .k b{{font-family:Unbounded,sans-serif;font-size:24px;font-weight:500;color:var(--accent)}} .k span{{font-size:13px;color:var(--muted)}}
.s{{overflow-x:auto;background:var(--panel);border:1px solid var(--line);border-radius:10px}} table{{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}}
h2{{font-size:19px;margin:30px 0 10px}} .fb{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px;margin-bottom:10px}}
.fbh{{display:flex;justify-content:space-between;gap:10px;font-size:13px;color:var(--muted)}} .fb p{{margin:6px 0 0;white-space:pre-wrap;overflow-wrap:anywhere}}
.fb .fbc{{color:var(--muted);font-size:14px}} .copyall{{font:inherit;font-size:14px;cursor:pointer;border:1px solid var(--accent);color:var(--accent);background:none;border-radius:8px;padding:6px 14px}} #issText{{width:100%;min-height:120px;font:inherit;font-size:13px}}
.wait{{display:inline-block;font-size:12px;color:#b45309;background:rgb(245 158 11 / .14);border-radius:99px;padding:1px 8px;margin-right:6px}} .fb .fbc b{{color:var(--fg)}} .fb form{{margin:0}} .fb button{{font:inherit;font-size:13px;background:none;border:0;color:var(--muted);cursor:pointer;text-decoration:underline}}
th,td{{padding:8px 12px;border-bottom:1px solid var(--line);text-align:right;white-space:nowrap}} th:first-child,td:first-child{{text-align:left}} th{{font-size:12px;color:var(--muted);font-weight:500}} td span{{color:var(--muted);font-size:13px}}
</style></head><body><div class="w"><h1>Статистика</h1>
<p class="m"><button type=button class=copyall id=noTrack></button> <span class=m id=noTrackMsg></span></p>
<script>
(() => {{
  const b = document.getElementById('noTrack'), m = document.getElementById('noTrackMsg');
  const get = () => {{ try {{ return localStorage.getItem('ozp.noTrack') === '1'; }} catch (e) {{ return false; }} }};
  const show = () => {{ b.textContent = get() ? 'Снова считать мои визиты' : 'Не считать мои визиты в этом браузере';
    m.textContent = get() ? 'Ваши заходы с этого браузера не попадают в статистику.' : 'Нажмите на каждом своём устройстве, чтобы ваши проверки сайта не портили цифры.'; }};
  b.addEventListener('click', () => {{ try {{ get() ? localStorage.removeItem('ozp.noTrack') : localStorage.setItem('ozp.noTrack', '1'); }} catch (e) {{}} show(); }});
  show();
}})();
</script>
<p class="m">За последние 60 дней. Сейчас подключено кабинетов по API: <b>{active}</b>{f" (личных ссылок: {links} — часть кабинетов подключали несколько раз до 21.12.2026)" if links > active else ""}. «Подключили API» — новые кабинеты; повторное подключение того же кабинета не считается. «Чел.» — разные посетители за день: один человек в разные дни считается заново. Боты не считаются.</p>
<div class="ks">{cards}</div><div class="s"><table><tr><th>День</th>{head}</tr>{body or '<tr><td colspan=7>Пока нет данных</td></tr>'}</table></div>
<h2 id="issues">Новое в отчётах Ozon <span class=m>({len(iss)})</span></h2>
{f"<p><button type=button class=copyall id=copyIss>Скопировать все названия</button> <span class=m id=copyMsg></span></p><textarea id=issText hidden readonly>{_html.escape(chr(10).join(nm for nm, *_ in iss))}</textarea>" if iss else ""}
<p class=m>Типы начислений, которые сервис не распознал. Все строки здесь — ещё <b>не исправлены</b>: посетители с такими начислениями видят пометку «исправим в течение 24 часов». Передайте названия разработчику, а после исправления нажмите «Отметить исправленным» — строка исчезнет.</p>{iss_html}
<script>
(() => {{
  const b = document.getElementById('copyIss'); if (!b) return;
  const ta = document.getElementById('issText'), msg = document.getElementById('copyMsg');
  b.addEventListener('click', async () => {{
    try {{ await navigator.clipboard.writeText(ta.value); msg.textContent = 'Скопировано: ' + ta.value.split('\\n').length + ' шт. Вставьте в сообщение разработчику.'; }}
    catch (e) {{ ta.hidden = false; ta.focus(); ta.select(); msg.textContent = 'Выделил текст ниже — нажмите Ctrl+C (Cmd+C на Маке).'; }}
  }});
}})();
</script>
<h2 id="feedback">Предложения посетителей <span class=m>({len(fbs)})</span></h2>{fb_html}</div></body></html>"""
    return HTMLResponse(html, headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex", "Referrer-Policy": "no-referrer"})


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(Path(__file__).parent / "static" / "assets" / "favicon.ico", media_type="image/x-icon",
                        headers={"Cache-Control": "public, max-age=604800"})


# ---------- legal pages ----------
LEGAL_DIR = Path(__file__).parent / "legal"
LEGAL = {"privacy": "Политика обработки персональных данных", "consent": "Согласие на обработку персональных данных",
         "consent-contact": "Согласие на обработку контакта для обратной связи", "terms": "Пользовательское соглашение"}


def legal_page(name: str) -> HTMLResponse:
    html = (LEGAL_DIR / "_layout.html").read_text(encoding="utf-8")
    html = html.replace("@@TITLE@@", LEGAL[name]).replace("@@BODY@@", (LEGAL_DIR / f"{name}.html").read_text(encoding="utf-8"))
    return HTMLResponse(html, headers={"Cache-Control": "no-cache", "X-Content-Type-Options": "nosniff"})


@app.get("/privacy", response_class=HTMLResponse)
def privacy():
    return legal_page("privacy")


@app.get("/consent", response_class=HTMLResponse)
def consent():
    return legal_page("consent")


@app.get("/consent-contact", response_class=HTMLResponse)
def consent_contact():
    return legal_page("consent-contact")


@app.get("/terms", response_class=HTMLResponse)
def terms():
    return legal_page("terms")


@app.get("/d/{token}", response_class=HTMLResponse)
def dashboard(token: str):
    return page()


# ---------- API ----------
CONSENT_VERSION = "1.2 от 30.12.2026"


class ConnectIn(BaseModel):
    client_id: str = Field(min_length=1, max_length=40)
    api_key: str = Field(min_length=10, max_length=200)
    consent: bool = False


@app.post("/api/connect")
async def connect(body: ConnectIn, request: Request):
    limit(request.client.host if request.client else "?")
    if not body.consent:
        raise HTTPException(400, "Чтобы подключить кабинет, отметьте согласие на обработку персональных данных.")
    if not body.client_id.strip().isdigit():
        raise HTTPException(400, "Client-Id состоит только из цифр. Скопируйте его из раздела с API-ключами в кабинете.")
    client = OzonClient(body.client_id, body.api_key)
    try:
        await client.check()
    except OzonError as e:
        raise HTTPException(400, str(e))
    finally:
        await client.close()
    token = secrets.token_urlsafe(24)
    ch = client_hash(body.client_id)
    with db() as con:
        now = time.time()
        # one cabinet = one connection: a new connection replaces the old one (its link and key are removed)
        existed = con.execute("SELECT COUNT(*) FROM connections WHERE client_hash = ?", (ch,)).fetchone()[0]
        con.execute("DELETE FROM connections WHERE client_hash = ?", (ch,))
        con.execute("INSERT INTO connections (token_hash, client_id_enc, api_key_enc, created_at, fetched_at, cache_enc, consent_version, consent_at, client_hash)"
                    " VALUES (?,?,?,?,?,?,?,?,?)",
                    (h(token), enc(body.client_id.strip()), enc(body.api_key.strip()), now, None, None, CONSENT_VERSION, now, ch))
    count("api_reconnect" if existed else "api_connect", request)
    return {"token": token}


async def sync(token: str, client_id: str, api_key: str) -> dict:
    today = dt.date.today()
    first = today.replace(day=1)
    for _ in range(MONTHS_BACK):
        first = (first - dt.timedelta(days=1)).replace(day=1)
    client = OzonClient(client_id, api_key)
    try:
        prods = await client.products()
        types = await client.accrual_types()
        accs = await client.accruals(first, today)
    finally:
        await client.close()
    lines = to_lines(accs, types, prods["sku_to_offer"], prods["names"])
    unknown = sorted({l["type"] for l in lines if l.get("unknown")})[:20]
    if unknown:
        try:
            record_issues("unknown", unknown, "API")
        except sqlite3.Error:
            log.exception("issue record failed")
    data = {
        "parser": PARSER_VERSION,
        "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "period": [first.isoformat(), today.isoformat()],
        "lines": lines,
        "costs": prods["costs"], "names": prods["names"],
    }
    with db() as con:
        con.execute("UPDATE connections SET fetched_at=?, cache_enc=? WHERE token_hash=?",
                    (time.time(), enc(json.dumps(data, ensure_ascii=False)), h(token)))
    return data


@app.get("/api/data/{token}")
async def data(token: str, refresh: int = 0):
    async with _locks[h(token)]:
        client_id, api_key, fetched_at, cache = load(token)
        age = time.time() - (fetched_at or 0)
        stale = cache is None or age > CACHE_HOURS * 3600 or cache.get("parser") != PARSER_VERSION
        if cache is not None and (not refresh or age < MIN_REFRESH_SECONDS) and not stale:
            return JSONResponse(cache, headers={"Cache-Control": "no-store"})
        try:
            fresh = await sync(token, client_id, api_key)
        except OzonError as e:
            log.warning("sync failed: %s", e)
            if cache is not None:  # keep showing the last data, say why it is old
                return JSONResponse(dict(cache, warning=str(e)), headers={"Cache-Control": "no-store"})
            raise HTTPException(502, str(e))
        except Exception as e:  # unexpected answer from Ozon: log it and say what broke instead of a bare 500
            log.exception("sync crashed")
            msg = f"Не удалось обработать ответ Ozon ({type(e).__name__}: {str(e)[:200]}). Перешлите этот текст разработчику."
            if cache is not None:
                return JSONResponse(dict(cache, warning=msg), headers={"Cache-Control": "no-store"})
            raise HTTPException(502, msg)
        return JSONResponse(fresh, headers={"Cache-Control": "no-store"})


# ---------- «Ограничение для акций»: keep Ozon respecting the promo price limit ----------
# Ozon stops respecting the limit 30 days after it was last confirmed. The service renews the timer with the official
# methods (the same as «Обновить» in the cabinet); prices are never changed. A separate key with write rights is used only for this.
TIMER_RENEW_DAYS_LEFT = 7     # renew when the nearest end is this close
TIMER_FALLBACK_DAYS = 20      # if Ozon gives no dates: renew this often
TIMER_CHECK_HOURS = 20        # automatic check about once a day


def timer_row(token: str):
    with db() as con:
        row = con.execute("SELECT client_id_enc, timer_key_enc, timer_auto, timer_state FROM connections WHERE token_hash=?", (h(token),)).fetchone()
    if not row:
        raise HTTPException(404, "Подключение не найдено. Возможно, его отключили — подключите кабинет заново.")
    return row


def timer_save(token_hash: str, **fields) -> None:
    with db() as con:
        for k, v in fields.items():
            con.execute(f"UPDATE connections SET {k} = ? WHERE token_hash = ?", (v, token_hash))


def timer_public(auto, state_json, has_key) -> dict:
    st = json.loads(state_json) if state_json else {}
    return {"has_key": bool(has_key), "auto": bool(auto), "state": st}


async def timer_run(token_hash: str, client_id: str, key: str, state_json: str | None, force: bool, persist: bool = True) -> dict:
    st = json.loads(state_json) if state_json else {}
    logl = st.get("log") or []
    now = time.time(); today = dt.datetime.now(MSK).date()
    note = lambda ok, text: logl.insert(0, {"at": now, "ok": ok, "text": text})
    client = OzonClient(client_id, key)
    try:
        ids = await client.min_price_products()
        st.update(checked_at=now, products=len(ids), error=None)
        if not ids:
            st.update(until_min=None, expired=0)
            note(True, "Ограничение для акций не выставлено ни у одного товара — продлевать нечего.")
        else:
            try:
                status = await client.timer_status(ids)
            except OzonError:
                status = []
            dates = sorted(x["until"] for x in status if x.get("until"))
            expired = sum(1 for x in status if (x.get("until") and x["until"] < today.isoformat()) or x.get("enabled") is False)
            left = (dt.date.fromisoformat(dates[0]) - today).days if dates else None
            last = st.get("renewed_at") or 0
            due = force or expired > 0 or (left is not None and left <= TIMER_RENEW_DAYS_LEFT) or (left is None and now - last > TIMER_FALLBACK_DAYS * 86400)
            if due:
                n = await client.timer_update(ids)
                st["renewed_at"] = now
                try:
                    status = await client.timer_status(ids)
                    dates = sorted(x["until"] for x in status if x.get("until"))
                    expired = sum(1 for x in status if (x.get("until") and x["until"] < today.isoformat()) or x.get("enabled") is False)
                except OzonError:
                    pass
                note(True, f"Продлено у {n} товаров" + (f" — действует до {dt.date.fromisoformat(dates[0]).strftime('%d.%m.%Y')}" if dates else "") + ".")
            st.update(until_min=dates[0] if dates else None, expired=expired)
    except OzonError as e:
        st.update(checked_at=now, error=str(e))
        note(False, "Не удалось продлить: " + str(e))
    finally:
        await client.close()
    st["log"] = logl[:15]
    if persist:
        timer_save(token_hash, timer_state=json.dumps(st, ensure_ascii=False))
    return st


class TimerKeyIn(BaseModel):
    api_key: str = Field(min_length=10, max_length=200)


class TimerAutoIn(BaseModel):
    on: bool


@app.get("/api/timer/{token}")
def timer_get(token: str):
    _, key, auto, state = timer_row(token)
    return timer_public(auto, state, key)


@app.post("/api/timer/{token}/key")
async def timer_key(token: str, body: TimerKeyIn, request: Request):
    limit(request.client.host if request.client else "?")
    cid, _, auto, state = timer_row(token)
    async with _locks["timer" + h(token)]:
        st = await timer_run(h(token), dec(cid), body.api_key.strip(), state, force=True, persist=False)
        if st.get("error"):  # the key is not kept and the journal is not touched
            raise HTTPException(400, "Ozon не дал продлить ограничение этим ключом. Чаще всего у ключа нет роли Product — "
                                     "создайте ключ с ролью Product (если не поможет, добавьте ещё Actions) и вставьте снова. Проверьте также, что ключ создан в том же кабинете.")
        timer_save(h(token), timer_key_enc=enc(body.api_key.strip()), timer_auto=1, timer_state=json.dumps(st, ensure_ascii=False))
    return timer_public(1, json.dumps(st, ensure_ascii=False), True)


@app.post("/api/timer/{token}/renew")
async def timer_renew(token: str):
    cid, key, auto, state = timer_row(token)
    if not key:
        raise HTTPException(400, "Сначала добавьте ключ для продления.")
    st = json.loads(state) if state else {}
    if time.time() - (st.get("checked_at") or 0) < 60:
        raise HTTPException(429, "Только что проверяли — попробуйте через минуту.")
    async with _locks["timer" + h(token)]:
        st = await timer_run(h(token), dec(cid), dec(key), state, force=True)
    return timer_public(auto, json.dumps(st, ensure_ascii=False), True)


@app.post("/api/timer/{token}/auto")
def timer_auto(token: str, body: TimerAutoIn):
    _, key, _, state = timer_row(token)
    if body.on and not key:
        raise HTTPException(400, "Сначала добавьте ключ для продления.")
    timer_save(h(token), timer_auto=1 if body.on else 0)
    return timer_public(body.on, state, key)


@app.delete("/api/timer/{token}/key")
def timer_key_delete(token: str):
    timer_row(token)
    timer_save(h(token), timer_key_enc=None, timer_auto=0)
    return {"ok": True}


async def timer_loop():
    """About once a day renews every connection that asked for it."""
    await asyncio.sleep(60)
    while True:
        try:
            with db() as con:
                rows = con.execute("SELECT token_hash, client_id_enc, timer_key_enc, timer_state FROM connections "
                                   "WHERE timer_auto = 1 AND timer_key_enc IS NOT NULL").fetchall()
            for th, cid, key, state in rows:
                st = json.loads(state) if state else {}
                if time.time() - (st.get("checked_at") or 0) < TIMER_CHECK_HOURS * 3600:
                    continue
                async with _locks["timer" + th]:
                    await timer_run(th, dec(cid), dec(key), state, force=False)
                await asyncio.sleep(2)
        except Exception:
            log.exception("timer loop failed")
        await asyncio.sleep(3600)


@app.on_event("startup")
async def start_timer_loop():
    asyncio.get_event_loop().create_task(timer_loop())


@app.delete("/api/connect/{token}")
def disconnect(token: str):
    with db() as con:
        con.execute("DELETE FROM connections WHERE token_hash=?", (h(token),))
    return {"ok": True}


@app.get("/healthz")
def healthz():
    return {"ok": True}
