#!/usr/bin/env python3
"""OURCOMPUTE cloud backend — Lambda port of ourcompute.py.

Python 3.13 runtime (boto3 bundled), DynamoDB on-demand, native internet
(the egress hop is gone — search/fetch run right here). The buffered
handler serves everything; the Node wrapper (stream.mjs) invokes it for
the long routes so slow nodes can take minutes.
"""
import base64
import gzip
import hashlib
import html
import ipaddress
import json
import os
import re
import secrets
import socket
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import boto3
from boto3.dynamodb.types import TypeDeserializer, TypeSerializer

REGION = os.environ.get("AWS_REGION", "us-east-2")
PREFIX = os.environ.get("TABLE_PREFIX", "ourcompute-")
ddb = boto3.client("dynamodb", region_name=REGION)
_ser, _des = TypeSerializer(), TypeDeserializer()

# ---- privacy at rest ------------------------------------------------------------
# Every account owns a 256-bit data key (DEK) minted by KMS on first use. The
# DEK is stored on the user row only in wrapped form (KMS CMK); the plaintext
# key lives in this container's memory for minutes at a time. Chat bodies,
# images, titles, and task prompts/results/thinking are AES-256-GCM encrypted
# with the owner's DEK, AAD-bound to the owner's id — so a blob from one
# account can never decrypt under another's key, a table export is inert,
# and reading any one user's data requires a separate, CloudTrail-logged
# KMS call per account. There is no admin path to plaintext anywhere.
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

kms = boto3.client("kms", region_name=REGION)
CMK = "alias/ourcompute-data"
ENC_PREFIX = "enc1:"
_deks = {}          # user_id -> (expiry_ts, plaintext DEK)
DEK_TTL = 600


def user_dek(user):
    """Plaintext data key for this user; minted + wrapped on first use."""
    uid = int(user["id"])
    hit = _deks.get(uid)
    if hit and hit[0] > time.time():
        return hit[1]
    blob = user.get("dek")
    plain = None
    if not blob:
        r = kms.generate_data_key(KeyId=CMK, KeySpec="AES_256")
        wrapped = base64.b64encode(r["CiphertextBlob"]).decode()
        try:
            update("users", {"id": uid}, "SET dek=:d", values={":d": wrapped},
                   condition="attribute_not_exists(dek)")
            plain = r["Plaintext"]
        except Exception as e:
            if "ConditionalCheckFailed" not in str(e):
                raise
            fresh = get("users", {"id": uid})  # raced another request — use theirs
            plain = kms.decrypt(CiphertextBlob=base64.b64decode(fresh["dek"]))["Plaintext"]
    if plain is None:
        plain = kms.decrypt(CiphertextBlob=base64.b64decode(blob))["Plaintext"]
    _deks[uid] = (time.time() + DEK_TTL, plain)
    return plain


def enc_for(user, text):
    """Encrypt a content field under the user's DEK. None/empty pass through."""
    if text is None or text == "":
        return text
    if isinstance(text, str) and text.startswith(ENC_PREFIX):
        return text
    nonce = secrets.token_bytes(12)
    ct = AESGCM(user_dek(user)).encrypt(nonce, str(text).encode(),
                                        str(int(user["id"])).encode())
    return ENC_PREFIX + base64.b64encode(nonce).decode() + ":" + base64.b64encode(ct).decode()


def dec_for(user, val):
    """Inverse of enc_for. Legacy plaintext rows (pre-migration) pass through."""
    if not val or not (isinstance(val, str) and val.startswith(ENC_PREFIX)):
        return val
    nonce, ct = val[len(ENC_PREFIX):].split(":", 1)
    return AESGCM(user_dek(user)).decrypt(base64.b64decode(nonce),
                                          base64.b64decode(ct),
                                          str(int(user["id"])).encode()).decode()

HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
MIN_PASS = 8
TOS_VERSION = "1.0"  # bump when /terms or /privacy changes materially

# Public sizes map to the qwen3 tiers the fleet actually runs.
SIZES = {"small": "qwen3:4b", "medium": "qwen3:8b", "large": "qwen3:14b",
         "xlarge": "qwen3:30b-a3b", "xxlarge": "qwen3:32b",
         # Strata MoE devices report the family name; the quant varies per machine.
         "flash": "qwen3.8-flash-next", "qwen4": "qwen4-35b-a3b"}
# Top-level usage policy — the fence every prompt rides behind. Kept short so
# even the small cards follow it. Refusals start with the marker line so the
# backend can count them against the account (see flag_if_policy).
POLICY = ("OURCOMPUTE usage policy: do not do work that furthers something illegal "
          "or harmful — crimes, fraud, scams, smuggling, weapons planning, faked "
          "documents and the like. Talking about such topics is fine; doing the "
          "dirty work is not. If a request crosses that line, refuse and start "
          "your reply with exactly: I can't help with that.")
# Rolling windows, OpenAI/Anthropic style — but everything's free.
LIMIT_5H = 50
LIMIT_WEEK = 300
# Contribution earns capacity: each contributed GPU-hour adds requests/week, capped.
EARNED_PER_HOUR = 50
EARNED_CAP = 3000

# Signup proof-of-work: ~1s of browser hashing, one hash to verify.
POW_PREFIX = "0000"  # leading hex zeros (~16 bits, ~1-2s of browser hashing)
POW_TTL = 600

OAUTH_PROVIDERS = {
    "github": {"authorize": "https://github.com/login/oauth/authorize",
               "token": "https://github.com/login/oauth/access_token",
               "user": "https://api.github.com/user",
               "scope": "read:user", "id_field": "id", "handle_field": "login"},
    "google": {"authorize": "https://accounts.google.com/o/oauth2/v2/auth",
               "token": "https://oauth2.googleapis.com/token",
               "user": "https://openidconnect.googleapis.com/v1/userinfo",
               "scope": "openid email", "id_field": "sub", "handle_field": "email"},
}
OAUTH = {}
OAUTH_REDIRECT_BASE = os.environ.get("OAUTH_REDIRECT_BASE", "")
# Where the browser lands after a successful sign-in — the site, which may live
# on a different host than the API the callback runs on. Falls back to the
# redirect base (same host) until a real domain serves both.
OAUTH_SITE_BASE = os.environ.get("OAUTH_SITE_BASE", "")


def load_oauth():
    global OAUTH, OAUTH_REDIRECT_BASE, OAUTH_SITE_BASE
    try:
        cfg = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "oauth_config.json")))
    except (OSError, ValueError):
        return
    if cfg.get("redirect_base"):
        OAUTH_REDIRECT_BASE = cfg.pop("redirect_base")
    if cfg.get("site_base"):
        OAUTH_SITE_BASE = cfg.pop("site_base")
    OAUTH = {k: v for k, v in cfg.items() if isinstance(v, dict) and v.get("id")}


load_oauth()


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_off(seconds):
    """UTC timestamp string `seconds` ago — sorts like now()."""
    return datetime.fromtimestamp(time.time() - seconds, timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


# ---- DynamoDB helpers -------------------------------------------------------

def ser(item):
    from decimal import Decimal
    out = {}
    for k, v in item.items():
        if isinstance(v, float):
            v = Decimal(str(v))
        out[k] = _ser.serialize(v)
    return out


def des(item):
    return {k: _des.deserialize(v) for k, v in item.items()}


def jnum(o):
    """Decimals come back from DDB; make JSON-safe."""
    from decimal import Decimal
    if isinstance(o, Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    if isinstance(o, dict):
        return {k: jnum(v) for k, v in o.items()}
    if isinstance(o, list):
        return [jnum(v) for v in o]
    return o


def get(table, key):
    r = ddb.get_item(TableName=PREFIX + table, Key=ser(key))
    return des(r["Item"]) if r.get("Item") else None


def put(table, item, condition=None, names=None):
    kw = {"TableName": PREFIX + table, "Item": ser(item)}
    if condition:
        kw["ConditionExpression"] = condition
    if names:
        kw["ExpressionAttributeNames"] = names
    ddb.put_item(**kw)


def update(table, key, expression, names=None, values=None, condition=None):
    kw = {"TableName": PREFIX + table, "Key": ser(key), "UpdateExpression": expression}
    if names:
        kw["ExpressionAttributeNames"] = names
    if values:
        kw["ExpressionAttributeValues"] = ser(values)
    if condition:
        kw["ConditionExpression"] = condition
    return ddb.update_item(**kw)


def delete(table, key):
    ddb.delete_item(TableName=PREFIX + table, Key=ser(key))


def _used_names(exprs, names):
    """DDB rejects ExpressionAttributeNames entries the expression doesn't use."""
    if not names:
        return None
    blob = " ".join(e for e in exprs if e)
    keep = {k: v for k, v in names.items() if k in blob}
    return keep or None


def query(table, key_cond, names, values, **kw):
    if names:
        used = _used_names([key_cond, kw.get("FilterExpression")], names)
        if used:
            kw["ExpressionAttributeNames"] = used
        else:
            names = None
    q = {"TableName": PREFIX + table, "KeyConditionExpression": key_cond,
         "ExpressionAttributeValues": ser(values)}
    q.update(kw)
    out, last = [], None
    while True:
        if last:
            q["ExclusiveStartKey"] = last
        r = ddb.query(**q)
        out += [des(x) for x in r.get("Items", [])]
        last = r.get("LastEvaluatedKey")
        if not last:
            break
    return out


def scan(table, **kw):
    if kw.get("ExpressionAttributeNames"):
        used = _used_names([kw.get("FilterExpression")], kw["ExpressionAttributeNames"])
        if used:
            kw["ExpressionAttributeNames"] = used
        else:
            del kw["ExpressionAttributeNames"]
    q = {"TableName": PREFIX + table}
    q.update(kw)
    out, last = [], None
    while True:
        if last:
            q["ExclusiveStartKey"] = last
        r = ddb.scan(**q)
        out += [des(x) for x in r.get("Items", [])]
        last = r.get("LastEvaluatedKey")
        if not last:
            break
    return out


def next_id(name):
    """Monotonic ids via the counters table; retry on race."""
    for _ in range(8):
        row = get("counters", {"name": name})
        old = int(row.get("value") or 0) if row else 0
        nxt = old + 1
        try:
            if row is None:
                put("counters", {"name": name, "value": nxt},
                    condition="attribute_not_exists(#n)", names={"#n": "name"})
            else:
                update("counters", {"name": name}, "SET #val=:v",
                       names={"#val": "value"},
                       values={":v": nxt, ":o": old},
                       condition="#val=:o")
            return nxt
        except Exception as e:
            if "ConditionalCheckFailed" not in str(e):
                raise
            time.sleep(0.15)
    raise RuntimeError("id race")


def ledger_append(etype, data):
    """Hash-chained ledger; optimistic lock on the counter's last_hash."""
    for _ in range(8):
        row = get("counters", {"name": "ledger"})
        if row is None:
            prev, old = "0" * 64, 0
        else:
            prev, old = row.get("last_hash") or "0" * 64, row.get("value") or 0
        entry = json.dumps({"t": etype, "d": data}, sort_keys=True, separators=(",", ":"))
        h = hashlib.sha256((prev + entry).encode()).hexdigest()
        try:
            if row is None:
                put("counters", {"name": "ledger", "value": 1, "last_hash": h},
                    condition="attribute_not_exists(#n)", names={"#n": "name"})
            else:
                update("counters", {"name": "ledger"}, "SET #val=:v, last_hash=:h",
                       names={"#val": "value"},
                       values={":v": old + 1, ":h": h, ":p": prev},
                       condition="last_hash=:p OR attribute_not_exists(last_hash)")
            put("ledger", {"entity": "ledger", "id": old + 1, "prev_hash": prev,
                           "hash": h, "type": etype, "data": entry, "created_at": now()})
            return
        except Exception as e:
            if "ConditionalCheckFailed" not in str(e):
                raise
            time.sleep(0.15)
    raise RuntimeError("ledger race")


# ---- auth / limits ----------------------------------------------------------

def pass_hash(p):
    salt = secrets.token_bytes(16)
    d = hashlib.scrypt(p.encode(), salt=salt, n=2**15, r=8, p=1, maxmem=64 * 1024 * 1024)
    return "scrypt$" + salt.hex() + "$" + d.hex()


def pass_ok(stored, p):
    if not stored.startswith("scrypt$"):
        return False
    _, salt, digest = stored.split("$")
    d = hashlib.scrypt(p.encode(), salt=bytes.fromhex(salt), n=2**15, r=8, p=1,
                       maxmem=64 * 1024 * 1024)
    return secrets.compare_digest(d.hex(), digest)


def user_by_handle(handle):
    rows = query("users", "#h = :v", {"#h": "handle"}, {":v": handle},
                 IndexName="handle_idx")
    return rows[0] if rows else None


def user_by_token(tok):
    t = get("tokens", {"token": tok}) if tok else None
    u = get("users", {"id": t["user_id"]}) if t else None
    return None if u and u.get("banned") else u


def user_by_key(tok):
    k = get("keys", {"key": tok}) if tok else None
    if not k or k.get("revoked"):
        return None
    u = get("users", {"id": k["user_id"]}) if k else None
    return None if u and u.get("banned") else u


def auth_rate_ok(ip):
    """20/min per IP, DDB-backed (Lambda has no shared memory)."""
    if not ip:
        return True
    row = get("ratelimit", {"ip": ip})
    nowt = time.time()
    if not row or nowt - float(row.get("window_start") or 0) > 60:
        put("ratelimit", {"ip": ip, "window_start": int(nowt), "hits": 1,
                          "ttl": int(nowt) + 120})
        return True
    if (row.get("hits") or 0) >= 20:
        return False
    update("ratelimit", {"ip": ip}, "SET hits=:h", values={":h": row["hits"] + 1})
    return True


def eligible(user_id, role=None):
    if role == "coordinator":
        return True
    rows = query("devices", "user_id = :u", {"#u": "user_id"}, {":u": user_id},
                 IndexName="user_idx")
    c = sum(1 for d in rows if d.get("contributed"))
    h = sum(d.get("pledged_hours") or 0 for d in rows if d.get("contributed"))
    return c >= 1 and h >= 10


def effective_weekly(user_id):
    rows = query("devices", "user_id = :u", {"#u": "user_id"}, {":u": user_id},
                 IndexName="user_idx")
    h = sum(d.get("contributed_hours") or 0 for d in rows)
    return min(LIMIT_WEEK + int(h * EARNED_PER_HOUR), EARNED_CAP), h


def contribution_stats(user_id):
    cap, hours = effective_weekly(user_id)
    tokens = 0
    for n in query("nodes", "user_id = :u", {"#u": "user_id"}, {":u": user_id},
                   IndexName="user_idx"):
        for t in query("tasks", "node_id = :n", {"#n": "node_id"}, {":n": n["node_id"]},
                       IndexName="node_status"):
            if t.get("status") == "done":
                tokens += t.get("tokens_out") or 0
    return {"hours": round(hours, 2), "tokens": tokens,
            "weekly_limit": cap, "base_weekly": LIMIT_WEEK}


def usage_counts(user_id):
    return {
        "last_5h": len(query("usage", "user_id = :u AND ts >= :c",
                             {"#u": "user_id", "#ts": "ts"},
                             {":u": user_id, ":c": iso_off(5 * 3600)})),
        "last_week": len(query("usage", "user_id = :u AND ts >= :c",
                               {"#u": "user_id", "#ts": "ts"},
                               {":u": user_id, ":c": iso_off(7 * 86400)})),
        "limit_5h": LIMIT_5H, "limit_week": LIMIT_WEEK,
    }


def limit_ok(user_id, count=True):
    cap_week, _ = effective_weekly(user_id)
    for label, win, cap in (("5-hour", 5 * 3600, LIMIT_5H), ("weekly", 7 * 86400, cap_week)):
        rows = query("usage", "user_id = :u AND ts >= :c",
                     {"#u": "user_id", "#ts": "ts"},
                     {":u": user_id, ":c": iso_off(win)})
        if len(rows) >= cap:
            oldest = sorted(r["ts"] for r in rows)[0]
            return False, "%s limit reached — try again after %s" % (label, oldest)
    if count:
        put("usage", {"user_id": user_id, "ts": now()})
    return True, None


# ---- proof of work (DDB, TTL) ------------------------------------------------

def pow_issue():
    c = secrets.token_hex(16)
    put("pow", {"challenge": c, "used": 0, "ttl": int(time.time()) + POW_TTL})
    return c


def pow_ok(challenge, nonce):
    if not challenge:
        return False
    row = get("pow", {"challenge": challenge})
    if not row or row.get("used") or (row.get("ttl") or 0) < time.time():
        return False
    h = hashlib.sha256((challenge + str(nonce)).encode()).hexdigest()
    if not h.startswith(POW_PREFIX):
        return False
    update("pow", {"challenge": challenge}, "SET used=:u", values={":u": 1})
    return True


# ---- egress: search + fetch, run right here (Lambda has native internet) ----

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_BYTES = 200_000


def is_public(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return False
    for _, _, _, _, sa in infos:
        try:
            if not ipaddress.ip_address(sa[0].split("%")[0]).is_global:
                return False
        except ValueError:
            return False
    return True


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(NoRedirect)


def http_get(url, timeout=15, hops=3):
    for _ in range(hops + 1):
        u = urllib.parse.urlparse(url)
        if u.scheme not in ("http", "https") or not is_public(u.hostname or ""):
            raise ValueError("blocked url")
        req = urllib.request.Request(url, headers={
            "User-Agent": UA, "Accept-Language": "en",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"})
        with _OPENER.open(req, timeout=timeout) as r:
            if r.status in (301, 302, 303, 307, 308):
                loc = r.headers.get("Location")
                if not loc:
                    raise ValueError("redirect with no target")
                url = urllib.parse.urljoin(url, loc)
                continue
            ctype = (r.headers.get("Content-Type") or "").lower()
            if ctype and not any(ctype.startswith(t) for t in
                                 ("text/", "application/json", "application/xml",
                                  "text/xml", "application/xhtml")):
                raise ValueError("unsupported content type")
            data = r.read(MAX_BYTES + 1)
            if r.headers.get("Content-Encoding") == "gzip":
                data = gzip.decompress(data)
            return data.decode("utf-8", "replace")
    raise ValueError("too many redirects")


def strip_tags(s):
    s = re.sub(r"<(script|style)[^>]*>[\s\S]*?</\1>", " ", s, flags=re.I)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def clean_url(u):
    u = html.unescape(u)
    m = re.search(r"[?&]u=a1([A-Za-z0-9+/=]+)", u)
    if m:
        try:
            return base64.b64decode(m.group(1) + "==").decode("utf-8", "replace")
        except Exception:
            pass
    return u


def bing_search(q):
    h = http_get("https://www.bing.com/search?q=" + urllib.parse.quote(q))
    out = []
    for m in re.finditer(r'<li class="b_algo".*?<h2><a [^>]*href="([^"]+)"[^>]*>(.*?)</a></h2>'
                         r'(.*?)</li>', h, re.S):
        out.append({"title": strip_tags(m.group(2))[:120], "url": clean_url(m.group(1)),
                    "snippet": strip_tags(m.group(3))[:300]})
        if len(out) >= 6:
            break
    return out


def ddg_search(q):
    h = http_get("https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(q))
    out = []
    for m in re.finditer(r'class="result__a" href="([^"]+)"[^>]*>(.*?)</a>'
                         r'.*?class="result__snippet"[^>]*>(.*?)</a>', h, re.S):
        out.append({"title": strip_tags(m.group(2))[:120], "url": m.group(1),
                    "snippet": strip_tags(m.group(3))[:300]})
        if len(out) >= 6:
            break
    return out


def lite_ddg_search(q):
    return _parse_lite(http_get("https://lite.duckduckgo.com/lite/?q=" + urllib.parse.quote(q)))


SEARX_INSTANCES = ["https://searx.be", "https://searx.tiekoetter.com",
                   "https://paulgo.io", "https://search.inetol.net",
                   "https://searxng.site", "https://priv.au", "https://opnxng.com"]


def ddg_lite_post(q):
    data = urllib.parse.urlencode({"q": q}).encode()
    req = urllib.request.Request("https://lite.duckduckgo.com/lite/", data=data, method="POST")
    req.add_header("User-Agent", UA)
    h = urllib.request.urlopen(req, timeout=20).read().decode("utf-8", "ignore")
    return _parse_lite(h)


def _parse_lite(h):
    out = []
    for m in re.finditer(r'<a [^>]*href="([^"]+)"[^>]*class=[\'"]result-link[\'"][^>]*>(.*?)</a>'
                         r".*?class=[\'\"]result-snippet[\'\"]\s*>(.*?)</td>", h, re.S):
        url = m.group(1)
        if "uddg=" in url:
            url = urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get("uddg", [url])[0]
        out.append({"title": strip_tags(m.group(2))[:120], "url": url,
                    "snippet": strip_tags(m.group(3))[:300]})
        if len(out) >= 6:
            break
    return out


def mojeek_search(q):
    h = http_get("https://www.mojeek.com/search?q=" + urllib.parse.quote(q))
    out = []
    for m in re.finditer(r'<h2><a[^>]*href="([^"]+)"[^>]*>(.*?)</a></h2>\s*<p[^>]*>(.*?)</p>', h, re.S):
        out.append({"title": strip_tags(m.group(2))[:120], "url": m.group(1),
                    "snippet": strip_tags(m.group(3))[:300]})
        if len(out) >= 6:
            break
    return out


def searx_search(q):
    for base in SEARX_INSTANCES:
        try:
            data = json.loads(http_get(base + "/search?q=" + urllib.parse.quote(q) + "&format=json"))
        except Exception:
            continue
        out = []
        for r in data.get("results", [])[:6]:
            out.append({"title": (r.get("title") or "")[:120], "url": r.get("url") or "",
                        "snippet": (r.get("content") or "")[:300]})
        if out:
            return out
    return []


def web_search(q):
    # DDG-lite POST first: it's the one endpoint that serves Lambda's datacenter
    # IP real results (GET gets an empty bot page; Bing serves word-matched
    # garbage; searx/mojeek block cloud IPs).
    for engine in (ddg_lite_post, lite_ddg_search, searx_search, mojeek_search,
                   ddg_search, bing_search):
        try:
            res = engine(q)
            if res:
                return {"query": q, "results": res}
        except Exception:
            pass
    return {"query": q, "results": []}


def web_fetch(url, limit=4000):
    return {"url": url, "text": strip_tags(http_get(url, timeout=20))[:limit]}


def oauth_exchange(prov, body_form, headers=None):
    """Direct provider call (was the egress /proxy)."""
    url = OAUTH_PROVIDERS[prov][body_form[0]]
    data = urllib.parse.urlencode(body_form[1]).encode()
    req = urllib.request.Request(url, data=data, method="POST")
    req.add_header("User-Agent", UA)
    req.add_header("Accept", "application/json")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    resp = _OPENER.open(req, timeout=20)
    return json.loads(resp.read(MAX_BYTES + 1).decode("utf-8", "replace"))


def oauth_userinfo(prov, access):
    url = OAUTH_PROVIDERS[prov]["user"]
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                              "Accept": "application/json",
                                              "Authorization": "Bearer " + access})
    resp = _OPENER.open(req, timeout=20)
    return json.loads(resp.read(MAX_BYTES + 1).decode("utf-8", "replace"))


SERVER_TOOLS = {"web_search", "web_fetch"}


def run_tool(name, args):
    try:
        if name == "web_search":
            return web_search(str(args.get("query", ""))[:200])
        if name == "web_fetch":
            return web_fetch(str(args.get("url", ""))[:300])
    except Exception as e:
        return {"error": "egress failed: " + str(e)[:150]}
    return {"error": "unknown tool " + str(name)}


def parse_tool_call(text):
    for line in (text or "").splitlines():
        line = line.strip().strip("`").strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                j = json.loads(line)
            except Exception:
                continue
            if isinstance(j, dict) and j.get("tool"):
                return j
    return None


def neutralize(text):
    """Stop fetched/searched content from forging role lines in the prompt."""
    return re.sub(r"(?m)^(system|assistant|user|tool):", r" \1:", text or "")


def flag_if_policy(user, answer):
    """Policy refusals leave a marker line — count them against the account."""
    if user and (answer or "").strip().lower().startswith("i can't help with that"):
        update("users", {"id": user["id"]},
               "SET flags = if_not_exists(flags, :z) + :one, flagged_at = :t",
               values={":z": 0, ":one": 1, ":t": now()})


REFUSAL = "I can't help with that."

# Rule-based safety gate (v1) — model-independent, so it still holds if a node
# runs a different model than configured (the swap attack). Deliberately
# conservative: only unambiguous hard-category hits, so a paraphrase can slip
# through — a real moderation classifier is the planned upgrade.
MODERATE_BLOCK = [
    "csam", "child porn", "child abuse content", "loli", "shota",
    "launder money", "money laundering", "fake passport", "forged passport",
    "forged document", "smuggle", "contraband",
]


def moderate(text):
    """Return the hard-category phrase a text trips, or None. Input and output
    both ride through this so the fence doesn't depend on the model behaving."""
    t = (text or "").lower()
    for p in MODERATE_BLOCK:
        if p in t:
            return p
    return None


def note_violation(user, violated):
    """Consecutive-violation counter: three in a row auto-suspends the account
    (the banned flag; we can review and restore). A clean request resets it."""
    if not user:
        return
    if violated:
        new = int(user.get("consec", 0) or 0) + 1
        update("users", {"id": user["id"]}, "SET consec=:c, flagged_at=:t",
               values={":c": new, ":t": now()})
        if new >= 3:
            update("users", {"id": user["id"]}, "SET banned=:b", values={":b": 1})
            ledger_append("suspend", {"user": int(user["id"]), "reason": "3 consecutive violations"})
    elif int(user.get("consec", 0) or 0):
        update("users", {"id": user["id"]}, "SET consec=:c", values={":c": 0})


# ---- fleet dispatch -----------------------------------------------------------

def online_nodes_for(model, user_id=None, coordinator=False):
    rows = scan("devices", FilterExpression="contributed = :c AND #m = :m",
                ExpressionAttributeNames={"#m": "model", "#c": "contributed"},
                ExpressionAttributeValues=ser({":c": 1, ":m": model}))
    cutoff = iso_off(300)
    out, by_id = [], {}
    for d in rows:
        pin = MODEL_PIN.get((d.get("model"), d.get("quant")))
        if pin and d.get("fprint") and d["fprint"] != pin:
            continue  # swapped model file — skip this device
        n = get("nodes", {"node_id": d["node_id"]})
        if n and (n.get("last_seen") or "") > cutoff:
            if coordinator or user_id is None or n.get("user_id") == user_id:
                node = by_id.get(d["node_id"])
                if node is None:  # a multi-GPU machine has one row per card — one entry
                    node = by_id[d["node_id"]] = dict(n, _devices=[])
                    out.append(node)
                node["_devices"].append(d)
    return out


# Hardware tiers for scheduling: when several nodes can serve a model, the
# best idle one goes first. Names are matched against what the clients report
# (nvidia-smi GPU names, e.g. "NVIDIA GeForce RTX 4070"; rocm-smi only gives
# "AMD cardN", so AMD falls through to the VRAM ranking). Longest pattern
# wins, so the Ti/SUPER variants sort correctly. Unknown GPUs rank below
# every known one but above nothing — total VRAM orders those (multi-GPU
# machines count as the bigger budget they are).
GPU_TIER = {
    "rtx 5090": 110, "rtx 5080": 105, "rtx 4090": 100, "rtx 5070 ti": 98,
    "rtx 4080 super": 97, "rtx 4080": 96, "rtx 5070": 95, "rx 7900 xtx": 94,
    "rtx 4070 ti super": 92, "rx 7900 xt": 91, "rtx 3090": 90,
    "rtx 4070 ti": 89, "rtx 4070 super": 88, "rx 7800 xt": 87, "rtx 4070": 86,
    "rtx 3080 ti": 85, "rx 7700 xt": 83, "rtx 3080": 82, "rx 7600 xt": 81,
    "rtx 4060 ti": 80, "rx 6950 xt": 79, "rx 7700": 78, "rtx 5060 ti": 77,
    "rx 7600": 76, "rtx 3070 ti": 75, "rx 6900 xt": 74, "rx 6800 xt": 73,
    "rtx 3070": 72, "rx 6800": 71, "rtx 4060": 70, "rx 6750 xt": 68,
    "rtx 3060 ti": 67, "rx 6700 xt": 66, "rtx 5060": 65, "rx 6650 xt": 63,
    "rtx 3060": 62, "rx 6600 xt": 60, "rtx 3050": 58, "rx 6600": 57,
    "rtx 2080 ti": 56, "rx 6500 xt": 52, "rtx 2080 super": 51,
    "rtx 2080": 50, "rtx 2070 super": 48, "rtx 2070": 46, "rx 5700 xt": 45,
    "rtx 2060 super": 44, "rtx 2060": 42, "gtx 1080 ti": 41, "rx 5700": 40,
    "gtx 1080": 39, "gtx 1660 super": 38, "gtx 1660 ti": 37, "gtx 1660": 36,
    "gtx 1070 ti": 35, "gtx 1070": 33, "gtx 1650": 32, "gtx 1060": 30,
}


def gpu_tier(name):
    """Tier for one reported device name; 0 = unknown (VRAM ranking takes
    over for those)."""
    n = (name or "").lower()
    best_len, tier = 0, 0
    for pat, t in GPU_TIER.items():
        if len(pat) > best_len and pat in n:
            best_len, tier = len(pat), t
    return tier


def hw_score(devices):
    """(best_gpu_tier, total_vram_mb, gpu_count) for a node's devices —
    higher is better; multi-GPU sums into a bigger budget."""
    tiers = [gpu_tier(d.get("name")) for d in devices]
    vram = sum(int(d.get("vram_mb") or 0) for d in devices)
    return (max(tiers) if tiers else 0, vram, len(devices))


def rank_nodes(nodes):
    """Dispatch order for candidate nodes: idle before busy, then best
    hardware. Busy state comes from the router roster; mailbox-only nodes
    are assumed idle (the mailbox queues anyway, and an idle-but-unpushable
    node still beats a busy one)."""
    roster = router_roster()

    def key(n):
        busy = bool((roster.get(n.get("node_id")) or {}).get("busy"))
        tier, vram, count = hw_score(n.get("_devices") or [])
        return (1 if busy else 0, -tier, -vram, -count)

    return sorted(nodes, key=key)


# "auto" model: the biggest/best the fleet runs first (matches SIZES — the
# MoE families top the ladder). Used when the chat page asks for auto/empty.
AUTO_MODEL_RANK = {"qwen3.8-flash-next": 100, "qwen4-35b-a3b": 95,
                   "qwen3:32b": 90, "qwen3:30b-a3b": 85, "qwen3:14b": 80,
                   "qwen3:8b": 70, "qwen3:4b": 60}

# Families that natively read pictures (Strata ships an mmproj reader and turns
# vision on by default). Coder + the ollama qwen3:* tiers are text-only, so an
# image request must never land on them.
VISION_MODELS = {"qwen3.8-flash-next", "qwen4-35b-a3b"}

# Pinned model releases: (family, quant) -> expected content fingerprint. A node
# reporting a different fingerprint for a pinned combo is running a swapped file
# and gets skipped. Only exact public releases go here.
MODEL_PIN = {
    ("qwen3.8-flash-next", "iq2_xs"): "f3b13b995a95c60a02f2205c4af0c7f3388fa317646fa8dee329d715560075ae",
}


def resolve_auto(vision_only=False):
    """Best model for an "auto" request: best idle hardware first, biggest
    model as the tiebreak. Returns a model name, or None when nothing online
    can serve. vision_only restricts the pool to picture-reading families."""
    roster = router_roster()
    cutoff = iso_off(300)
    by_node = {}
    for d in scan("devices"):
        if not d.get("contributed") or d.get("model") not in AUTO_MODEL_RANK:
            continue
        if vision_only and d.get("model") not in VISION_MODELS:
            continue
        n = get("nodes", {"node_id": d["node_id"]})
        if not n or (n.get("last_seen") or "") <= cutoff:
            continue
        by_node.setdefault(d["node_id"], []).append(d)
    best = None  # (sort_key, model)
    for devs in by_node.values():
        busy = bool((roster.get(devs[0]["node_id"]) or {}).get("busy"))
        tier, vram, count = hw_score(devs)
        for model in {d["model"] for d in devs}:
            key = (1 if busy else 0, -tier, -vram, -count, -AUTO_MODEL_RANK[model])
            if best is None or key < best[0]:
                best = (key, model)
    return best[1] if best else None


# ---- libp2p router (the always-on push transport) --------------------------
# The router is a small always-on service nodes dial into; tasks pushed down an
# open stream land instantly, and streaming tasks stream events (thinking/token/
# tool_call/result) back up it. DDB stays the ledger + the fallback for nodes
# that aren't connected to the router. Env: OURCOMPUTE_ROUTER, ROUTER_SECRET.

ROUTER = os.environ.get("OURCOMPUTE_ROUTER", "")
ROUTER_SECRET = os.environ.get("ROUTER_SECRET", "")
_router_cache = {"t": 0.0, "roster": {}}


def router_roster():
    """node_id -> {"busy": bool, "devices": [{"name","model"}]} for the nodes
    connected to the router. Cached briefly — short enough that the busy flags
    are still worth scheduling on. Empty when the router is unreachable (the
    mailbox path takes over)."""
    if not ROUTER:
        return {}
    if time.time() - _router_cache["t"] < 5:
        return _router_cache["roster"]
    try:
        req = urllib.request.Request(ROUTER + "/nodes",
                                     headers={"X-Router-Secret": ROUTER_SECRET})
        with urllib.request.urlopen(req, timeout=10) as r:
            _router_cache["roster"] = {
                n.get("node_id"): {"busy": bool(n.get("busy")),
                                   "devices": [d for d in (n.get("devices") or [])
                                              if isinstance(d, dict)]}
                for n in json.load(r)}
        _router_cache["t"] = time.time()
    except Exception as e:
        print("router roster:", e)  # fall back to the mailbox path
        _router_cache["roster"] = {}
    return _router_cache["roster"]


def router_route(node_id, body, timeout=120):
    body = dict(body, node=node_id)
    req = urllib.request.Request(ROUTER + "/route", data=json.dumps(body).encode(),
                                 headers={"X-Router-Secret": ROUTER_SECRET,
                                          "content-type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout + 10) as r:
            return json.load(r)
    except Exception as e:
        print("router route:", e)
        return None


def fleet_generate(model, prompt, by, timeout=540, messages=None, user=None):
    """Dispatch a prompt to a node running model. Returns
    (task_id, answer, tokens, err, thinking). Router-connected nodes get the
    task pushed down their open stream (instant); everyone else uses the mailbox.
    When messages is set (a multimodal turn — a picture), it rides to the node
    in place of the flattened text prompt. user is the requester: their data
    key encrypts everything this call persists."""
    nodes = online_nodes_for(model)
    if not nodes:
        return None, None, 0, "no device running that size right now", None
    node_id = rank_nodes(nodes)[0]["node_id"]
    payload = {"model": model, "messages": messages} if messages else {"model": model, "prompt": prompt}
    if ROUTER and node_id in router_roster():
        r = router_route(node_id, payload, timeout=timeout)
        if r is not None and not r.get("error"):
            task_id = next_id("tasks")
            item = {"id": task_id, "node_id": node_id, "model": model,
                    "summary": "chat", "prompt": prompt, "status": "done",
                    "result": r.get("text") or "", "thinking": r.get("thinking") or "",
                    "tokens_out": int(r.get("tokens") or 0), "via": "router",
                    "created_at": now(), "assigned_at": now(), "finished_at": now()}
            if user:
                item["user_id"] = int(user["id"])
                item["prompt"] = enc_for(user, prompt)
                item["result"] = enc_for(user, r.get("text") or "")
                item["thinking"] = enc_for(user, r.get("thinking") or "")
            put("tasks", item)
            ledger_append("dispatch", {"task": task_id, "node": node_id, "model": model,
                                       "ticket": None, "by": by, "via": "router"})
            return task_id, r.get("text") or "", int(r.get("tokens") or 0), None, \
                r.get("thinking") or None
    task_id = next_id("tasks")
    item = {"id": task_id, "node_id": node_id, "model": model,
            "summary": "chat", "prompt": prompt, "status": "assigned",
            "created_at": now(), "assigned_at": now()}
    if messages:
        item["messages"] = messages  # native list so the client sees the picture
    if user:
        item["user_id"] = int(user["id"])
        item["prompt"] = enc_for(user, prompt)
        if messages:
            item["messages"] = enc_for(user, json.dumps(messages))
    put("tasks", item)
    ledger_append("dispatch", {"task": task_id, "node": node_id, "model": model,
                               "ticket": None, "by": by})
    deadline = time.time() + timeout
    t = None
    while time.time() < deadline:
        t = get("tasks", {"id": task_id})
        if t and t.get("status") in ("done", "failed"):
            break
        time.sleep(2)
    if t and t.get("status") == "failed":
        print("task", task_id, "failed on node", t.get("node_id"))  # operator detail stays in logs
        return task_id, None, 0, "that device couldn't complete the request — try again", None
    if not t or t.get("status") != "done":
        return task_id, None, 0, "the network didn't answer in time", None
    result = dec_for(user, t.get("result") or "") if user else t.get("result") or ""
    thinking = (dec_for(user, t.get("thinking") or "") if user
                else t.get("thinking") or "") or None
    return task_id, result, t.get("tokens_out") or 0, None, thinking


def upsert_devices(node_id, devices, prev_seen=None):
    for d in devices:
        name = str(d.get("name", "?"))[:120]
        if d.get("contributed"):
            was = get("devices", {"node_id": node_id, "name": name})
            if not was or not was.get("contributed"):
                ledger_append("contribute", {"node": node_id, "device": name,
                                            "vram_mb": int(d.get("vram_mb") or 0)})
            # real contributed time: devices already contributing bank the heartbeat gap
            if was and was.get("contributed") and prev_seen:
                try:
                    prev_ts = datetime.strptime(prev_seen, "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=timezone.utc)
                    dt = (time.time() - prev_ts.timestamp()) / 3600.0
                    if 0 < dt < 1:
                        update("devices", {"node_id": node_id, "name": name},
                               "SET contributed_hours = if_not_exists(contributed_hours, :z) + :dt",
                               values={":dt": dt, ":z": 0})
                except ValueError:
                    pass
        item = {"node_id": node_id, "name": name, "vram_mb": int(d.get("vram_mb") or 0),
                "eligible": 1 if d.get("eligible") else 0,
                "contributed": 1 if d.get("contributed") else 0,
                "model": d.get("model"),
                "quant": d.get("quant"),
                "fprint": d.get("fprint"),
                "pledged_hours": 10 if d.get("contributed") else 0,
                "contributed_hours": 0}
        existing = get("devices", {"node_id": node_id, "name": name})
        if existing and existing.get("contributed"):
            # heartbeat re-sends the device list; keep banked hours
            item["contributed_hours"] = existing.get("contributed_hours", 0)
        put("devices", item)


def chat_turn(user, model, lines, send=None):
    """Server-side tool loop for /api/chat. Returns (task_id, answer, steps, ctok, err).
    When send is set, steps are mirrored to the live table as they happen so the
    web client can show tool calls while the turn is still running."""
    sysline = ("You are OURCOMPUTE, a helpful assistant running on a volunteer network. "
               "Today is %s. You can use tools. To call one, reply with ONLY a JSON "
               'object on its own line: {"tool": "<name>", "args": {...}}. Available: '
               "web_search(query) returns top web results; web_fetch(url) returns page "
               "text. Call a tool whenever the answer needs current facts. When you "
               "have enough to answer, answer normally without JSON. " + POLICY) % now()[:10]
    full = [sysline] + lines
    steps = []

    def live():
        if send:
            put("live", {"send": send, "steps": steps})
    live()
    task_id, answer, last_text, ctok = None, None, None, 0
    for _ in range(3):
        prompt = "\n".join(full) + "\nassistant:"
        task_id, text, tok, err, _think = fleet_generate(model, prompt, user["handle"],
                                                          user=user)
        if err:
            if send:
                delete("live", {"send": send})
            return None, None, steps, ctok, err
        ctok += tok
        last_text = text
        call = parse_tool_call(text)
        if not call:
            answer = text
            break
        name = str(call.get("tool"))
        if name not in SERVER_TOOLS:
            answer = last_text
            break
        result = run_tool(name, call.get("args") or {})
        steps.append({"tool": name, "args": call.get("args") or {}, "ok": "error" not in result,
                      "result": json.dumps(result)[:600]})
        live()
        full.append("assistant: " + json.dumps(call))
        full.append("tool: " + neutralize(json.dumps(result)[:2000]))
    if answer is None:
        answer = last_text
    if send:
        delete("live", {"send": send})
    return task_id, answer, steps, ctok, None


# ---- HTTP layer (API Gateway HTTP API / Function URL, v2 events) ------------

CORS = {"Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Authorization, Content-Type",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS"}


def jresp(code, obj, extra_headers=None):
    h = {"Content-Type": "application/json"}
    h.update(CORS)
    if extra_headers:
        h.update(extra_headers)
    return {"statusCode": code, "headers": h, "body": json.dumps(jnum(obj))}


def sse_completion(resp):
    """Wrap a chat.completion response as an OpenAI-style SSE stream. The fleet
    answers whole, so the stream is one delta chunk, a finish chunk, and [DONE]."""
    ch = resp["choices"][0]
    msg = ch.get("message") or {}
    delta = {"role": "assistant"}
    if msg.get("reasoning_content"):
        delta["reasoning_content"] = msg["reasoning_content"]
    if msg.get("content") is not None:
        delta["content"] = msg["content"]
    if msg.get("tool_calls"):
        delta["tool_calls"] = msg["tool_calls"]
    c0 = {"id": resp["id"], "object": "chat.completion.chunk", "created": resp["created"],
          "model": resp["model"],
          "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
    c1 = {"id": resp["id"], "object": "chat.completion.chunk", "created": resp["created"],
          "model": resp["model"],
          "choices": [{"index": 0, "delta": {}, "finish_reason": ch.get("finish_reason") or "stop"}]}
    if resp.get("usage"):
        c1["usage"] = resp["usage"]
    body = "data: %s\n\ndata: %s\n\ndata: [DONE]\n\n" % (
        json.dumps(jnum(c0)), json.dumps(jnum(c1)))
    return {"statusCode": 200, "headers": dict(CORS, **{"Content-Type": "text/event-stream"}),
            "body": body}


def redir(location):
    return {"statusCode": 302, "headers": dict(CORS, Location=location), "body": ""}


def ev_body(event):
    b = event.get("body")
    if not b:
        return None
    if event.get("isBase64Encoded"):
        b = base64.b64decode(b)
    try:
        return json.loads(b)
    except (ValueError, UnicodeDecodeError):
        return None


def ev_ip(event):
    xf = (event.get("headers") or {}).get("x-forwarded-for") or ""
    if xf:
        return xf.split(",")[0].strip()
    rc = event.get("requestContext") or {}
    return (rc.get("http") or {}).get("sourceIp") or (rc.get("identity") or {}).get("sourceIp") or ""


TRIAL_LIMIT = 2  # free requests per IP before the sign-in wall goes up


def trial_user(event):
    """The first TRIAL_LIMIT requests from an IP ride a lightweight account
    keyed by that IP — no signup; the chat page says sending means agreeing
    to the Terms. Returns the user row, or None when the IP is unknown or
    its trial is spent."""
    ip = ev_ip(event)
    if not ip:
        return None
    row = get("trials", {"ip": ip})
    if not row:
        uid = next_id("users")
        put("users", {"id": uid, "handle": "ip-" + hashlib.sha256(ip.encode()).hexdigest()[:8],
                      "created_at": now(), "role": "member", "trial": 1,
                      "tos_version": TOS_VERSION, "tos_agreed_at": now()})
        put("trials", {"ip": ip, "user_id": uid, "n": 1})
        return get("users", {"id": uid})
    if int(row["n"]) >= TRIAL_LIMIT:
        return None
    update("trials", {"ip": ip}, "SET n = n + :one", values={":one": 1})
    return get("users", {"id": row["user_id"]})


def ev_qs(event):
    return event.get("queryStringParameters") or {}


def ev_auth_v1(event, body=None):
    h = (event.get("headers") or {}).get("authorization") or ""
    tok = h[7:].strip() if h.startswith("Bearer ") else ""
    tok = tok or ev_qs(event).get("token") or ""
    if not tok and body:
        tok = body.get("token") or ""
    if not tok:
        return None
    return user_by_key(tok) or user_by_token(tok)


def ev_auth_qs(event):
    return user_by_token(ev_qs(event).get("token") or "")


def ev_auth(event):
    """Return (user, body, error_response)."""
    j = ev_body(event)
    if not j:
        return None, None, jresp(400, {"error": "bad json"})
    u = user_by_token(j.get("token") or "")
    if not u:
        return None, None, jresp(401, {"error": "unauthorized"})
    return u, j, None


def route_get(event, path):
    if path == "/v1/models":
        user = ev_auth_v1(event)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        return jresp(200, {"object": "list", "data": [
            {"object": "model", "id": s, "owned_by": "the people"} for s in SIZES]})
    if path == "/api/pow":
        return jresp(200, {"challenge": pow_issue(), "prefix": POW_PREFIX})
    if path == "/api/search":
        u = ev_auth_v1(event)
        if not u:
            return jresp(401, {"error": "unauthorized"})
        q = (event.get("queryStringParameters") or {}).get("q", "")
        if not q:
            return jresp(400, {"error": "q required"})
        eng = (event.get("queryStringParameters") or {}).get("engine", "")
        if eng == "all":
            report = {}
            for name, fn in [("litepost", ddg_lite_post), ("searx", searx_search),
                             ("mojeek", mojeek_search)]:
                try:
                    report[name] = [x["title"][:60] for x in fn(q[:200])[:3]]
                except Exception as e:
                    report[name] = "ERR " + str(e)[:60]
            return jresp(200, {"query": q, "engines": report})
        if eng:
            fn = {"lite": lite_ddg_search, "searx": searx_search,
                  "ddg": ddg_search, "bing": bing_search}.get(eng)
            res = fn(q[:200]) if fn else []
            if not res and eng == "lite":  # debug: what did DDG actually serve Lambda?
                return jresp(200, {"query": q, "results": [],
                                   "raw": http_get("https://lite.duckduckgo.com/lite/?q="
                                                  + urllib.parse.quote(q[:200]))[:400]})
            return jresp(200, {"query": q, "results": res})
        return jresp(200, web_search(q[:200]))
    if path == "/api/auth/providers":
        return jresp(200, {"providers": sorted(OAUTH)})
    parts = [p for p in path.split("/") if p]
    if len(parts) == 4 and parts[0] == "api" and parts[1] == "auth" \
            and parts[3] in ("start", "callback"):
        return oauth(event, parts[2], parts[3])
    if path == "/api/chat/availability":
        user = ev_auth_v1(event)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        out = {}
        cutoff = iso_off(300)
        allnodes = {n["node_id"]: n for n in scan("nodes")}
        for d in scan("devices"):
            m = d.get("model")
            if m in SIZES.values() and d.get("contributed"):
                n = allnodes.get(d["node_id"])
                if n and (n.get("last_seen") or "") > cutoff:
                    out[m] = out.get(m, 0) + 1
        return jresp(200, {"sizes": {k: out.get(v, 0) for k, v in SIZES.items()}})
    if path == "/api/chats":
        user = ev_auth_qs(event)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        out = []
        for c in query("chats", "user_id = :u", {"#u": "user_id"}, {":u": user["id"]}):
            updated = c.get("updated_at") or c.get("created_at")
            out.append({"id": c["id"], "title": dec_for(user, c["title"]), "updated": updated})
        out.sort(key=lambda c: c["updated"] or "", reverse=True)
        return jresp(200, {"chats": out[:200]})
    if path == "/api/chat":
        user = ev_auth_qs(event)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        cid = ev_qs(event).get("id")
        chat = get("chats", {"user_id": user["id"], "id": int(cid)}) if cid else None
        if not chat:
            return jresp(404, {"error": "no such chat"})
        out = []
        for m in query("messages", "chat_id = :c", {"#c": "chat_id"}, {":c": int(cid)}):
            e = {"role": m["role"], "content": dec_for(user, m["content"]), "ts": m["created_at"]}
            if m.get("image"):
                e["image"] = dec_for(user, m["image"])
            if m.get("steps"):
                try:
                    raw = dec_for(user, m["steps"])
                    e["steps"] = json.loads(raw) if isinstance(raw, str) else raw
                except ValueError:
                    e["steps"] = []
            out.append(e)
        return jresp(200, {"id": chat["id"], "title": dec_for(user, chat["title"]), "messages": out})
    if path == "/api/chat/live":
        user = ev_auth_qs(event)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        send = (ev_qs(event).get("send") or "")[:32]
        row = get("live", {"send": send}) if send else None
        return jresp(200, {"steps": (row or {}).get("steps") or []})
    if path == "/api/account":
        user = ev_auth_v1(event)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        keys = [{"id": k.get("rowid"), "key": k["key"][:7] + "…" + k["key"][-4:],
                 "label": k.get("label"), "created_at": k.get("created_at"),
                 "revoked": k.get("revoked")}
                for k in query("keys", "user_id = :u", {"#u": "user_id"},
                               {":u": user["id"]}, IndexName="user_idx")]
        cutoff = iso_off(300)
        nodes = []
        for n in query("nodes", "user_id = :u", {"#u": "user_id"}, {":u": user["id"]},
                       IndexName="user_idx"):
            nodes.append({"node_id": n["node_id"], "hostname": n.get("hostname") or "",
                          "os": n.get("os") or "", "online": (n.get("last_seen") or "") > cutoff,
                          "devices": [{"name": d["name"], "model": d.get("model") or "",
                                       "vram_mb": d.get("vram_mb") or 0,
                                       "contributed": bool(d.get("contributed"))}
                                      for d in query("devices", "node_id = :n",
                                                    {"#n": "node_id"}, {":n": n["node_id"]})]})
        return jresp(200, {"handle": user["handle"], "usage": usage_counts(user["id"]),
                           "keys": keys, "contribution": contribution_stats(user["id"]),
                           "nodes": nodes})
    if path == "/api/me":
        user = ev_auth_qs(event)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        devs = [d for d in query("devices", "user_id = :u", {"#u": "user_id"},
                                 {":u": user["id"]}, IndexName="user_idx")
                if d.get("contributed")]
        tok = 0
        for n in scan("nodes"):
            if n.get("user_id") == user["id"]:
                for t in query("tasks", "node_id = :n", {"#n": "node_id"},
                               {":n": n["node_id"]}, IndexName="node_status"):
                    if t.get("status") == "done":
                        tok += t.get("tokens_out") or 0
        return jresp(200, {"handle": user["handle"], "contributed_gpus": len(devs),
                           "pledged_hours": sum(d.get("pledged_hours") or 0 for d in devs),
                           "tokens_attributed": tok,
                           "eligible": len(devs) >= 1 and
                           sum(d.get("pledged_hours") or 0 for d in devs) >= 10})
    if path == "/api/board":
        user = ev_auth_qs(event)
        handles = {u["id"]: u["handle"] for u in scan("users")}
        ideas = []
        for i in scan("ideas"):
            votes = query("votes", "idea_id = :i", {"#i": "idea_id"}, {":i": i["id"]})
            comments = query("comments", "idea_id = :i", {"#i": "idea_id"}, {":i": i["id"]})
            my_vote = 1 if user and any(v["user_id"] == user["id"] for v in votes) else 0
            ideas.append({"id": i["id"], "title": i["title"], "body": i.get("body"),
                          "status": i.get("status", "backlog"),
                          "created_at": i.get("created_at"),
                          "handle": handles.get(i.get("created_by"), "?"),
                          "votes": len(votes), "my_vote": my_vote,
                          "comments": len(comments)})
        order = {"progress": 0, "backlog": 1}
        ideas.sort(key=lambda i: (order.get(i["status"], 2), -i["votes"], -i["id"]))
        return jresp(200, {"ideas": ideas, "eligible": bool(user) and
                           eligible(user["id"], user.get("role"))})
    if path == "/api/ledger":
        rows = query("ledger", "entity = :e", {"#e": "entity"}, {":e": "ledger"})
        valid, prev = True, "0" * 64
        for r in sorted(rows, key=lambda r: r["id"]):
            data = r["data"] if isinstance(r["data"], str) else json.dumps(
                r["data"], sort_keys=True, separators=(",", ":"))
            if r["prev_hash"] != prev or hashlib.sha256(
                    (prev + data).encode()).hexdigest() != r["hash"]:
                valid = False
                break
            prev = r["hash"]
        rows = sorted(rows, key=lambda r: r["id"])
        return jresp(200, {"blocks": len(rows),
                           "tip": rows[-1]["hash"] if rows else None, "valid": valid})
    if path == "/api/fleet":
        handles = {u["id"]: u["handle"] for u in scan("users")}
        nodes = {n["node_id"]: n for n in scan("nodes")}
        cutoff = iso_off(300)
        fleet = []
        for d in scan("devices"):
            if not d.get("contributed"):
                continue
            n = nodes.get(d["node_id"]) or {}
            fleet.append({"name": d["name"], "model": d.get("model"),
                          "vram_mb": d.get("vram_mb"), "node_id": d["node_id"],
                          "handle": handles.get(n.get("user_id"), "?"),
                          "online": (n.get("last_seen") or "") > cutoff})
        fleet.sort(key=lambda f: (not f["online"], f["handle"], f["name"]))
        return jresp(200, {"fleet": fleet})
    if path.startswith("/api/idea/"):
        user = ev_auth_qs(event)
        try:
            iid = int(path.rsplit("/", 1)[1])
        except ValueError:
            return jresp(404, {"error": "no such idea"})
        idea = get("ideas", {"id": iid})
        if not idea:
            return jresp(404, {"error": "no such idea"})
        handles = {u["id"]: u["handle"] for u in scan("users")}
        comments = [{"author": c.get("author"), "body": c.get("body"),
                     "created_at": c.get("created_at")}
                    for c in sorted(query("comments", "idea_id = :i", {"#i": "idea_id"},
                                         {":i": iid}), key=lambda c: c["id"])]
        tasks = []
        for t in sorted(scan("tasks", FilterExpression="ticket_id = :i",
                             ExpressionAttributeValues=ser({":i": iid})),
                        key=lambda t: t["id"]):
            n = get("nodes", {"node_id": t["node_id"]}) or {}
            tasks.append({"id": t["id"], "summary": t.get("summary"),
                          "status": t.get("status"), "tok_s": t.get("tok_s"),
                          "tokens_out": t.get("tokens_out"),
                          "assigned_at": t.get("assigned_at"),
                          "finished_at": t.get("finished_at"),
                          "runner": handles.get(n.get("user_id"), "?")})
        return jresp(200, {"idea": {"id": idea["id"], "title": idea["title"],
                                    "body": idea.get("body"),
                                    "status": idea.get("status", "backlog"),
                                    "created_at": idea.get("created_at"),
                                    "handle": handles.get(idea.get("created_by"), "?"),
                                    "votes": len(query("votes", "idea_id = :i",
                                                      {"#i": "idea_id"}, {":i": iid}))},
                           "comments": comments, "tasks": tasks,
                           "eligible": bool(user) and
                           eligible(user["id"], user.get("role"))})
    if path == "/api/stats":
        users = scan("users")
        nodes = scan("nodes")
        cutoff5 = iso_off(300)
        cutoff10 = iso_off(600)
        devs = scan("devices")
        contrib = [d for d in devs if d.get("contributed")]
        nodes_by_id = {n["node_id"]: n for n in nodes}
        tokens = 0
        tok_s_live = 0.0
        for t in scan("tasks"):
            if t.get("status") == "done":
                tokens += t.get("tokens_out") or 0
                if (t.get("finished_at") or "") > cutoff10:
                    tok_s_live += t.get("tok_s") or 0
        gpus_active = sum(1 for d in contrib
                          if (nodes_by_id.get(d["node_id"], {}).get("last_seen") or "") > cutoff5)
        return jresp(200, {
            "users": len(users), "nodes": len(nodes),
            "nodes_online": sum(1 for n in nodes if (n.get("last_seen") or "") > cutoff5),
            "devices_total": len(devs), "devices_contributed": len(contrib),
            "vram_contributed_mb": sum(d.get("vram_mb") or 0 for d in contrib),
            "tokens_total": tokens, "gpus_active": gpus_active,
            "tok_s_live": round(tok_s_live, 1)})
    return jresp(404, {"error": "not found"})


def oauth(event, prov, action):
    cfg = OAUTH.get(prov)
    if not cfg:
        return jresp(404, {"error": "unknown provider"})
    redirect_uri = OAUTH_REDIRECT_BASE + "/api/auth/" + prov + "/callback"
    if action == "start":
        state = secrets.token_urlsafe(24)
        item = {"state": state, "provider": prov,
                "ttl": int(time.time()) + 600}
        if ev_qs(event).get("consent") == "1":  # the site's checkbox gates the link
            item["consent"] = 1
        put("oauth_state", item)
        params = {"client_id": cfg["id"], "redirect_uri": redirect_uri,
                  "response_type": "code", "state": state,
                  "scope": OAUTH_PROVIDERS[prov]["scope"]}
        return redir(OAUTH_PROVIDERS[prov]["authorize"] + "?" + urllib.parse.urlencode(params))
    q = ev_qs(event)
    state, code = q.get("state") or "", q.get("code") or ""
    ent = get("oauth_state", {"state": state}) if state else None
    if ent and not ent.get("handoff"):
        delete("oauth_state", {"state": state})  # single-use for the browser flow
    if not ent or ent.get("provider") != prov or not code:
        return jresp(400, {"error": "bad state or code"})
    try:
        tok = oauth_exchange(prov, ("token", {
            "client_id": cfg["id"], "client_secret": cfg["secret"],
            "code": code, "redirect_uri": redirect_uri,
            "grant_type": "authorization_code"}))
        access = tok.get("access_token")
        if not access:
            return jresp(502, {"error": "no access token from provider"})
        info = oauth_userinfo(prov, access)
    except Exception as e:
        return jresp(502, {"error": "oauth exchange failed: " + str(e)[:120]})
    pid = str(info.get(OAUTH_PROVIDERS[prov]["id_field"]) or "")
    if not pid:
        return jresp(502, {"error": "no identity from provider"})
    rows = query("users", "#p = :p AND #pid = :pid",
                 {"#p": "provider", "#pid": "provider_id"},
                 {":p": prov, ":pid": pid}, IndexName="provider_idx")
    if rows:
        uid, handle = rows[0]["id"], rows[0]["handle"]
    else:
        raw = str(info.get(OAUTH_PROVIDERS[prov]["handle_field"]) or "")
        handle = re.sub(r"[^a-z0-9_-]", "", raw.split("@")[0].lower())[:32]
        handle = handle.lstrip("_-") or (prov + "-" + pid[:8].lower())
        if not HANDLE_RE.match(handle):
            handle = (prov + "-" + pid[:8].lower())[:32]
        if user_by_handle(handle):
            handle = (handle + "-" + pid[:4].lower())[:32]
        if not ent.get("consent"):
            return jresp(400, {"error": "please agree to the Terms of Service and Privacy Policy before signing up"})
        uid = next_id("users")
        put("users", {"id": uid, "handle": handle, "pass_hash": "",
                      "created_at": now(), "provider": prov, "provider_id": pid,
                      "role": "member", "tos_version": TOS_VERSION, "tos_agreed_at": now()})
        ledger_append("oauth_signup", {"user": handle, "provider": prov})
    token = secrets.token_hex(24)
    put("tokens", {"token": token, "user_id": uid, "created_at": now()})
    if ent.get("handoff"):
        # an app is polling this handoff for the token — leave the row for it
        update("oauth_state", {"state": state}, "SET #tok = :t, handle=:h",
               names={"#tok": "token"},
               values={":t": token, ":h": handle})
        return jresp(200, {"ok": True,
                           "msg": "Signed in. You can close this tab and go back to your app."})
    return redir((OAUTH_SITE_BASE or OAUTH_REDIRECT_BASE) + "/account/#token=" + token)


def route_post(event, path):
    if path == "/api/signup":
        if not auth_rate_ok(ev_ip(event)):
            return jresp(429, {"error": "slow down"})
        j = ev_body(event)
        if not j:
            return jresp(400, {"error": "bad json"})
        if (j.get("website") or "").strip():  # honeypot: humans leave it blank
            return jresp(400, {"error": "bot detected"})
        if not pow_ok(j.get("challenge") or "", j.get("nonce")):
            return jresp(400, {"error": "proof of work required — solve /api/pow first"})
        if not j.get("tos_agreed"):
            return jresp(400, {"error": "you must agree to the Terms of Service and Privacy Policy"})
        handle = (j.get("handle") or "").strip().lower()
        pw = j.get("passphrase") or ""
        if not HANDLE_RE.match(handle):
            return jresp(400, {"error": "handle: 1-32 chars, lowercase letters/digits/-_"})
        if len(pw) < MIN_PASS:
            return jresp(400, {"error": "passphrase must be at least %d chars" % MIN_PASS})
        tok = secrets.token_hex(24)
        if user_by_handle(handle):
            return jresp(409, {"error": "handle already taken"})
        uid = next_id("users")
        put("users", {"id": uid, "handle": handle, "pass_hash": pass_hash(pw),
                      "created_at": now(), "role": "member",
                      "tos_version": TOS_VERSION, "tos_agreed_at": now()})
        ledger_append("signup", {"handle": handle, "id": uid})
        put("tokens", {"token": tok, "user_id": uid, "created_at": now()})
        return jresp(201, {"ok": True, "handle": handle, "token": tok})

    if path == "/api/login":
        if not auth_rate_ok(ev_ip(event)):
            return jresp(429, {"error": "slow down"})
        j = ev_body(event)
        if not j:
            return jresp(400, {"error": "bad json"})
        handle = (j.get("handle") or "").strip().lower()
        pw = j.get("passphrase") or ""
        tok = secrets.token_hex(24)
        u = user_by_handle(handle)
        if not u or not pass_ok(u["pass_hash"], pw):
            return jresp(401, {"error": "no such handle or wrong passphrase"})
        if u.get("banned"):
            return jresp(403, {"error": "banned"})
        put("tokens", {"token": tok, "user_id": u["id"], "created_at": now()})
        return jresp(200, {"ok": True, "handle": handle, "token": tok})

    if path == "/api/logout":
        j = ev_body(event)
        tok = (j or {}).get("token") or ""
        if tok and get("tokens", {"token": tok}):
            delete("tokens", {"token": tok})
        return jresp(200, {"ok": True})

    if path == "/api/auth/app/start":
        # Desktop-app handoff: the app asks for a sign-in URL, opens it in the
        # browser, and polls app/poll while the callback leaves the token here.
        j = ev_body(event)
        prov = (j or {}).get("provider") or ""
        if prov not in OAUTH:
            return jresp(404, {"error": "unknown provider"})
        state = secrets.token_urlsafe(32)
        item = {"state": state, "provider": prov, "handoff": 1,
                "ttl": int(time.time()) + 600}
        if (j or {}).get("consent"):
            item["consent"] = 1
        put("oauth_state", item)
        params = {"client_id": OAUTH[prov]["id"],
                 "redirect_uri": OAUTH_REDIRECT_BASE + "/api/auth/" + prov + "/callback",
                 "response_type": "code", "state": state,
                 "scope": OAUTH_PROVIDERS[prov]["scope"]}
        return jresp(200, {"url": OAUTH_PROVIDERS[prov]["authorize"] + "?" +
                           urllib.parse.urlencode(params), "handoff_id": state})

    if path == "/api/auth/app/poll":
        j = ev_body(event)
        row = get("oauth_state", {"state": (j or {}).get("handoff_id") or ""})
        if not row:
            return jresp(404, {"error": "no such handoff or expired"})
        if row.get("token"):
            return jresp(200, {"token": row["token"], "handle": row.get("handle") or ""})
        return jresp(200, {"pending": True})

    if path in ("/api/register", "/api/heartbeat"):
        user, j, err = ev_auth(event)
        if err:
            return err
        node_id = (j.get("node_id") or "").strip()
        if not node_id or len(node_id) > 64:
            return jresp(400, {"error": "bad node_id"})
        devices = j.get("devices") or []
        prev = None
        if path == "/api/register":
            existing = get("nodes", {"node_id": node_id})
            item = {"node_id": node_id, "user_id": user["id"],
                    "hostname": str(j.get("hostname") or "")[:120],
                    "os": str(j.get("os") or "")[:32],
                    "arch": str(j.get("arch") or "")[:16],
                    "client": str(j.get("client") or "")[:32],
                    "last_seen": now()}
            item["registered_at"] = (existing or {}).get("registered_at") or now()
            put("nodes", item)
        else:
            prev = get("nodes", {"node_id": node_id})
            if prev and prev.get("user_id") != user["id"]:
                return jresp(401, {"error": "node not yours"})
            update("nodes", {"node_id": node_id}, "SET last_seen=:t",
                   values={":t": now(), ":u": user["id"]}, condition="user_id=:u")
        upsert_devices(node_id, devices, (prev or {}).get("last_seen"))
        if path == "/api/heartbeat":
            out = []
            for r in query("tasks", "node_id = :n AND #s = :s",
                           {"#n": "node_id", "#s": "status"},
                           {":n": node_id, ":s": "assigned"}, IndexName="node_status"):
                update("tasks", {"id": r["id"]}, "SET #s=:r",
                       names={"#s": "status"}, values={":r": "running"})
                req = get("users", {"id": r["user_id"]}) if r.get("user_id") else None
                trow = {"id": r["id"], "model": r.get("model"),
                        "summary": r.get("summary"),
                        "prompt": dec_for(req, r.get("prompt")) if req else r.get("prompt")}
                if r.get("messages"):
                    trow["messages"] = json.loads(dec_for(req, r["messages"])) if req else None
                out.append(trow)
            cutoff = iso_off(300)
            peers = []
            for n in scan("nodes"):
                if n["node_id"] == node_id or (n.get("last_seen") or "") <= cutoff:
                    continue
                if any(d.get("contributed") for d in
                       query("devices", "node_id = :n", {"#n": "node_id"},
                             {":n": n["node_id"]})):
                    u = get("users", {"id": n["user_id"]}) or {}
                    peers.append({"node": n["node_id"], "handle": u.get("handle", "?")})
            rows = sorted(query("ledger", "entity = :e", {"#e": "entity"},
                                {":e": "ledger"}), key=lambda r: r["id"])
            cmd = (prev or {}).get("cmd") or ""
            if cmd:
                update("nodes", {"node_id": node_id}, "SET cmd=:c", values={":c": ""})
            return jresp(200, {"ok": True, "tasks": out, "peers": peers,
                               "tip": rows[-1]["hash"] if rows else None, "cmd": cmd})
        return jresp(200, {"ok": True})

    if path == "/api/chat":
        j = ev_body(event)
        if not j:
            return jresp(400, {"error": "bad json"})
        user = ev_auth_v1(event, j) or trial_user(event)
        if not user:
            return jresp(401, {"error": "sign in to keep chatting"})
        ok, err = limit_ok(user["id"])
        if not ok:
            return jresp(429, {"error": err})
        size = (j.get("model") or "").lower()
        image = (j.get("image") or "").strip()
        if size in ("", "auto"):  # the chat page asks the fleet to pick
            model = resolve_auto(vision_only=bool(image))
            if not model:
                return jresp(503, {"error": ("no vision-capable compute right now — try again later"
                          if image else "no device running that size right now")})
        else:
            model = SIZES.get(size)
            if not model:
                return jresp(400, {"error": "unknown model size — try small/medium/large/xlarge/xxlarge/flash"})
            if image and model not in VISION_MODELS:
                model = resolve_auto(vision_only=True) or model  # steer picture turns to a vision family
        message = (j.get("message") or "").strip()
        if not message and not image:
            return jresp(400, {"error": "message required"})
        if j.get("chat"):
            chat = get("chats", {"user_id": user["id"], "id": int(j["chat"])})
            if not chat:
                return jresp(404, {"error": "no such chat"})
            chat_id = chat["id"]
        else:
            title = (message or "image")[:60] + ("…" if len(message) > 60 else "")
            chat_id = next_id("chats")
            put("chats", {"user_id": user["id"], "id": chat_id, "title": enc_for(user, title),
                          "created_at": now(), "updated_at": now()})
        prior = sorted(query("messages", "chat_id = :c", {"#c": "chat_id"},
                             {":c": chat_id}), key=lambda m: m["seq"])
        hist = ["%s: %s" % (m["role"], dec_for(user, m["content"])) for m in prior]
        seq = next_id("msg:" + str(chat_id))
        msg_item = {"chat_id": chat_id, "seq": seq, "role": "user",
                    "content": enc_for(user, message), "created_at": now()}
        if image:
            msg_item["image"] = enc_for(user, image)
        put("messages", msg_item)
        in_hit = moderate(message)
        if in_hit:
            note_violation(user, True)
            seq = next_id("msg:" + str(chat_id))
            put("messages", {"chat_id": chat_id, "seq": seq, "role": "assistant",
                             "content": enc_for(user, REFUSAL), "created_at": now()})
            return jresp(200, {"chat": chat_id, "response": REFUSAL, "steps": [], "moderated": True})
        send = re.sub(r"[^a-z0-9]", "", str(j.get("send") or ""))[:32] or None
        if image:
            # picture turn — OpenAI multimodal content so the node's vision
            # reader sees it; prior turns ride as plain text.
            sysline = ("You are OURCOMPUTE, a helpful assistant running on a volunteer network. "
                       "Today is %s. The user attached an image — look at it and answer. " % now()[:10]) + POLICY
            node_msgs = [{"role": "system", "content": sysline}]
            for m in prior:
                node_msgs.append({"role": m["role"], "content": dec_for(user, m["content"])})
            parts = ([{"type": "text", "text": message}] if message else []) + \
                    [{"type": "image_url", "image_url": {"url": image}}]
            node_msgs.append({"role": "user", "content": parts})
            task_id, answer, ctok, err, _th = fleet_generate(model, "", user["handle"],
                                                             messages=node_msgs, user=user)
            steps = []
        else:
            task_id, answer, steps, ctok, err = chat_turn(user, model,
                                                          hist + ["user: " + message], send)
        if err:
            return jresp(503 if ("no device" in err or "vision" in err) else 504, {"error": err})
        out_hit = moderate(answer)
        if out_hit:
            answer = REFUSAL
        flag_if_policy(user, answer)
        note_violation(user, bool(out_hit) or (answer or "").strip().lower().startswith("i can't help with that"))
        seq = next_id("msg:" + str(chat_id))
        put("messages", {"chat_id": chat_id, "seq": seq, "role": "assistant",
                         "content": enc_for(user, answer),
                         "steps": enc_for(user, json.dumps(steps)) if steps else None,
                         "created_at": now()})
        update("chats", {"user_id": user["id"], "id": chat_id}, "SET updated_at=:t",
               values={":t": now()})
        return jresp(200, {"chat": chat_id, "response": answer, "steps": steps})

    return None  # more POST routes in route_post2


def route_post2(event, path):
    if path == "/v1/chat/completions":
        j = ev_body(event)
        if not j:
            return jresp(400, {"error": "bad json"})
        user = ev_auth_v1(event, j)
        if not user:
            return jresp(401, {"error": "unauthorized"})
        ok, err = limit_ok(user["id"])
        if not ok:
            return jresp(429, {"error": err})
        size = (j.get("model") or "").lower()
        if size in ("", "auto"):  # pick the best the fleet can serve
            model = resolve_auto()
            if not model:
                return jresp(503, {"error": "no device running that size right now"})
            size = model  # report the resolved model in the response
        else:
            model = SIZES.get(size)
            if not model:
                return jresp(400, {"error": "unknown model size — try small/medium/large/xlarge/xxlarge/flash"})
        msgs = j.get("messages") or []
        if not msgs:
            return jresp(400, {"error": "messages required"})
        wanted = set()
        for t in (j.get("tools") or []):
            fn = t.get("function") or t
            if isinstance(fn, dict) and fn.get("name"):
                wanted.add(fn["name"])
        server_tools = wanted & SERVER_TOOLS
        if server_tools:
            sysline = ("You are OURCOMPUTE, a helpful assistant running on a volunteer network. "
                       "Today is %s. You can use tools. To call one, reply with ONLY a JSON "
                       'object on its own line: {"tool": "<name>", "args": {...}}. Available: '
                       "web_search(query) returns top web results; web_fetch(url) returns page "
                       "text. Call a tool whenever the answer needs current facts. When you "
                       "have enough to answer, answer normally without JSON. " + POLICY) % now()[:10]
        else:
            sysline = ("You are OURCOMPUTE, a helpful assistant running on a volunteer network. "
                       "Today is %s. You cannot browse the web or call tools — answer from what "
                       "you know, and say so plainly when unsure. " + POLICY) % now()[:10]
        lines = [sysline] + [
            "%s: %s" % (m.get("role") or "user", m.get("content", "")) for m in msgs]
        steps = []
        max_iters = 3 if server_tools else 1
        # true streaming: caller wants a stream, the node is dialled into the
        # router, and no server tools are in play (those need the Python loop).
        # Return a directive; the Node wrapper fetches the router itself and
        # pipes events through as SSE.
        if j.get("stream") and ROUTER and not server_tools:
            nodes = rank_nodes(online_nodes_for(model))
            if nodes and nodes[0]["node_id"] in router_roster():
                node_id = nodes[0]["node_id"]
                task_id = next_id("tasks")
                put("tasks", {"id": task_id, "node_id": node_id, "model": model,
                              "summary": "chat", "prompt": enc_for(user, json.dumps(msgs)[:4000]),
                              "user_id": int(user["id"]),
                              "status": "streaming", "via": "router-stream",
                              "created_at": now(), "assigned_at": now()})
                ledger_append("dispatch", {"task": task_id, "node": node_id, "model": model,
                                           "ticket": None, "by": user["handle"],
                                           "via": "router-stream"})
                return jresp(200, {"stream": True, "id": "chatcmpl-%d" % task_id,
                                   "task_id": task_id, "model": size,
                                   "route": {"node": node_id, "model": model,
                                             "messages": msgs,
                                             "tools": j.get("tools") or [],
                                             "stream": True}},
                             extra_headers={"x-ourcompute-stream": "1"})
        task_id, answer, last_text, ctok = None, None, None, 0
        last_think = None
        for _ in range(max_iters):
            prompt = "\n".join(lines) + "\nassistant:"
            task_id, text, tok, err, thinking = fleet_generate(model, prompt, user["handle"],
                                                               user=user)
            if err:
                return jresp(503 if "no device" in err else 504, {"error": err})
            ctok += tok
            last_text = text
            last_think = thinking
            call = parse_tool_call(text) if server_tools else None
            if not call:
                answer = text
                break
            name = str(call.get("tool"))
            if name not in SERVER_TOOLS:
                # the caller's own tool — hand it back per OpenAI spec
                resp = {
                    "id": "chatcmpl-%d" % task_id, "object": "chat.completion",
                    "created": int(time.time()), "model": size,
                    "choices": [{"index": 0, "message": {
                        "role": "assistant", "content": None,
                        "tool_calls": [{"id": "call_%d" % task_id, "type": "function",
                                       "function": {"name": name,
                                                   "arguments": json.dumps(
                                                       call.get("args") or {})}}]},
                        "finish_reason": "tool_calls"}],
                    "system_fingerprint": "fleet"}
                return sse_completion(resp) if j.get("stream") else jresp(200, resp)
            result = run_tool(name, call.get("args") or {})
            steps.append({"tool": name, "args": call.get("args") or {},
                          "ok": "error" not in result})
            lines.append("assistant: " + json.dumps(call))
            lines.append("tool: " + neutralize(json.dumps(result)[:2000]))
        if answer is None:
            answer = last_text  # ran out of tool budget — go with what it last said
        out_hit = moderate(answer)
        if out_hit:
            answer = REFUSAL
        flag_if_policy(user, answer)
        note_violation(user, bool(out_hit) or (answer or "").strip().lower().startswith("i can't help with that"))
        ptok = sum(len(l) for l in lines) // 4
        msg = {"role": "assistant", "content": answer}
        if last_think:
            msg["reasoning_content"] = last_think
        resp = {
            "id": "chatcmpl-%d" % task_id, "object": "chat.completion",
            "created": int(time.time()), "model": size,
            "choices": [{"index": 0, "message": msg,
                         "finish_reason": "stop"}],
            "usage": {"prompt_tokens": ptok, "completion_tokens": ctok,
                      "total_tokens": ptok + ctok},
            "system_fingerprint": "fleet", "ourcompute_steps": steps}
        return sse_completion(resp) if j.get("stream") else jresp(200, resp)

    if path == "/api/pass/change":
        user, j, err = ev_auth(event)
        if err:
            return err
        if not auth_rate_ok(ev_ip(event)):
            return jresp(429, {"error": "slow down"})
        cur, new = j.get("current") or "", j.get("new") or ""
        if len(new) < MIN_PASS:
            return jresp(400, {"error": "new passphrase must be at least %d chars" % MIN_PASS})
        if not pass_ok(user["pass_hash"], cur):
            return jresp(401, {"error": "current passphrase is wrong"})
        update("users", {"id": user["id"]}, "SET pass_hash=:p", values={":p": pass_hash(new)})
        return jresp(200, {"ok": True})

    if path == "/api/key/new":
        user, j, err = ev_auth(event)
        if err:
            return err
        label = str(j.get("label") or "")[:60]
        key = "sk-" + secrets.token_hex(24)
        put("keys", {"key": key, "user_id": user["id"], "label": label,
                     "created_at": now(), "revoked": 0, "rowid": next_id("keys")})
        return jresp(201, {"ok": True, "key": key, "label": label})

    if path == "/api/keys/list":
        user, j, err = ev_auth(event)
        if err:
            return err
        return jresp(200, {"keys": [
            {"id": k.get("rowid"), "key": k["key"][:7] + "…" + k["key"][-4:],
             "label": k.get("label"), "created_at": k.get("created_at"),
             "revoked": k.get("revoked")}
            for k in query("keys", "user_id = :u", {"#u": "user_id"},
                           {":u": user["id"]}, IndexName="user_idx")]})

    if path == "/api/key/revoke":
        user, j, err = ev_auth(event)
        if err:
            return err
        n = 0
        if j.get("id"):
            for k in query("keys", "user_id = :u", {"#u": "user_id"},
                           {":u": user["id"]}, IndexName="user_idx"):
                if k.get("rowid") == j["id"]:
                    update("keys", {"key": k["key"]}, "SET revoked=:r", values={":r": 1})
                    n += 1
        else:
            k = get("keys", {"key": j.get("key") or ""})
            if k and k.get("user_id") == user["id"]:
                update("keys", {"key": k["key"]}, "SET revoked=:r", values={":r": 1})
                n += 1
        return jresp(200, {"ok": True, "revoked": n})

    if path == "/api/task/new":
        user, j, err = ev_auth(event)
        if err:
            return err
        model = (j.get("model") or "").strip()
        prompt = (j.get("prompt") or "").strip()
        summary = (j.get("summary") or "").strip()[:80]
        if not model or not prompt:
            return jresp(400, {"error": "model and prompt required"})
        node_id = (j.get("node_id") or "").strip()
        ticket_id = j.get("ticket_id")
        if not node_id:  # auto-assign: best online node running this model
            coord = user.get("role") == "coordinator"
            nodes = online_nodes_for(model, user_id=user["id"], coordinator=coord)
            if not nodes:
                return jresp(404, {"error": "no online node contributing model " + model})
            node_id = rank_nodes(nodes)[0]["node_id"]
        task_id = next_id("tasks")
        put("tasks", {"id": task_id, "node_id": node_id, "model": model,
                      "summary": summary or "inference job",
                      "prompt": enc_for(user, prompt), "user_id": int(user["id"]),
                      "status": "assigned", "created_at": now(), "assigned_at": now(),
                      "ticket_id": int(ticket_id) if ticket_id else None})
        ledger_append("dispatch", {"task": task_id, "node": node_id, "model": model,
                                   "ticket": ticket_id, "by": user["handle"]})
        return jresp(201, {"ok": True, "task_id": task_id, "node_id": node_id})

    if path == "/api/task/result":
        user, j, err = ev_auth(event)
        if err:
            return err
        tid = int(j.get("task_id") or 0)
        node_id = (j.get("node_id") or "").strip()
        status = "done" if j.get("status") == "done" else "failed"
        t = get("tasks", {"id": tid})
        n = get("nodes", {"node_id": node_id})
        if not t or t.get("node_id") != node_id or not n or n.get("user_id") != user["id"]:
            return jresp(404, {"error": "task not yours"})
        item = dict(t)  # merge onto the original — put_item replaces the whole item
        item.update({"status": status, "finished_at": now()})
        for k in ("tokens_out", "tok_s", "gpu_util", "vram_used_mb"):
            if j.get(k) is not None:
                item[k] = j[k]
        req = get("users", {"id": t["user_id"]}) if t.get("user_id") else None
        if req:  # the answer is stored under the requester's key, never the node's
            item["result"] = enc_for(req, str(j.get("response") or "")[:4000])
            if j.get("thinking"):
                item["thinking"] = enc_for(req, str(j["thinking"])[:8000])
        else:
            item["result"] = ""
            item.pop("thinking", None)
        put("tasks", item)
        ledger_append("result", {"task": tid, "node": node_id, "status": status,
                                 "tokens": j.get("tokens_out")})
        return jresp(200, {"ok": True})

    if path == "/api/internal/stream-result":
        # the Node streaming wrapper reports finished streams so the ledger
        # gets its entry; guarded by the router shared secret
        if (event.get("headers") or {}).get("x-router-secret") != ROUTER_SECRET:
            return jresp(401, {"error": "unauthorized"})
        j = ev_body(event)
        tid = int(j.get("task_id") or 0)
        t = get("tasks", {"id": tid})
        if not t:
            return jresp(404, {"error": "no such task"})
        item = dict(t)  # merge onto the original — put_item replaces the whole item
        item.update({"status": "failed" if j.get("error") else "done", "finished_at": now()})
        req = get("users", {"id": t["user_id"]}) if t.get("user_id") else None
        if j.get("result"):
            item["result"] = enc_for(req, str(j["result"])[:4000]) if req else ""
        if j.get("thinking"):
            item["thinking"] = enc_for(req, str(j["thinking"])[:8000]) if req else None
        if j.get("tokens"):
            item["tokens_out"] = int(j["tokens"])
        put("tasks", item)
        ledger_append("result", {"task": tid, "node": t["node_id"], "status": item["status"],
                                 "tokens": j.get("tokens"), "via": "router-stream"})
        return jresp(200, {"ok": True})

    if path == "/api/node/tasks":
        user, j, err = ev_auth(event)
        if err:
            return err
        node_id = (j.get("node_id") or "").strip()
        n = get("nodes", {"node_id": node_id})
        if not n or n.get("user_id") != user["id"]:
            return jresp(404, {"error": "node not yours"})
        rows = sorted(query("tasks", "node_id = :n", {"#n": "node_id"}, {":n": node_id},
                            IndexName="node_status"),
                      key=lambda t: t["id"], reverse=True)[:20]
        return jresp(200, {"ok": True, "tasks": [
            {"id": t["id"], "model": t.get("model"), "summary": t.get("summary"),
             "status": t.get("status"), "tok_s": t.get("tok_s"),
             "assigned_at": t.get("assigned_at"), "finished_at": t.get("finished_at")}
            for t in rows]})

    if path == "/api/leader":
        user, j, err = ev_auth(event)
        if err:
            return err
        if not eligible(user["id"], user.get("role")):
            return jresp(403, {"error": "leadership needs skin in the game"})
        row = get("leader", {"id": 1})
        if row and row.get("holder") != user["handle"] and (row.get("expires_at") or "") > now():
            return jresp(200, {"leader": False, "holder": row["holder"],
                               "until": row["expires_at"]})
        lease = datetime.fromtimestamp(time.time() + 60, timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        put("leader", {"id": 1, "holder": user["handle"], "expires_at": lease})
        return jresp(200, {"leader": True, "lease": lease})

    if path == "/api/idea/new":
        user, j, err = ev_auth(event)
        if err:
            return err
        if not eligible(user["id"], user.get("role")):
            return jresp(403, {"error": "voting needs 1 contributed GPU pledged for 10h"})
        title = (j.get("title") or "").strip()
        if not title or len(title) > 120:
            return jresp(400, {"error": "title required (max 120 chars)"})
        iid = next_id("ideas")
        put("ideas", {"id": iid, "title": title, "body": (j.get("body") or "").strip()[:500],
                      "status": "backlog", "created_by": user["id"], "created_at": now()})
        ledger_append("idea", {"id": iid, "title": title, "by": user["handle"]})
        return jresp(201, {"ok": True, "idea_id": iid})

    if path == "/api/idea/vote":
        user, j, err = ev_auth(event)
        if err:
            return err
        if not eligible(user["id"], user.get("role")):
            return jresp(403, {"error": "voting needs 1 contributed GPU pledged for 10h"})
        iid = int(j.get("idea_id") or 0)
        if not get("ideas", {"id": iid}):
            return jresp(404, {"error": "no such idea"})
        had = get("votes", {"idea_id": iid, "user_id": user["id"]})
        if had:
            delete("votes", {"idea_id": iid, "user_id": user["id"]})
        else:
            put("votes", {"idea_id": iid, "user_id": user["id"], "created_at": now()})
        ledger_append("vote", {"idea": iid, "by": user["handle"], "on": not had})
        return jresp(200, {"ok": True, "voted": not had})

    if path == "/api/idea/comment":
        user, j, err = ev_auth(event)
        if err:
            return err
        if not eligible(user["id"], user.get("role")):
            return jresp(403, {"error": "voting needs 1 contributed GPU pledged for 10h"})
        iid = int(j.get("idea_id") or 0)
        if not get("ideas", {"id": iid}):
            return jresp(404, {"error": "no such idea"})
        body = (j.get("body") or "").strip()
        if not body:
            return jresp(400, {"error": "body required"})
        put("comments", {"idea_id": iid, "id": next_id("comments"),
                         "author": user["handle"], "body": body[:2000],
                         "created_at": now()})
        ledger_append("comment", {"idea": iid, "by": user["handle"]})
        return jresp(201, {"ok": True})

    if path == "/api/idea/move":
        user, j, err = ev_auth(event)
        if err:
            return err
        status = j.get("status")
        if status not in ("backlog", "progress", "done"):
            return jresp(400, {"error": "status: backlog|progress|done"})
        if not eligible(user["id"], user.get("role")):
            return jresp(403, {"error": "voting needs 1 contributed GPU pledged for 10h"})
        iid = int(j.get("idea_id") or 0)
        idea = get("ideas", {"id": iid})
        if not idea:
            return jresp(404, {"error": "no such idea"})
        update("ideas", {"id": iid}, "SET #s=:s", names={"#s": "status"},
               values={":s": status})
        ledger_append("move", {"idea": iid, "to": status, "by": user["handle"]})
        return jresp(200, {"ok": True})

    if path == "/api/node/cmd":
        user, j, err = ev_auth(event)
        if err:
            return err
        node_id = (j.get("node_id") or "").strip()
        action = (j.get("action") or "").strip()
        if action not in ("stop",):
            return jresp(400, {"error": "unknown action"})
        n = get("nodes", {"node_id": node_id})
        if not n or n.get("user_id") != user["id"]:
            return jresp(404, {"error": "node not yours"})
        update("nodes", {"node_id": node_id}, "SET cmd=:c", values={":c": action})
        return jresp(200, {"ok": True, "note": "the node will act on its next heartbeat"})

    if path == "/api/contribute":
        user, j, err = ev_auth(event)
        if err:
            return err
        node_id = (j.get("node_id") or "").strip()
        names = set(j.get("contributed") or [])
        n = get("nodes", {"node_id": node_id})
        if not n or n.get("user_id") != user["id"]:
            return jresp(404, {"error": "node not yours"})
        for d in query("devices", "node_id = :n", {"#n": "node_id"}, {":n": node_id}):
            want = 1 if d["name"] in names else 0
            if (d.get("contributed") or 0) != want:
                update("devices", {"node_id": node_id, "name": d["name"]},
                       "SET contributed=:c", values={":c": want})
        return jresp(200, {"ok": True})
    return None


def lambda_handler(event, context):
    method = (event.get("requestContext") or {}).get("http", {}).get("method", "GET")
    path = event.get("rawPath") or "/"
    if method == "OPTIONS":
        return {"statusCode": 204, "headers": CORS, "body": ""}
    if method == "GET":
        return route_get(event, path) or jresp(404, {"error": "not found"})
    if method == "POST":
        return route_post(event, path) or route_post2(event, path) \
            or jresp(404, {"error": "not found"})
    return jresp(404, {"error": "not found"})
