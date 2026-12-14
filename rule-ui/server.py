#!/usr/bin/env python3
"""
mihomo 分流规则可视化配置台
读写 mihomo profile 的「我的自定义分流」区块
支持：添加/编辑/删除规则 · 测试分流 · 各国测速（弹窗 + 流式逐条显示）
"""
import json
import os
import queue
import re
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ---------------- 配置（全部来自环境变量）----------------
# 面板（metacubexd）control 接口所在地址，不带 /api/control 后缀
PANEL_BASE = os.environ.get("PANEL_BASE", "http://127.0.0.1:8080").rstrip("/")
# Clash / mihomo 内核 API 地址
CLASH_BASE = os.environ.get("CLASH_BASE", "http://127.0.0.1:9090").rstrip("/")
# 面板与内核共用的密钥（metacubexd-server 里 CONTROL_TOKEN / CLASH_SECRET 同值）
TOKEN = os.environ.get("PANEL_TOKEN", "")
# 缓存订阅 profile id 的文件，避免每次请求都问面板
STATE_FILE = os.environ.get(
    "RULE_UI_STATE",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "profile_id.txt"),
)
# 命中记录（上次路线/延迟）的缓存文件
HITS_FILE = os.environ.get(
    "RULE_UI_HITS",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "hits_cache.json"),
)
# 监听地址与端口
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8081"))

MARK_START = "# ★★★ 我的自定义分流（改这里）★★★"
MARK_END = "# ---------- 国内流量直连 ----------"
BLOCK_END = "# --- \u81ea\u5b9a\u4e49\u533a\u5757\u7ed3\u675f ---"

REGIONS = [
    "美国-最快", "日本-最快", "新加坡-最快", "香港-最快", "台湾-最快",
    "英国-最快", "德国-最快", "韩国-最快", "加拿大-最快", "法国-最快",
    "荷兰-最快", "意大利-最快", "泰国-最快",
]
OTHERS = ["节点选择", "付费-自动选择", "付费-故障转移", "免费-自动选择", "DIRECT"]

PROBE_URL = "http://www.gstatic.com/generate_204"

# 多国聚合组：自动维护在 proxy-groups 末尾，用注释标记围起来
MULTI_START = "  # ★ 多国聚合组（配置台自动维护，勿手改）★"
MULTI_END = "  # ★ 多国聚合组结束 ★"
GROUP_TYPES = ("url-test", "fallback", "load-balance", "select")


def api(method, path, body=None, timeout=90, base=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request((base or (PANEL_BASE + "/api/control")) + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + TOKEN)
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode()
        return json.loads(raw) if raw.strip() else {}


def get_pid():
    if os.path.exists(STATE_FILE):
        v = open(STATE_FILE).read().strip()
        if v:
            return v
    for p in api("GET", "/profiles"):
        if p.get("type") == "local" and p.get("name") == "main":
            open(STATE_FILE, "w").write(p["id"])
            return p["id"]
    raise RuntimeError("\u627e\u4e0d\u5230 main profile")


def get_cfg():
    return api("GET", "/profiles/" + get_pid()).get("content") or ""


def split_rules_section(cfg):
    i = cfg.find("\nrules:")
    if i < 0:
        if cfg.startswith("rules:"):
            return "", cfg
        raise RuntimeError("\u627e\u4e0d\u5230 rules \u6bb5")
    return cfg[:i], cfg[i:]


def parse_rules(cfg):
    out = []
    inside = False
    for ln in cfg.split("\n"):
        if MARK_START in ln:
            inside = True
            continue
        if inside and (BLOCK_END in ln or MARK_END in ln):
            break
        if not inside:
            continue
        t = ln.strip()
        if not t.startswith("- "):
            continue
        parts = [x.strip() for x in t[2:].split(",")]
        if len(parts) < 3:
            continue
        out.append({"type": parts[0], "value": parts[1], "target": parts[-1]})
    return out


def build_block(rules):
    L = []
    L.append("  # ============================================================")
    L.append("  " + MARK_START)
    L.append("  # \u683c\u5f0f\uff1a- DOMAIN-SUFFIX,\u57df\u540d,\u76ee\u6807")
    L.append("  # \u4ece\u4e0a\u5f80\u4e0b\u5339\u914d\uff0c\u7b2c\u4e00\u6761\u547d\u4e2d\u5c31\u751f\u6548\uff08\u4f18\u5148\u7ea7\u6700\u9ad8\uff09")
    L.append("  # ============================================================")
    if not rules:
        L.append("  # \uff08\u6682\u65e0\u81ea\u5b9a\u4e49\u89c4\u5219\uff09")
    for r in rules:
        L.append("  - %s,%s,%s" % (r["type"], r["value"], r["target"]))
    L.append("  " + BLOCK_END)
    return "\n".join(L) + "\n"


BASE_RULES = [
    "  # ---------- \u5185\u7f51/\u672c\u5730\u76f4\u8fde ----------",
    "  - RULE-SET,direct,\u56fd\u5185\u76f4\u8fde",
    "  - DOMAIN-SUFFIX,local,\u56fd\u5185\u76f4\u8fde",
    "  - DOMAIN-SUFFIX,lan,\u56fd\u5185\u76f4\u8fde",
    "  - IP-CIDR,127.0.0.0/8,\u56fd\u5185\u76f4\u8fde,no-resolve",
    "  - IP-CIDR,10.0.0.0/8,\u56fd\u5185\u76f4\u8fde,no-resolve",
    "  - IP-CIDR,172.16.0.0/12,\u56fd\u5185\u76f4\u8fde,no-resolve",
    "  - IP-CIDR,192.168.0.0/16,\u56fd\u5185\u76f4\u8fde,no-resolve",
    "  - IP-CIDR,100.64.0.0/10,\u56fd\u5185\u76f4\u8fde,no-resolve",
    "",
    "  # ---------- \u6309\u5e94\u7528\u5206\u6d41 ----------",
    "  - RULE-SET,openai,AI\u670d\u52a1",
    "  - RULE-SET,claude,AI\u670d\u52a1",
    "  - RULE-SET,telegram,\u7535\u62a5\u6d88\u606f",
    "  - RULE-SET,twitter,\u793e\u4ea4\u5e73\u53f0",
    "  - RULE-SET,youtube,\u6d41\u5a92\u4f53",
    "  - RULE-SET,netflix,\u6d41\u5a92\u4f53",
    "  - RULE-SET,disney,\u6d41\u5a92\u4f53",
    "  - RULE-SET,spotify,\u6d41\u5a92\u4f53",
    "  - RULE-SET,google,\u8c37\u6b4c\u670d\u52a1",
    "  - RULE-SET,github,\u793e\u4ea4\u5e73\u53f0",
    "  - RULE-SET,bilibili,\u56fd\u5185\u76f4\u8fde",
    "",
    "  # ---------- \u56fd\u5185\u6d41\u91cf\u76f4\u8fde ----------",
    "  - GEOSITE,cn,\u56fd\u5185\u76f4\u8fde",
    "  - GEOIP,CN,\u56fd\u5185\u76f4\u8fde,no-resolve",
    "",
    "  # ---------- \u5176\u4f59\u8d70\u603b\u5f00\u5173 ----------",
    "  - MATCH,\u8282\u70b9\u9009\u62e9",
]


def parse_multi(cfg):
    """解析「多国聚合组」区块 -> [{name,type,proxies}]"""
    out, inside, cur = [], False, None
    for ln in cfg.split("\n"):
        if MULTI_START in ln:
            inside, cur = True, None
            continue
        if inside and MULTI_END in ln:
            if cur:
                out.append(cur)
            inside, cur = False, None
            continue
        if not inside:
            continue
        s = ln.strip()
        m = re.match(r"-\s*name:\s*(.+)$", s)
        if m:
            if cur:
                out.append(cur)
            cur = {"name": m.group(1).strip(), "type": "url-test", "proxies": []}
            continue
        if cur is None:
            continue
        m = re.match(r"type:\s*(\S+)", s)
        if m:
            cur["type"] = m.group(1).strip()
            continue
        m = re.match(r"proxies:\s*\[(.*)\]\s*$", s)
        if m:
            cur["proxies"] = [x.strip() for x in m.group(1).split(",") if x.strip()]
    if cur:
        out.append(cur)
    return out


def strip_multi(cfg):
    """删掉已有的多国组区块（含标记行）"""
    inside, out = False, []
    for ln in cfg.split("\n"):
        if MULTI_START in ln:
            inside = True
            continue
        if inside:
            if MULTI_END in ln:
                inside = False
            continue
        out.append(ln)
    return "\n".join(out)


def build_multi(groups):
    """生成多国组 YAML 块（空则返回空串）"""
    if not groups:
        return ""
    L = [MULTI_START]
    for g in groups:
        L.append("  - name: %s" % g["name"])
        L.append("    type: %s" % g["type"])
        if g["type"] == "url-test":
            L.append("    url: http://www.gstatic.com/generate_204")
            L.append("    interval: 300")
        elif g["type"] == "fallback":
            L.append("    url: http://www.gstatic.com/generate_204")
            L.append("    interval: 300")
        L.append("    proxies: [%s]" % ", ".join(g["proxies"]))
    L.append(MULTI_END)
    return "\n".join(L) + "\n"


def auto_group_name(proxies):
    """按选中国家拼组名，如 多国-香港-日本"""
    parts = []
    for x in proxies:
        n = x[:-3] if x.endswith("-最快") else x
        if n not in parts:
            parts.append(n)
    return "多国-" + "-".join(parts)


def normalize_groups(rules):
    """从规则里收集需要维护的多国组（自动去重 + 校验）"""
    groups, seen = [], set()
    for r in rules:
        g = r.get("group")
        if not g:
            continue
        name = (g.get("name") or "").strip()
        proxies = [x for x in (g.get("proxies") or []) if x in REGIONS]
        gtype = g.get("type") if g.get("type") in GROUP_TYPES else "url-test"
        if not name or len(proxies) < 2 or "," in name:
            continue
        if name in REGIONS or name in OTHERS:
            continue
        if name in seen:
            continue
        seen.add(name)
        groups.append({"name": name, "type": gtype, "proxies": proxies})
    return groups


def save_rules(rules):
    cfg = get_cfg()
    head, _ = split_rules_section(cfg)
    # 先把多国组同步进 proxy-groups（无人引用的自动被回收）
    groups = normalize_groups(rules)
    head = strip_multi(head)
    block = build_multi(groups)
    if block:
        head = head.rstrip("\n") + "\n" + block + "\n"
    body = "\nrules:\n" + build_block(rules) + "\n" + "\n".join(BASE_RULES) + "\n"
    new = head + body
    api("PUT", "/profiles/" + get_pid(), {"content": new})
    res = api("POST", "/profiles/%s/activate" % get_pid(), {})
    return res.get("status", "?")


def test_route(domain):
    """判断域名命中哪条规则、走哪个出口。

    只有「自定义规则 / 明确的 DOMAIN 类规则」能在本地毫秒级判定。
    一旦遇到 RULE-SET / GEOSITE / GEOIP 这类集合规则，本地无法知道集合里
    有没有这个域名，必须发一次真实连接，从 /connections 读回精确结果。"""

    try:
        rule, payload, target, definite = _match_rule(domain)
        if definite and target:
            return {"domain": domain,
                    "target": target,
                    "rule": ("%s(%s)" % (rule, payload)) if payload else rule}
    except Exception:
        pass

    hit = _via_connections(domain)
    if hit:
        return hit

    return {"domain": domain,
            "target": "\u672a\u547d\u4e2d(\u8d70\u9ed8\u8ba4)",
            "rule": "MATCH"}


_RULES_CACHE = {"t": 0, "rules": []}


def _all_rules():
    now = time.time()
    if now - _RULES_CACHE["t"] < 30 and _RULES_CACHE["rules"]:
        return _RULES_CACHE["rules"]
    d = api("GET", "/rules", timeout=10, base=CLASH_BASE)
    rs = d.get("rules") or []
    _RULES_CACHE["t"] = now
    _RULES_CACHE["rules"] = rs
    return rs


def _suffix_hit(host, val):
    val = (val or "").lstrip(".")
    return host == val or host.endswith("." + val)


def _match_rule(domain):
    """按 mihomo 顺序匹配 /rules，返回 (rule, payload, target, definite)。
    definite=False 表示遇到本地无法判定的集合类规则（RULE-SET/GEOSITE/GeoIP）。"""
    host = domain.lower().strip(".")
    for r in _all_rules():
        t = r.get("type") or ""
        p = (r.get("payload") or "").strip()
        proxy = r.get("proxy") or ""

        if t in ("RuleSet", "GeoSite", "GeoIP"):
            return (t, p, proxy, False)

        hit = False
        if t == "Domain":
            hit = (host == p.lower())
        elif t == "DomainSuffix":
            hit = _suffix_hit(host, p.lower())
        elif t == "DomainKeyword":
            hit = (p.lower() in host)
        elif t == "Match":
            hit = True

        if hit:
            return (t, p, proxy, True)
    return ("MATCH", "", "", True)


def _via_connections(domain):
    """发一次代理请求，从 /connections 里找出该域名的链路。

    注意：mihomo 是在「规则匹配完成、开始建连」时就把连接列进 /connections，
    所以不必等请求真正完成，只要连接记录出现即可。这里并发发请求 + 轮询。"""

    def conns():
        try:
            d = api("GET", "/connections", timeout=6, base=CLASH_BASE)
            return d.get("connections") or []
        except Exception:
            return []

    def pick():
        for c in reversed(conns()):
            m = c.get("metadata") or {}
            h = (m.get("host") or "").lower()
            if h and _suffix_hit(h, domain.lower()):
                chains = c.get("chains") or []
                grp = None
                for name in chains:
                    if name in REGIONS or name in OTHERS:
                        grp = name
                        break
                if grp is None and chains:
                    grp = chains[-1]
                return {"domain": domain,
                        "target": grp or (chains[0] if chains else "?"),
                        "rule": _fmt_rule(c)}
        return None

    def fire(scheme):
        try:
            ph = urllib.request.ProxyHandler({
                "http": "http://127.0.0.1:7890",
                "https": "http://127.0.0.1:7890",
            })
            urllib.request.build_opener(ph).open(scheme + "://" + domain, timeout=15)
        except Exception:
            pass

    # 先看看有没有现成的连接（比如刚访问过）
    h = pick()
    if h:
        return h

    # 并发发起 http / https 两个请求，任一触发连接即可
    threading.Thread(target=fire, args=("http",), daemon=True).start()
    threading.Thread(target=fire, args=("https",), daemon=True).start()

    deadline = time.time() + 12
    while time.time() < deadline:
        h = pick()
        if h:
            return h
        time.sleep(0.12)
    return None


def _fmt_rule(c):
    r = c.get("rule") or "?"
    p = c.get("rulePayload") or ""
    return "%s(%s)" % (r, p) if p else r


# ---------------- 命中记录（上次路线 + 时间） ----------------
# mihomo 的 /rules 只给 hitAt/hitCount，不告诉你走了哪个节点；
# 实际出口只能从 /connections 的 chains 里读，而连接断开就没了，
# 所以起一个轮询线程不断录一份。
HITS = {}
_HITS_LOCK = threading.Lock()
_HITS_ON = {"v": False}


def _load_hits():
    try:
        d = json.load(open(HITS_FILE, encoding="utf-8"))
        if isinstance(d, dict):
            HITS.update({k: v for k, v in d.items() if isinstance(v, dict)})
    except Exception:
        pass


def _save_hits():
    try:
        with _HITS_LOCK:
            data = json.dumps(HITS, ensure_ascii=False)
        tmp = HITS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(data)
        os.replace(tmp, HITS_FILE)
    except Exception:
        pass


def _proxy_delay_map():
    """节点名 -> (最近一次测速延迟 ms, 测速时间)"""
    try:
        pj = api("GET", "/proxies", timeout=10, base=CLASH_BASE).get("proxies") or {}
    except Exception:
        return {}
    out = {}
    for name, pr in pj.items():
        h = pr.get("history") or []
        if h:
            last = h[-1]
            out[name] = (last.get("delay"), last.get("time") or "")
    return out


def _scan_connections():
    try:
        d = api("GET", "/connections", timeout=8, base=CLASH_BASE)
    except Exception:
        return
    changed = False
    pending = []
    for c in (d.get("connections") or []):
        payload = (c.get("rulePayload") or "").strip()
        chains = c.get("chains") or []
        if not payload or not chains:
            continue
        with _HITS_LOCK:
            old = HITS.get(payload) or {}
            new = {"route": chains[0], "chain": " ← ".join(chains)}
            if old.get("route") != new["route"] or old.get("chain") != new["chain"]:
                HITS[payload] = new
                pending.append(payload)
                changed = True
    if pending:
        dm = _proxy_delay_map()
        with _HITS_LOCK:
            for payload in pending:
                rec = HITS.get(payload)
                if not rec:
                    continue
                dl, dt = dm.get(rec.get("route") or "", (None, ""))
                rec["delay"], rec["delayAt"] = dl, dt
    if changed:
        _save_hits()


def _hits_worker():
    while True:
        try:
            _scan_connections()
        except Exception:
            pass
        time.sleep(5)


def _ensure_hits_worker():
    if _HITS_ON["v"]:
        return
    _HITS_ON["v"] = True
    if not HITS:
        _load_hits()
    threading.Thread(target=_hits_worker, daemon=True).start()


def hits_snapshot():
    """规则 payload -> {count, at, route, chain}"""
    _ensure_hits_worker()
    _scan_connections()
    try:
        rs = api("GET", "/rules", timeout=10, base=CLASH_BASE).get("rules") or []
    except Exception:
        rs = []
    out = {}
    with _HITS_LOCK:
        for r in rs:
            payload = (r.get("payload") or "").strip()
            if not payload:
                continue
            ex = r.get("extra") or {}
            hit = HITS.get(payload) or {}
            at = ex.get("hitAt") or ""
            if at[:4] in ("1970", "0001"):
                at = ""
            out[payload] = {
                "count": int(ex.get("hitCount") or 0),
                "at": at,
                "route": hit.get("route") or "",
                "chain": hit.get("chain") or "",
                "delay": hit.get("delay"),
                "delayAt": hit.get("delayAt") or "",
            }
    return out


def probe_group(group, timeout_ms=5000, url=None):
    """测某个策略组的延迟。url 给定时测的是「访问这个网址」的耗时。"""
    target = url or PROBE_URL
    q = urllib.parse.urlencode({"url": target, "timeout": timeout_ms})
    path = "/proxies/%s/delay?%s" % (urllib.parse.quote(group), q)
    t0 = time.time()
    try:
        d = api("GET", path, timeout=(timeout_ms / 1000.0) + 10, base=CLASH_BASE)
        ms = d.get("delay")
        if ms is None or ms <= 0:
            return {"group": group, "ok": False, "ms": None,
                    "err": d.get("message") or "\u65e0\u54cd\u5e94",
                    "elapsed": int((time.time() - t0) * 1000)}
        return {"group": group, "ok": True, "ms": int(ms), "err": None,
                "elapsed": int((time.time() - t0) * 1000)}
    except Exception as e:
        return {"group": group, "ok": False, "ms": None,
                "err": str(e)[:80], "elapsed": int((time.time() - t0) * 1000)}


def probe_stream(groups, url, timeout_ms, emit):
    """并发测速，每测完一个立刻 emit 一个，不攒到最后。"""
    def worker(g):
        r = probe_group(g, timeout_ms=timeout_ms, url=url)
        try:
            emit(r)
        except Exception:
            pass

    threads = [threading.Thread(target=worker, args=(g,), daemon=True) for g in groups]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=25)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = urllib.parse.urlparse(self.path)
        if p.path == "/":
            html = HTML.replace("__REGIONS__", json.dumps(REGIONS, ensure_ascii=False))
            html = html.replace("__OTHERS__", json.dumps(OTHERS, ensure_ascii=False))
            self._send(200, html, "text/html; charset=utf-8")
        elif p.path == "/api/rules":
            try:
                cfg = get_cfg()
                multi = parse_multi(cfg)
                byname = {g["name"]: g for g in multi}
                rs = parse_rules(cfg)
                for r in rs:
                    g = byname.get(r["target"])
                    if g:
                        r["group"] = g
                self._send(200, {"rules": rs, "multi": multi})
            except Exception as e:
                self._send(200, {"error": str(e)})
        elif p.path == "/api/hits":
            try:
                self._send(200, {"hits": hits_snapshot()})
            except Exception as e:
                self._send(200, {"error": str(e)})
        elif p.path == "/api/test":
            q = urllib.parse.parse_qs(p.query)
            d = (q.get("domain") or [""])[0].strip()
            if not d:
                self._send(200, {"error": "\u7f3a\u5c11\u57df\u540d"})
                return
            try:
                self._send(200, test_route(d))
            except Exception as e:
                self._send(200, {"error": str(e)})
        elif p.path == "/api/speed-stream":
            self._sse_speed(p)
        elif p.path == "/api/speed":
            try:
                q = urllib.parse.parse_qs(p.query)
                url = (q.get("url") or [""])[0].strip() or None
                if url and not url.startswith(("http://", "https://")):
                    url = "https://" + url
                acc = []
                probe_stream(REGIONS, url, 8000, acc.append)
                acc.sort(key=lambda x: (not x["ok"], x["ms"] if x["ms"] is not None else 999999))
                self._send(200, {"url": url, "results": acc})
            except Exception as e:
                self._send(200, {"error": str(e)})
        else:
            self._send(404, {"error": "not found"})

    def _sse_speed(self, p):
        q = urllib.parse.parse_qs(p.query)
        url = (q.get("url") or [""])[0].strip() or None
        if url and not url.startswith(("http://", "https://")):
            url = "https://" + url
        try:
            tmo = int((q.get("timeout") or ["8000"])[0])
        except ValueError:
            tmo = 8000

        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

        box = queue.Queue()

        def emit(r):
            box.put(r)

        def runner():
            try:
                probe_stream(REGIONS, url, tmo, emit)
            finally:
                box.put(None)

        threading.Thread(target=runner, daemon=True).start()

        try:
            self.wfile.write(b": start\n\n")
            self.wfile.flush()
            while True:
                try:
                    item = box.get(timeout=40)
                except queue.Empty:
                    break
                if item is None:
                    break
                payload = "data: " + json.dumps(item, ensure_ascii=False) + "\n\n"
                self.wfile.write(payload.encode("utf-8"))
                self.wfile.flush()
            self.wfile.write(b"event: done\ndata: {}\n\n")
            self.wfile.flush()
        except Exception:
            pass
        self.close_connection = True

    def do_POST(self):
        p = urllib.parse.urlparse(self.path)
        if p.path != "/api/rules":
            self._send(404, {"error": "not found"})
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            data = json.loads(self.rfile.read(n).decode() or "{}")
            rs = data.get("rules") or []
            clean = []
            for r in rs:
                t = r.get("type")
                v = (r.get("value") or "").strip()
                g = (r.get("target") or "").strip()
                if t not in ("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD"):
                    continue
                if not v or not g or "," in v or "," in g:
                    continue
                item = {"type": t, "value": v, "target": g}
                grp = r.get("group")
                if isinstance(grp, dict):
                    nm = (grp.get("name") or "").strip()
                    px = [x for x in (grp.get("proxies") or []) if x in REGIONS]
                    gt = grp.get("type") if grp.get("type") in GROUP_TYPES else "url-test"
                    # 只有至少两个国家才建组；组名不能和现有组撞
                    if len(px) >= 2 and nm and "," not in nm and nm == g \
                            and nm not in REGIONS and nm not in OTHERS:
                        item["group"] = {"name": nm, "type": gt, "proxies": px}
                clean.append(item)
            st = save_rules(clean)
            self._send(200, {"ok": True, "status": st, "count": len(clean)})
        except Exception as e:
            self._send(200, {"error": str(e)})


HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>分流规则配置台</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background:#0f1117;color:#e6e8ee;min-height:100vh;padding:20px}
.wrap{max-width:1180px;margin:0 auto}

.topbar{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;
margin-bottom:18px;flex-wrap:wrap}
h1{font-size:20px;font-weight:600;margin-bottom:4px}
.sub{color:#8b90a0;font-size:13px}
.topbtns{display:flex;gap:10px;align-items:center;flex-shrink:0}

.picker{position:relative}
.pickbtn{width:100%;text-align:left;background:#0f1117;border:1px solid #2a2f3f;color:#e6e8ee;
padding:9px 11px;border-radius:8px;font-size:13px;cursor:pointer}
.pickbtn:hover{border-color:#3a4256}
.pickbtn.many{border-color:#2f6b4f;color:#8ef0b8}
.pickpanel{position:fixed;z-index:999;min-width:230px;max-height:460px;overflow:auto;
background:#171a23;border:1px solid #2a2f3f;border-radius:10px;padding:6px;
box-shadow:0 10px 30px rgba(0,0,0,.5)}
.pickrow{display:flex;align-items:center;gap:8px;padding:7px 9px;border-radius:6px;font-size:13px;
color:#c9cede;cursor:pointer;white-space:nowrap}
.pickrow:hover{background:#1e2330}
.pickrow input{accent-color:#3fbf7f;cursor:pointer}
.pickrow i{margin-left:auto;background:#2f6b4f;color:#0f1117;border-radius:50%;padding:0 6px;
font-style:normal;font-size:11px;font-weight:600}
.pickrow.fbold{border-top:1px solid #242836;margin-top:4px;padding-top:9px;color:#8b90a0}
.na{color:#4a5060}
.ms2{font-variant-numeric:tabular-nums;font-size:12px}
.ms2.good{color:#5fd39b}
.ms2.mid{color:#e3c46a}
.ms2.bad{color:#ef7c7c}
.cnt2{color:#5a6070;font-size:11px;margin-left:4px}
.gtag{display:inline-block;padding:2px 7px;border-radius:6px;background:#1b2a3a;color:#7fc4ff;font-size:11px}

.card{background:#171a23;border:1px solid #242836;border-radius:12px;padding:18px;margin-bottom:16px}
.card h2{font-size:14px;font-weight:600;color:#a7adbe;margin-bottom:14px;letter-spacing:.3px}
.cnt{font-weight:400;color:#5a6070;font-size:12px;margin-left:6px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end}
.f{display:flex;flex-direction:column;gap:6px}
.f label{font-size:12px;color:#8b90a0}
input,select{background:#0f1117;border:1px solid #2a2f3f;color:#e6e8ee;padding:9px 11px;
border-radius:8px;font-size:13px;outline:none;font-family:inherit}
input:focus,select:focus{border-color:#4a7cff}
input::placeholder{color:#4a5162}
.grow{flex:1;min-width:200px}
button{background:#4a7cff;color:#fff;border:0;padding:9px 18px;border-radius:8px;
font-size:13px;cursor:pointer;font-weight:500;font-family:inherit;transition:.15s}
button:hover{background:#5f8bff}
button:disabled{opacity:.5;cursor:not-allowed}
button.ghost{background:#242836;color:#a7adbe}
button.ghost:hover{background:#2e3444}

/* 规则表：固定高度 + 内部滚动 */
.tablewrap{max-height:340px;overflow-y:auto;border-radius:8px}
.tablewrap::-webkit-scrollbar{width:8px}
.tablewrap::-webkit-scrollbar-thumb{background:#2a2f3f;border-radius:4px}
.tablewrap::-webkit-scrollbar-track{background:transparent}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{position:sticky;top:0;background:#171a23;z-index:2}
th{text-align:left;padding:9px 10px;color:#8b90a0;font-weight:500;font-size:12px;
border-bottom:1px solid #242836}
td{padding:8px 10px;border-bottom:1px solid #1d212c}
tr:last-child td{border-bottom:0}
tbody tr:hover{background:#1b1f2a}

.tag{display:inline-block;padding:2px 8px;border-radius:5px;font-size:11px;font-weight:500}
.t-suffix{background:#1e2f4a;color:#6ba6ff}
.t-domain{background:#1e3a2f;color:#5fd39b}
.t-kw{background:#3a2f1e;color:#e0b45c}
.tgt{background:#242836;color:#c3c9d6;padding:2px 8px;border-radius:5px;font-size:11px}
.empty{text-align:center;color:#5a6070;padding:28px 0;font-size:13px}

.acts{display:flex;gap:4px;justify-content:flex-end}
.mini{background:#242836;color:#a7adbe;border:0;padding:4px 9px;border-radius:6px;
font-size:11px;cursor:pointer;font-family:inherit;white-space:nowrap}
.mini:hover{background:#2e3444;color:#e6e8ee}
.mini.sp{color:#6ba6ff}
.mini.del{color:#8b90a0}
.mini.del:hover{color:#ff6b7a;background:#301419}

.msg{padding:10px 14px;border-radius:8px;font-size:13px;margin-bottom:14px;display:none}
.msg.ok{display:block;background:#14301f;color:#5fd39b;border:1px solid #1e4530}
.msg.err{display:block;background:#301419;color:#ff6b7a;border:1px solid #451e26}
.hint{font-size:12px;color:#5a6070;margin-top:10px;line-height:1.7}
.hint code{background:#0f1117;padding:1px 6px;border-radius:4px;color:#6ba6ff;font-size:11px}
.res{margin-top:12px;padding:12px 14px;background:#0f1117;border:1px solid #242836;
border-radius:8px;font-size:13px;line-height:1.9;display:none}
.res.show{display:block}
.res b{color:#5fd39b}
.res .k{color:#8b90a0}

.ms{font-variant-numeric:tabular-nums;font-weight:600}
.ms.fast{color:#5fd39b}
.ms.mid{color:#e0b45c}
.ms.slow{color:#ff9a6b}
.ms.bad{color:#ff6b7a}
.ms.na{color:#5a6070;font-weight:400}
.rank{display:inline-block;width:20px;height:20px;line-height:20px;text-align:center;
border-radius:5px;font-size:11px;font-weight:600;background:#242836;color:#8b90a0}
.rank.r1{background:#1e4530;color:#5fd39b}
.rank.r2{background:#2a3a1e;color:#a8d05f}
.rank.r3{background:#3a3420;color:#e0b45c}
.spin{display:inline-block;width:12px;height:12px;border:2px solid #2a2f3f;
border-top-color:#4a7cff;border-radius:50%;animation:sp .7s linear infinite;vertical-align:-2px}
@keyframes sp{to{transform:rotate(360deg)}}
.bar{height:4px;background:#242836;border-radius:2px;overflow:hidden}
.bar i{display:block;height:100%;background:linear-gradient(90deg,#4a7cff,#5fd39b)}

/* 弹窗 */
.modal{position:fixed;inset:0;background:rgba(6,8,12,.72);display:none;
z-index:100;align-items:center;justify-content:center;padding:20px}
.modal.show{display:flex}
.modalbox{background:#171a23;border:1px solid #2a2f3f;border-radius:14px;width:100%;
max-width:620px;max-height:82vh;display:flex;flex-direction:column;
box-shadow:0 24px 64px rgba(0,0,0,.6)}
.modalhead{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;
padding:18px;border-bottom:1px solid #242836}
.modaltitle{font-size:15px;font-weight:600;margin-bottom:4px}
.modalsub{font-size:12px;color:#8b90a0;min-height:16px}
.closebtn{background:#242836;color:#8b90a0;border:0;width:28px;height:28px;border-radius:7px;
font-size:16px;line-height:1;cursor:pointer;flex-shrink:0}
.closebtn:hover{background:#301419;color:#ff6b7a}
.modalbody{padding:8px 18px 18px;overflow-y:auto}
.modalbody::-webkit-scrollbar{width:8px}
.modalbody::-webkit-scrollbar-thumb{background:#2a2f3f;border-radius:4px}
.bestrow{background:#14301f !important}
</style>
</head>
<body>
<div class="wrap">

  <div class="topbar">
    <div>
      <h1>分流规则配置台</h1>
      <div class="sub">给任意网站指定走哪个国家的节点 · 支持测速对比</div>
    </div>
    <div class="topbtns">
      <button id="savebtn">保存并生效</button>
      <button id="reloadbtn" class="ghost">重新读取</button>
    </div>
  </div>

  <div id="msg" class="msg"></div>

  <div class="card">
    <h2>添加规则</h2>
    <div class="row">
      <div class="f" style="width:170px">
        <label>匹配方式</label>
        <select id="rtype">
          <option value="DOMAIN-SUFFIX">域名后缀（推荐）</option>
          <option value="DOMAIN">精确域名</option>
          <option value="DOMAIN-KEYWORD">关键词</option>
        </select>
      </div>
      <div class="f grow">
        <label>域名</label>
        <input id="rval" placeholder="例如 abc.com（不要带 https:// 和路径）">
      </div>
      <div class="f" style="width:240px">
        <label>走哪个节点（可勾选多个，自动合并）</label>
        <div id="rtgt" class="picker"></div>
      </div>
      <button id="addbtn">添加</button>
    </div>
    <div class="hint">
      <code>域名后缀</code> 匹配 abc.com 及所有子域，最常用；
      <code>精确域名</code> 只匹配这一个子域；
      <code>关键词</code> 范围最大，容易误伤。
    </div>
  </div>

  <div class="card">
    <h2>当前规则 <span id="rulecount" class="cnt"></span></h2>
    <div class="row" style="margin-bottom:12px">
      <div class="f grow">
        <input id="search" placeholder="搜索域名或目标节点…">
      </div>
    </div>
    <div class="tablewrap">
      <table>
        <thead><tr>
          <th style="width:88px">匹配</th>
          <th>域名</th>
          <th style="width:160px">目标</th>
          <th style="width:140px">上次路线</th>
          <th style="width:84px">延迟</th>
          <th style="width:104px">上次时间</th>
          <th style="width:164px"></th>
        </tr></thead>
        <tbody id="tbody"></tbody>
      </table>
      <div id="empty" class="empty">暂无规则，在上方添加</div>
    </div>
    <div class="hint">点某条规则的「测速」，实测该域名在各国节点的延迟，弹窗里逐条显示结果。</div>
  </div>

  <div class="card">
    <h2>测试分流</h2>
    <div class="row">
      <div class="f grow">
        <label>输入域名，实测会走哪个节点</label>
        <input id="tval" placeholder="例如 chatgpt.com">
      </div>
      <button id="testbtn" class="ghost">测试</button>
    </div>
    <div id="res" class="res"></div>
    <div class="row" style="margin-top:14px">
      <div class="f grow">
        <label>测任意网址（弹窗测速，不保存规则）</label>
        <input id="speedurl" placeholder="例如 https://example.com">
      </div>
      <button id="speedbtn" class="ghost">测速</button>
    </div>
  </div>

</div>

<div id="modal" class="modal">
  <div class="modalbox">
    <div class="modalhead">
      <div>
        <div class="modaltitle">测速：<span id="mdomain">—</span></div>
        <div class="modalsub" id="mstat"></div>
      </div>
      <button class="closebtn" id="mclose">×</button>
    </div>
    <div class="modalbody">
      <table>
        <thead><tr>
          <th style="width:44px">#</th>
          <th>国家 / 地区</th>
          <th style="width:110px">延迟</th>
          <th style="width:120px">对比</th>
        </tr></thead>
        <tbody id="mtbody"></tbody>
      </table>
    </div>
  </div>
</div>

<script>
const REGIONS = __REGIONS__;
const OTHERS = __OTHERS__;
let rules = [];
const pickState = {sel: []};   // 添加表单的节点选择（顺序即优先级）
let multiGroups = [];       // 现有聚合组（来自 /api/rules 的 multi）
let savedSnap = '[]';      // 上次保存（或读取）时的规则快照
let dirty = false;          // 派生值，由 syncDirty() 维护
function syncDirty(){
  dirty = JSON.stringify(rules) !== savedSnap;
  return dirty;
}
let es = null;
let editIdx = -1;
let filter = '';

const $ = id => document.getElementById(id);

function tagCls(t){
  if(t === 'DOMAIN-SUFFIX') return 't-suffix';
  if(t === 'DOMAIN') return 't-domain';
  return 't-kw';
}
function tagName(t){
  if(t === 'DOMAIN-SUFFIX') return '后缀';
  if(t === 'DOMAIN') return '精确';
  return '关键词';
}
function esc(s){
  return String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

function render(){
  syncDirty();
  const tb = $('tbody');
  tb.innerHTML = '';
  const kw = filter.trim().toLowerCase();
  const shown = [];
  rules.forEach((r, i) => {
    if(kw && !(r.value.toLowerCase().includes(kw) || r.target.toLowerCase().includes(kw))) return;
    shown.push(i);
  });
  $('rulecount').textContent = rules.length ? ('共 ' + rules.length + ' 条' + (kw ? '，匹配 ' + shown.length + ' 条' : '')) : '';
  $('empty').style.display = shown.length ? 'none' : 'block';
  $('empty').textContent = rules.length ? '没有匹配的规则' : '暂无规则，在上方添加';

  shown.forEach(i => {
    const r = rules[i];
    const tr = document.createElement('tr');

    let tgtCell;
    if(editIdx === i){
      tgtCell = '<div class="picker pcell"></div>';
    }else if(r.group){
      const mem = r.group.proxies.map(shortName).join(' + ');
      tgtCell = '<span class="tgt">' + esc(mem) + ' <span class="gtag">'
              + (r.group.type === 'fallback' ? '兜底' : '自动最快') + '</span></span>';
    }else{
      tgtCell = '<span class="tgt">' + esc(r.target) + '</span>';
    }

    tr.dataset.p = r.value;
    tr.innerHTML = '<td><span class="tag ' + tagCls(r.type) + '">' + tagName(r.type) + '</span></td>'
      + '<td>' + esc(r.value) + '</td>'
      + '<td>' + tgtCell + '</td>'
      + '<td class="hitroute"></td>'
      + '<td class="hitdelay"></td>'
      + '<td class="hittime"></td>'
      + '<td><div class="acts">'
      +   '<button class="mini sp" data-a="speed">测速</button>'
      +   (editIdx === i
            ? '<button class="mini" data-a="ok">完成</button>'
            : '<button class="mini" data-a="edit">编辑</button>')
      +   '<button class="mini del" data-a="del">删除</button>'
      + '</div></td>';

    const pcell = tr.querySelector('.pcell');
    if(pcell){
      const st = r.group
        ? {sel: r.group.proxies.slice()}
        : {sel: (REGIONS.indexOf(r.target) >= 0 ? [r.target] : r.target === 'DIRECT' ? ['DIRECT'] : [])};
      makePicker(pcell, st, () => { applyPick(r, st); dirty = true; });
    }
    tr.querySelectorAll('button[data-a]').forEach(btn => {
      btn.onclick = () => {
        const a = btn.dataset.a;
        if(a === 'speed'){
          openSpeed(r.value || r.target);
        }else if(a === 'edit'){
          editIdx = i; render();
        }else if(a === 'ok'){
          editIdx = -1; dirty = true; render();
        }else if(a === 'del'){
          rules.splice(i, 1);
          editIdx = -1; dirty = true; render();
        }
      };
    });
    tb.appendChild(tr);
  });
  paintHits();
}

/* ---------- 上次调用：路线 + 时间 ---------- */
let hits = {};

function paintHits(){
  document.querySelectorAll('#tbody tr[data-p]').forEach(tr => {
    const h = hits[tr.dataset.p] || null;
    const rc = tr.querySelector('.hitroute');
    const dc = tr.querySelector('.hitdelay');
    const tc = tr.querySelector('.hittime');
    if(!rc || !tc || !dc) return;
    const dl = (h && typeof h.delay === 'number' && h.delay > 0) ? h.delay : null;
    if(dl !== null){
      const cls = dl < 200 ? 'good' : (dl < 400 ? 'mid' : 'bad');
      dc.innerHTML = '<span class="ms2 ' + cls + '">' + dl + '</span>';
      dc.title = h.delayAt ? ('测于 ' + new Date(h.delayAt).toLocaleString()) : '';
    }else{
      dc.innerHTML = '<span class="na">—</span>';
      dc.title = '该节点没有测速记录';
    }
    if(h && h.route){
      rc.innerHTML = esc(h.route);
      rc.title = h.chain || h.route;
    }else{
      rc.innerHTML = '<span class="na">—</span>';
      rc.title = '暂无记录（只有连接存活时才能取到出口）';
    }
    const dt = (h && h.at) ? new Date(h.at) : null;
    if(dt && !isNaN(dt.getTime()) && dt.getFullYear() > 2000){
      const d = dt;
      const today = new Date();
      const same = d.toDateString() === today.toDateString();
      const hh = String(d.getHours()).padStart(2,'0');
      const mm = String(d.getMinutes()).padStart(2,'0');
      const s = (same ? '' : ((d.getMonth()+1) + '/' + d.getDate() + ' ')) + hh + ':' + mm;
      tc.innerHTML = esc(s) + (h.count ? ' <span class="cnt2">×' + h.count + '</span>' : '');
      tc.title = h.at;
    }else{
      tc.innerHTML = '<span class="na">—</span>';
    }
  });
}

async function loadHits(){
  try{
    const r = await fetch('/api/hits', {cache: 'no-store'});
    const d = await r.json();
    if(d && d.hits){ hits = d.hits; paintHits(); }
  }catch(e){}
}

function showMsg(text, ok){
  const m = $('msg');
  m.className = 'msg ' + (ok ? 'ok' : 'err');
  m.textContent = text;
  if(ok) setTimeout(() => { m.className = 'msg'; }, 3200);
}

async function load(){
  try{
    const r = await fetch('/api/rules', {cache:'no-store'});
    const d = await r.json();
    if(d.error){ showMsg(d.error, false); return; }
    rules = d.rules || [];
    multiGroups = d.multi || [];
    savedSnap = JSON.stringify(rules);
    dirty = false;
    editIdx = -1;
    render();
    loadHits();
  }catch(e){
    showMsg('读取失败：' + e.message, false);
  }
}

function msClass(ms){
  if(ms == null) return 'na';
  if(ms < 100) return 'fast';
  if(ms < 250) return 'mid';
  if(ms < 600) return 'slow';
  return 'bad';
}

/* ---------- 测速弹窗（流式） ---------- */
function openSpeed(domain){
  $('mdomain').textContent = domain || '默认探测地址';
  $('mstat').textContent = '准备中…';
  const tb = $('mtbody');
  tb.innerHTML = '';
  const groups = REGIONS.slice();
  groups.forEach((g, i) => {
    const tr = document.createElement('tr');
    tr.dataset.group = g;
    tr.innerHTML = '<td><span class="rank">' + (i+1) + '</span></td>'
      + '<td>' + esc(g) + '</td>'
      + '<td><span class="spin"></span></td><td></td>';
    tb.appendChild(tr);
  });
  $('modal').classList.add('show');
  startStream(domain);
}

function startStream(domain){
  if(es){ es.close(); es = null; }
  const qs = domain ? ('?url=' + encodeURIComponent(domain)) : '';
  es = new EventSource('/api/speed-stream' + qs);
  let got = 0;

  es.onmessage = ev => {
    let r;
    try{ r = JSON.parse(ev.data); }catch(e){ return; }
    got++;
    const tr = $('mtbody').querySelector('tr[data-group="' + CSS.escape(r.group) + '"]');
    if(tr){
      const tds = tr.children;
      if(r.ok && r.ms != null){
        tds[2].innerHTML = '<span class="ms ' + msClass(r.ms) + '">' + r.ms + ' ms</span>';
        tds[3].innerHTML = '<div class="bar"><i style="width:' +
          Math.max(4, Math.round(100 - Math.min(r.ms / 10, 96))) + '%"></i></div>';
      }else{
        tds[2].innerHTML = '<span class="ms na" title="' + esc(r.err || '') + '">失败</span>';
        tds[3].innerHTML = '';
      }
    }
    $('mstat').textContent = '已完成 ' + got + ' / ' + groups.length;
  };

  es.addEventListener('done', () => {
    if(es){ es.close(); es = null; }
    finishModal();
  });

  es.onerror = () => {
    if(es){ es.close(); es = null; }
    finishModal();
  };
}

function finishModal(){
  const tb = $('mtbody');
  const rows = Array.from(tb.children);
  const data = rows.map(tr => {
    const msTxt = tr.children[2].textContent.replace(' ms','').trim();
    const ms = /^\d+$/.test(msTxt) ? parseInt(msTxt) : null;
    return {tr, ms};
  });
  data.sort((a, b) => {
    if(a.ms == null && b.ms == null) return 0;
    if(a.ms == null) return 1;
    if(b.ms == null) return -1;
    return a.ms - b.ms;
  });
  tb.innerHTML = '';
  data.forEach((d, i) => {
    d.tr.children[0].innerHTML = '<span class="rank' + (d.ms != null && i < 3 ? ' r' + (i+1) : '') + '">' + (i+1) + '</span>';
    d.tr.classList.toggle('bestrow', d.ms != null && i === 0);
    tb.appendChild(d.tr);
  });
  const ok = data.filter(d => d.ms != null);
  if(ok.length){
    $('mstat').innerHTML = '最快：<b style="color:#5fd39b">' + esc(ok[0].tr.dataset.group)
      + '　' + ok[0].ms + ' ms</b>　·　可用 ' + ok.length + ' / ' + data.length;
  }else{
    $('mstat').textContent = '全部失败，请检查节点是否可用';
  }
}

$('mclose').onclick = () => {
  if(es){ es.close(); es = null; }
  $('modal').classList.remove('show');
};
$('modal').onclick = e => { if(e.target === $('modal')) $('mclose').click(); };
document.addEventListener('keydown', e => {
  if(e.key === 'Escape' && $('modal').classList.contains('show')) $('mclose').click();
});

/* ---------- 节点选择器：勾选多个国家，后台自动成组（界面上不出现组名） ---------- */
function autoName(list){
  return '多国-' + list.map(x => x.replace('-最快', '')).join('-');
}
function shortName(n){ return String(n).replace('-最快', ''); }

/* 1 个 -> 直接指向该国家组；>=2 个 -> 后台建聚合组，规则指向它 */
function applyPick(rule, st){
  if(st.sel.includes('DIRECT')){
    rule.target = 'DIRECT';
    delete rule.group;
    return;
  }
  if(st.sel.length >= 2){
    rule.target = autoName(st.sel);
    // 多国组一律用 fallback：按勾选顺序优先，前面的不通自动切后面的（自动兜底）
    rule.group = {name: rule.target, type: 'fallback', proxies: st.sel.slice()};
  }else if(st.sel.length === 1){
    rule.target = st.sel[0];
    delete rule.group;
  }
}

function makePicker(host, st, onChange){
  host.innerHTML = '';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'pickbtn';
  const panel = document.createElement('div');
  panel.className = 'pickpanel';
  panel.style.display = 'none';
  host.appendChild(btn);
  host.appendChild(panel);

  /* 面板只建一次，勾选时只改选中态，不重建 DOM ——
     重建会把被点的元素摘掉，冒泡途中的事件就找不到 .picker 祖先，
     全局「点外面收起」逻辑会误判成点在了外面，面板一闪就没。 */
  const rows = [];
  REGIONS.forEach(name => {
    const row = document.createElement('label');
    row.className = 'pickrow';
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    const sp = document.createElement('span');
    sp.textContent = shortName(name);
    const badge = document.createElement('i');
    badge.style.display = 'none';
    row.appendChild(cb);
    row.appendChild(sp);
    row.appendChild(badge);
    cb.onchange = () => {
      if(cb.checked && st.sel.includes('DIRECT')){
        st.sel = st.sel.filter(x => x !== 'DIRECT');
      }
      const k = st.sel.indexOf(name);
      if(cb.checked && k < 0) st.sel.push(name);
      else if(!cb.checked && k >= 0) st.sel.splice(k, 1);
      sync();
      if(onChange) onChange();
    };
    panel.appendChild(row);
    rows.push({name: name, cb: cb, badge: badge});
  });

  const direct = document.createElement('label');
  direct.className = 'pickrow';
  const directCb = document.createElement('input');
  directCb.type = 'checkbox';
  const directLabel = document.createElement('span');
  directLabel.textContent = '直连（DIRECT）';
  direct.appendChild(directCb);
  direct.appendChild(directLabel);
  directCb.onchange = () => {
    st.sel = directCb.checked ? ['DIRECT'] : [];
    sync();
    if(onChange) onChange();
  };
  panel.appendChild(direct);


  /* 面板挂到 body 上并用 fixed 定位：表格容器是 overflow-y:auto，
     面板留在容器里会被裁掉（实测 14 行只剩 0 行可见）。 */
  function place(){
    const r = btn.getBoundingClientRect();
    const below = window.innerHeight - r.bottom - 10;
    const above = r.top - 10;
    panel.style.minWidth = Math.round(r.width) + 'px';
    if(below >= 180 || below >= above){
      panel.style.top = Math.round(r.bottom + 4) + 'px';
      panel.style.bottom = 'auto';
      panel.style.maxHeight = Math.max(120, Math.min(460, below)) + 'px';
    }else{
      panel.style.top = 'auto';
      panel.style.bottom = Math.round(window.innerHeight - r.top + 4) + 'px';
      panel.style.maxHeight = Math.max(120, Math.min(460, above)) + 'px';
    }
    const w = panel.offsetWidth || 230;
    const left = Math.min(Math.max(8, r.left), Math.max(8, window.innerWidth - w - 8));
    panel.style.left = Math.round(left) + 'px';
  }

  function openPanel(){
    if(panel.parentNode !== document.body) document.body.appendChild(panel);
    panel.style.display = 'block';
    place();
    sync();
  }
  function closePanel(){ panel.style.display = 'none'; }

  function sync(){
    btn.textContent = st.sel.length ? st.sel.map(shortName).join(' + ') : '选择节点…';
    btn.classList.toggle('many', st.sel.length >= 2);
    directCb.checked = st.sel.includes('DIRECT');
    rows.forEach(r => {
      const k = st.sel.indexOf(r.name);
      r.cb.checked = k >= 0;
      if(k >= 0){ r.badge.textContent = String(k + 1); r.badge.style.display = ''; }
      else { r.badge.style.display = 'none'; }
    });
  }

  // 面板内部任何点击都不冒泡到 document，避免被「点外面收起」误伤
  panel.addEventListener('click', ev => ev.stopPropagation());
  btn.addEventListener('click', ev => {
    ev.stopPropagation();
    const open = panel.style.display === 'block';
    document.querySelectorAll('.pickpanel').forEach(x => { x.style.display = 'none'; });
    if(!open) openPanel();
  });

  // 面板是 fixed 定位，页面/容器一滚就会错位，直接收起
  ['scroll', 'resize'].forEach(t2 => window.addEventListener(t2, () => {
    document.querySelectorAll('.pickpanel').forEach(x => { x.style.display = 'none'; });
  }, true));

  // 宿主被重建时（表格重渲染），把挂在 body 上的旧面板清掉
  if(host.__panel && host.__panel.parentNode) host.__panel.parentNode.removeChild(host.__panel);
  host.__panel = panel;

  sync();
  return {paint: sync};
}

/* 点面板外面收起：点在 .picker 或 .pickpanel 里都不收 */
document.addEventListener('click', ev => {
  const t2 = ev.target;
  if(t2 && t2.closest && t2.closest('.picker, .pickpanel')) return;
  document.querySelectorAll('.pickpanel').forEach(x => { x.style.display = 'none'; });
});

/* ---------- 添加 / 保存 / 重新读取 ---------- */
$('addbtn').onclick = () => {
  const v = $('rval').value.trim()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
  if(!v){ showMsg('请填写域名', false); return; }
  if(!/^[a-zA-Z0-9._*-]+$/.test(v)){ showMsg('域名格式不正确', false); return; }
  if(rules.some(r => r.value.toLowerCase() === v.toLowerCase())){
    showMsg('该域名已存在', false); return;
  }
  if(!pickState.sel.length){ showMsg('请先选择至少一个节点', false); return; }
  const nr = {type: $('rtype').value, value: v};
  applyPick(nr, pickState);
  rules.push(nr);
  $('rval').value = '';
  dirty = true;
  render();
  showMsg('已添加，记得点右上角「保存并生效」', true);
};
$('rval').addEventListener('keydown', e => { if(e.key === 'Enter') $('addbtn').click(); });

$('search').addEventListener('input', e => { filter = e.target.value; render(); });

$('savebtn').onclick = async () => {
  syncDirty();
  if(!dirty){
    showMsg('没有改动，无需保存', true);
    return;
  }
  $('savebtn').disabled = true;
  try{
    const r = await fetch('/api/rules', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({rules})
    });
    const d = await r.json();
    if(d.error){ showMsg('保存失败：' + d.error, false); }
    else {
      savedSnap = JSON.stringify(rules);   // 立即认定为已保存
      dirty = false; editIdx = -1;
      showMsg('已保存并生效（' + d.status + '，共 ' + d.count + ' 条）', true);
      await load();                        // load 会再次对齐快照
    }
  }catch(e){
    showMsg('保存失败：' + e.message, false);
  }finally{
    $('savebtn').disabled = false;
  }
};

$('reloadbtn').onclick = () => {
  if(dirty && !confirm('有未保存的修改，确定重新读取？')) return;
  load();
};

/* ---------- 测试分流 ---------- */
$('testbtn').onclick = async () => {
  let v = $('tval').value.trim().replace(/^https?:\/\//, '').replace(/\/.*$/, '');
  if(!v){ showMsg('请输入域名', false); return; }
  const box = $('res');
  box.className = 'res show';
  box.innerHTML = '<span class="k"><span class="spin"></span> 测试中…</span>';
  $('testbtn').disabled = true;
  try{
    const r = await fetch('/api/test?domain=' + encodeURIComponent(v), {cache:'no-store'});
    const d = await r.json();
    if(d.error){
      box.innerHTML = '<span class="k">测试失败：' + esc(d.error) + '</span>';
    }else{
      box.innerHTML = '<div><span class="k">域名：</span>' + esc(d.domain) + '</div>'
        + '<div><span class="k">命中规则：</span>' + esc(d.rule) + '</div>'
        + '<div><span class="k">实际出口：</span><b>' + esc(d.target) + '</b></div>';
    }
  }catch(e){
    box.innerHTML = '<span class="k">测试失败：' + esc(e.message) + '</span>';
  }finally{
    $('testbtn').disabled = false;
  }
};
$('tval').addEventListener('keydown', e => { if(e.key === 'Enter') $('testbtn').click(); });

$('speedbtn').onclick = () => {
  const u = ($('speedurl').value || '').trim();
  if(!u){ showMsg('请填写要测速的网址', false); return; }
  openSpeed(u);
};
$('speedurl').addEventListener('keydown', e => { if(e.key === 'Enter') $('speedbtn').click(); });

makePicker($('rtgt'), pickState, null);
setInterval(loadHits, 30000);
load();

let guardOn = true;
function updateLeaveGuard(){
  if(dirty && guardOn){ window.onbeforeunload = () => ''; }
  else { window.onbeforeunload = null; }
}
window.addEventListener('beforeunload', e => {
  if(dirty && guardOn){ e.preventDefault(); e.returnValue = ''; }
});
</script>
</body>
</html>
"""

if __name__ == "__main__":
    if not TOKEN:
        raise SystemExit("缺少环境变量 PANEL_TOKEN（面板密钥），无法访问 mihomo API")
    ThreadingHTTPServer((LISTEN_HOST, PORT), Handler).serve_forever()
