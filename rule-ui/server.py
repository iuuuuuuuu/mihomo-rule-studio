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
# 监听地址与端口
LISTEN_HOST = os.environ.get("LISTEN_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8081"))
# 测速/连通性探测地址
PROBE_URL = os.environ.get("PROBE_URL", "http://www.gstatic.com/generate_204")

MARK_START = "# ★★★ 我的自定义分流（改这里）★★★"
MARK_END = "# ---------- 国内流量直连 ----------"
BLOCK_END = "# --- \u81ea\u5b9a\u4e49\u533a\u5757\u7ed3\u675f ---"

REGIONS = [
    "美国-最快", "日本-最快", "新加坡-最快", "香港-最快", "台湾-最快",
    "英国-最快", "德国-最快", "韩国-最快", "加拿大-最快", "法国-最快",
    "荷兰-最快", "意大利-最快", "泰国-最快",
]
OTHERS = ["节点选择", "付费-自动选择", "付费-故障转移", "免费-自动选择", "DIRECT"]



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


def save_rules(rules):
    cfg = get_cfg()
    head, _ = split_rules_section(cfg)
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
            d = api("GET", "/connections", timeout=6, base=CLASH)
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


def probe_group(group, timeout_ms=5000, url=None):
    """测某个策略组的延迟。url 给定时测的是「访问这个网址」的耗时。"""
    target = url or PROBE_URL
    q = urllib.parse.urlencode({"url": target, "timeout": timeout_ms})
    path = "/proxies/%s/delay?%s" % (urllib.parse.quote(group), q)
    t0 = time.time()
    try:
        d = api("GET", path, timeout=(timeout_ms / 1000.0) + 10, base=CLASH)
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
                self._send(200, {"rules": parse_rules(get_cfg())})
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
                clean.append({"type": t, "value": v, "target": g})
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
      <div class="f" style="width:170px">
        <label>走哪个节点</label>
        <select id="rtgt"></select>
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
          <th style="width:96px">匹配</th>
          <th>域名</th>
          <th style="width:150px">目标</th>
          <th style="width:170px"></th>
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

function fillSelect(el, cur){
  el.innerHTML = '';
  const g1 = document.createElement('optgroup'); g1.label = '按国家/地区（自动选最快）';
  REGIONS.forEach(o => g1.appendChild(new Option(o, o)));
  el.appendChild(g1);
  const g2 = document.createElement('optgroup'); g2.label = '其他';
  OTHERS.forEach(o => g2.appendChild(new Option(o, o)));
  el.appendChild(g2);
  if(cur) el.value = cur;
}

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
      tgtCell = '<select class="edsel" data-i="' + i + '"></select>';
    }else{
      tgtCell = '<span class="tgt">' + esc(r.target) + '</span>';
    }

    tr.innerHTML = '<td><span class="tag ' + tagCls(r.type) + '">' + tagName(r.type) + '</span></td>'
      + '<td>' + esc(r.value) + '</td>'
      + '<td>' + tgtCell + '</td>'
      + '<td><div class="acts">'
      +   '<button class="mini sp" data-a="speed">测速</button>'
      +   (editIdx === i
            ? '<button class="mini" data-a="ok">完成</button>'
            : '<button class="mini" data-a="edit">编辑</button>')
      +   '<button class="mini del" data-a="del">删除</button>'
      + '</div></td>';

    const sel = tr.querySelector('.edsel');
    if(sel){
      fillSelect(sel, r.target);
      sel.onchange = () => {
        rules[i].target = sel.value;
        dirty = true;
        const sp = tr.querySelector('.tgt') || tr.children[2];
        tr.children[2].innerHTML = '<span class="tgt">' + esc(sel.value) + '</span>';
      };
    }
    tr.querySelectorAll('button[data-a]').forEach(btn => {
      btn.onclick = () => {
        const a = btn.dataset.a;
        if(a === 'speed'){
          openSpeed(r.value || r.target);
        }else if(a === 'edit'){
          editIdx = i; render();
        }else if(a === 'ok'){
          editIdx = -1; render();
        }else if(a === 'del'){
          rules.splice(i, 1);
          editIdx = -1; dirty = true; render();
        }
      };
    });
    tb.appendChild(tr);
  });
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
    savedSnap = JSON.stringify(rules);
    dirty = false;
    editIdx = -1;
    render();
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
  REGIONS.forEach((g, i) => {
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
    $('mstat').textContent = '已完成 ' + got + ' / ' + REGIONS.length;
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
  rules.push({type: $('rtype').value, value: v, target: $('rtgt').value});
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

fillSelect($('rtgt'), null);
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
