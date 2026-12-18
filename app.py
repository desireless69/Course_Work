#!/usr/bin/env python3
"""Веб-панель виявлення кібератак над Neo4j.  Запуск:  python3 app.py   ->  http://localhost:8000
Потрібно: pip3 install neo4j ;  база заповнена скриптом load_full.py"""
import json, time, sys, os
import soc
from contextlib import ExitStack
from uuid import uuid4
from pathlib import Path as FilePath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs
from neo4j import GraphDatabase, Query
from neo4j.graph import Node, Relationship, Path

URI = os.environ.get("NEO4J_URI", "bolt://localhost:7687")
AUTH = (os.environ.get("NEO4J_USER", "neo4j"), os.environ.get("NEO4J_PASSWORD", "password123"))
drv = GraphDatabase.driver(URI, auth=AUTH)

TOOL_NAMES = ["mimikatz.exe", "psexec.exe", "rclone.exe", "procdump.exe", "nc.exe"]
TOOLS = json.dumps(TOOL_NAMES)
RULES = [
 {"id": "bf", "title": "Підбір паролів (Brute-force)", "mitre": "T1110", "sev": 40, "tactic": "Credential Access",
  "desc": "≥ 10 невдалих входів одного облікового запису на одну ціль за 5 хвилин; позначає успішний вхід після серії.",
  "q": """MATCH (u:User)-[f:LOGON {success:false}]->(h:Host)
WITH u, h, count(f) AS fails, min(f.ts) AS t1, max(f.ts) AS t2, collect(DISTINCT f.src) AS srcs
WHERE fails >= 10 AND t2 - t1 <= 300
OPTIONAL MATCH (u)-[s:LOGON {success:true}]->(h) WHERE s.ts > t2 AND s.ts - t2 <= 300
RETURN u.name AS user, h.name AS target, fails, t1 AS from_ts, t2 AS to_ts, s IS NOT NULL AS compromised, srcs + [h.name] AS hosts
ORDER BY fails DESC"""},
 {"id": "spray", "title": "Password spraying", "mitre": "T1110.003", "sev": 30, "tactic": "Credential Access",
  "desc": "З одного хоста на одну ціль невдалі входи ≥ 8 різних користувачів за 10 хвилин.",
  "q": """MATCH (u:User)-[f:LOGON {success:false}]->(h:Host)
WITH f.src AS src, h, collect(DISTINCT u.name) AS users, min(f.ts) AS t1, max(f.ts) AS t2
WHERE size(users) >= 8 AND t2 - t1 <= 600
RETURN src AS source, h.name AS target, size(users) AS distinct_users, t1 AS from_ts, t2 AS to_ts, [src, h.name] AS hosts
ORDER BY distinct_users DESC"""},
 {"id": "fanout", "title": "Масові входи на різні хости", "mitre": "T1550.002", "sev": 40, "tactic": "Lateral Movement",
  "desc": "Один обліковий запис з одного хоста входить на ≥ 8 різних хостів за 10 хвилин.",
  "q": """MATCH (a:Host)-[r:REMOTE_AUTH {success:true}]->(b:Host)
WITH r.user AS user, a, collect(DISTINCT b.name) AS targets, min(r.ts) AS t1, max(r.ts) AS t2
WHERE size(targets) >= 8 AND t2 - t1 <= 600
RETURN user, a.name AS source, size(targets) AS hosts_reached, t1 AS from_ts, t2 AS to_ts, [a.name] + targets AS hosts
ORDER BY hosts_reached DESC"""},
 {"id": "lm4", "title": "Горизонтальне переміщення (4 переходи)", "mitre": "T1021", "sev": 60, "tactic": "Lateral Movement",
  "desc": "Ланцюжок із 4 успішних віддалених входів одного користувача, часові мітки зростають, інтервал ≤ 10 хв.",
  "params": {"t0": 0, "t1": 86400},
  "q": """MATCH (a:Host)-[r1:REMOTE_AUTH {success:true}]->(b:Host)
WHERE r1.ts >= $t0 AND r1.ts < $t1 AND a <> b
WITH * SKIP 0
MATCH (b)-[r2:REMOTE_AUTH {success:true}]->(c:Host)
WHERE r2.user = r1.user AND r1.ts < r2.ts <= r1.ts + 600
  AND NOT c IN [a, b]
WITH * SKIP 0
MATCH (c)-[r3:REMOTE_AUTH {success:true}]->(d:Host)
WHERE r3.user = r1.user AND r2.ts < r3.ts <= r2.ts + 600
  AND NOT d IN [a, b, c]
WITH * SKIP 0
MATCH (d)-[r4:REMOTE_AUTH {success:true}]->(e:Host)
WHERE r4.user = r1.user AND r3.ts < r4.ts <= r3.ts + 600
  AND NOT e IN [a, b, c, d]
RETURN r1.user AS user, [a.name, b.name, c.name, d.name, e.name] AS chain, r1.ts AS from_ts, r4.ts AS to_ts,
       e.role AS target_role, [a.name, b.name, c.name, d.name, e.name] AS hosts
ORDER BY from_ts"""},
 {"id": "lm3", "title": "Горизонтальне переміщення (3 переходи, чутливе)", "mitre": "T1021", "sev": 15, "tactic": "Lateral Movement",
  "desc": "Три переходи одного користувача з інтервалом до 10 хв між входами (розділ 3.4).",
  "params": {"t0": 0, "t1": 86400},
  "q": """MATCH (a:Host)-[r1:REMOTE_AUTH {success:true}]->(b:Host)
WHERE r1.ts >= $t0 AND r1.ts < $t1 AND a <> b
WITH * SKIP 0
MATCH (b)-[r2:REMOTE_AUTH {success:true}]->(c:Host)
WHERE r2.user = r1.user AND r1.ts < r2.ts <= r1.ts + 600
  AND NOT c IN [a, b]
WITH * SKIP 0
MATCH (c)-[r3:REMOTE_AUTH {success:true}]->(d:Host)
WHERE r3.user = r1.user AND r2.ts < r3.ts <= r2.ts + 600
  AND NOT d IN [a, b, c]
RETURN r1.user AS user, [a.name, b.name, c.name, d.name] AS chain, r1.ts AS from_ts, d.role AS target_role,
       [a.name, b.name, c.name, d.name] AS hosts
ORDER BY from_ts LIMIT 200"""},
 {"id": "tools", "title": "Хакерські інструменти після входу", "mitre": "T1003 / T1569", "sev": 50, "tactic": "Execution / Credential Access",
  "desc": "Процес зі списку підозрілих запущено тим самим користувачем на хості протягом 15 хвилин після його входу.",
  "q": f"""MATCH (a:Host)-[r:REMOTE_AUTH {{success:true}}]->(h:Host)<-[:ON]-(p:Process)<-[s:STARTED]-(u:User)
WHERE p.name IN {TOOLS} AND u.name = r.user AND s.ts >= r.ts AND s.ts - r.ts <= 900
RETURN u.name AS user, a.name AS from_host, h.name AS on_host, p.name AS process, r.ts AS login_ts, s.ts AS process_ts, [a.name, h.name] AS hosts
ORDER BY login_ts"""},
 {"id": "exfil", "title": "Аномальний вихідний трафік", "mitre": "T1041", "sev": 60, "tactic": "Exfiltration",
  "desc": "Обсяг даних на зовнішню адресу перевищує середнє + 3σ за хостами.",
  "q": """MATCH (h:Host)-[f:FLOW]->(:ExternalIP)
WITH h, sum(f.bytes) AS total
WITH avg(total) AS mu, stDev(total) AS sigma
MATCH (h:Host)-[f:FLOW]->(e:ExternalIP)
WITH h, e, sum(f.bytes) AS sent, mu, sigma
WHERE sent > mu + 3 * sigma
RETURN h.name AS host, e.addr AS destination, round(sent / 1e6) AS MB, round((sent - mu) / sigma, 1) AS z, [h.name] AS hosts
ORDER BY z DESC"""},
 {"id": "beacon", "title": "Beaconing (C2-маячок)", "mitre": "T1071", "sev": 45, "tactic": "Command and Control",
  "desc": "≥ 10 з'єднань хоста з однією зовнішньою IP майже з сталим інтервалом (коефіцієнт варіації < 0,1).",
  "q": """MATCH (h:Host)-[f:FLOW]->(e:ExternalIP)
WITH h, e, f ORDER BY f.ts
WITH h, e, collect(f.ts) AS ts WHERE size(ts) >= 10
WITH h, e, ts, [i IN range(1, size(ts) - 1) | ts[i] - ts[i-1]] AS gaps
WITH h, e, size(ts) AS n, gaps, reduce(s = 0.0, g IN gaps | s + g) / size(gaps) AS mean
WITH h, e, n, mean, sqrt(reduce(s = 0.0, g IN gaps | s + (g - mean)^2) / size(gaps)) AS sd
WHERE mean > 0 AND sd / mean < 0.1
RETURN h.name AS host, e.addr AS destination, n AS connections, round(mean) AS interval_s, round(sd / mean, 3) AS cv, [h.name] AS hosts
ORDER BY cv"""},
 {"id": "exposure", "title": "Шлях до контролера домену", "mitre": "—", "sev": 0, "tactic": "Exposure",
  "desc": "Найкоротший шлях від кожного іншого хоста, до DC (за агрегованим графом CONNECTS).",
  "q": """MATCH (b:Host {role:'dc'})
MATCH (a:Host) WHERE a <> b
MATCH p = shortestPath((a)-[:CONNECTS*..8]->(b))
RETURN a.name AS source, length(p) AS hops, [n IN nodes(p) | n.name] AS path, [n IN nodes(p) | n.name] AS hosts
ORDER BY hops"""},
]
RULES.append({
    "id":"correlation", "title":"Вхід → підозрілий процес → великий потік",
    "mitre":"—", "sev":65, "tactic":"Кореляція",
    "desc":"Той самий користувач запускає процес за 15 хв після входу. З цього хоста за наступні 4 год іде потік від 500 МБ.",
    "q": f"""MATCH (u:User)-[s:STARTED]->(p:Process)-[:ON]->(h:Host)
WHERE p.name IN {TOOLS}
MATCH (a:Host)-[r:REMOTE_AUTH {{success:true}}]->(h)
WHERE r.user = u.name AND s.ts >= r.ts AND s.ts-r.ts <= 900
MATCH (h)-[f:FLOW]->(ip:ExternalIP)
WHERE f.ts >= s.ts AND f.ts-s.ts <= 14400 AND f.bytes >= 500000000
RETURN u.name AS user, a.name AS source, h.name AS host, p.name AS process,
r.ts AS login_ts, s.ts AS process_ts, ip.addr AS destination, min(f.ts) AS first_flow,
sum(f.bytes)/1000000.0 AS MB, [a.name,h.name] AS hosts ORDER BY login_ts"""
})
RB = {r["id"]: r for r in RULES}
ROLE_BONUS = {"dc": 15, "server": 5}

def ser(v):
    if isinstance(v, Node): return {"_t": "node", "id": v.element_id, "labels": list(v.labels), "props": ser(dict(v))}
    if isinstance(v, Relationship): return {"_t": "rel", "id": v.element_id, "type": v.type, "props": ser(dict(v)), "s": v.start_node.element_id, "e": v.end_node.element_id}
    if isinstance(v, Path): return {"_t": "path", "nodes": [ser(n) for n in v.nodes], "rels": [ser(r) for r in v.relationships]}
    if isinstance(v, (list, tuple)): return [ser(x) for x in v]
    if isinstance(v, dict): return {k: ser(x) for k, x in v.items()}
    if v is None or isinstance(v, (bool, int, float, str)): return v
    return str(v)

def query(q, params=None, timeout=60, read_only=False):
    t = time.perf_counter()
    with drv.session() as s:
        def work(tx):
            res = tx.run(q, **(params or {})); keys = res.keys()
            return keys, [ser(list(r.values())) for r in res]
        if read_only: keys, rows = s.execute_read(work)
        else:
            res = s.run(Query(q, timeout=timeout), **(params or {})); keys = res.keys(); rows = [ser(list(r.values())) for r in res]
    return {"columns": list(keys), "rows": rows[:2000], "ms": round((time.perf_counter() - t) * 1000), "truncated": len(rows) > 2000}

def run_rule(rid, params=None):
    r = RB[rid]; p = dict(r.get("params", {})); p.update(params or {})
    return query(r["q"], p, timeout=90)

def risk():
    hosts = {}
    info = query("MATCH (h:Host) RETURN h.name, h.role")["rows"]
    for n, role in info: hosts[n] = {"host": n, "role": role, "score": ROLE_BONUS.get(role, 0), "alerts": []}
    errs = []
    for r in RULES:
        if r["sev"] == 0 or r["id"] == "lm3": continue
        try: res = run_rule(r["id"])
        except Exception as e: errs.append(f'{r["id"]}: {str(e)[:100]}'); continue
        ci = res["columns"].index("hosts")
        for row in res["rows"]:
            for h in set(row[ci]):
                if h in hosts:
                    hosts[h]["score"] += r["sev"]; hosts[h]["alerts"].append(r["title"])
    out = sorted(hosts.values(), key=lambda x: -x["score"])
    for h in out: h["score"] = min(100, h["score"]); h["alerts"] = sorted(set(h["alerts"]))
    return {"hosts": [h for h in out if h["alerts"]][:25], "errors": errs}

def gds():
    with drv.session() as s, ExitStack() as cleanup:
        try: s.run("RETURN gds.version() AS version").single()
        except Exception as e: return {"error": "GDS недоступний: " + str(e)[:150]}
        def project(orientation):
            name = "soc_" + uuid4().hex
            s.run("CALL gds.graph.project($g,'Host',{CONNECTS:{orientation:$o,properties:['cnt']}})",
                  g=name, o=orientation).consume()
            cleanup.callback(lambda: s.run("CALL gds.graph.drop($g, false)", g=name).consume())
            return name
        directed = project("NATURAL")
        undirected = project("UNDIRECTED")
        tab = {}
        def merge(name, rows):
            for h, v in rows: tab.setdefault(h, {"host": h})[name] = v
        merge("betweenness", [(r["h"], round(r["v"], 1)) for r in s.run("CALL gds.betweenness.stream($g) YIELD nodeId, score RETURN gds.util.asNode(nodeId).name AS h, score AS v", g=directed)])
        merge("pagerank", [(r["h"], round(r["v"], 4)) for r in s.run("CALL gds.pageRank.stream($g) YIELD nodeId, score RETURN gds.util.asNode(nodeId).name AS h, score AS v", g=directed)])
        merge("degree", [(r["h"], int(r["v"])) for r in s.run("CALL gds.degree.stream($g) YIELD nodeId, score RETURN gds.util.asNode(nodeId).name AS h, score AS v", g=directed)])
        merge("community", [(r["h"], r["v"]) for r in s.run("CALL gds.louvain.stream($g,{relationshipWeightProperty:'cnt'}) YIELD nodeId, communityId RETURN gds.util.asNode(nodeId).name AS h, communityId AS v", g=undirected)])
        merge("component", [(r["h"], r["v"]) for r in s.run("CALL gds.wcc.stream($g) YIELD nodeId, componentId RETURN gds.util.asNode(nodeId).name AS h, componentId AS v", g=undirected)])
        for r in s.run("MATCH (h:Host) RETURN h.name AS h, h.role AS role"): tab.get(r["h"], {})["role"] = r["role"]
    rows = sorted(tab.values(), key=lambda x: -x.get("betweenness", 0))
    ncomm = len({r.get("community") for r in rows})
    return {"rows": rows[:30], "communities": ncomm, "components": len({r.get("component") for r in rows})}

def graph(hosts, hops=0):
    hs = [h for h in hosts if h]
    if len(hs) == 1 and hops:
        q = """MATCH (c:Host {name:$h})-[r:CONNECTS]-(n:Host) WITH c, n, r ORDER BY r.cnt DESC LIMIT 25
RETURN collect(DISTINCT n.name) + [c.name] AS hs"""
        hs = query(q, {"h": hs[0]})["rows"][0][0]
    nodes = {h: {"id": h, "label": h, "group": "Host"} for h in hs}
    for h, role in query("MATCH (h:Host) WHERE h.name IN $hs RETURN h.name, h.role", {"hs": hs})["rows"]:
        nodes[h]["group"] = role or "workstation"
    edges = []
    for a, b, u, t, c, ok in query("""MATCH (a:Host)-[r:REMOTE_AUTH]->(b:Host) WHERE a.name IN $hs AND b.name IN $hs
RETURN a.name, b.name, r.user, min(r.ts), count(*), r.success ORDER BY count(*) DESC LIMIT 300""", {"hs": hs})["rows"]:
        edges.append({"from": a, "to": b, "label": u if c < 4 else f"{u} ×{c}", "color": "#9aa0a6" if ok else "#d93025", "dashes": not ok, "title": f"t={t}"})
    for h, ip, by in query("""MATCH (a:Host)-[f:FLOW]->(e:ExternalIP) WHERE a.name IN $hs
WITH a, e, sum(f.bytes) AS b WHERE b > 50000000 RETURN a.name, e.addr, b""", {"hs": hs})["rows"]:
        nodes[ip] = {"id": ip, "label": ip, "group": "ext"}
        edges.append({"from": h, "to": ip, "label": f"{round(by / 1e6)} МБ", "color": "#a142f4", "width": 3})
    return {"nodes": list(nodes.values()), "edges": edges}

def summary():
    c = query("MATCH (n) RETURN labels(n)[0] AS l, count(*) AS c ORDER BY c DESC")["rows"]
    r = query("MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS c ORDER BY c DESC")["rows"]
    return {"nodes": c, "rels": r}

def public_rules():
    return [{k: r[k] for k in ("id", "title", "mitre", "sev", "tactic", "desc", "q", "params") if k in r} for r in RULES]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, obj, code=200, ctype="application/json"):
        b = obj.encode() if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code); self.send_header("Content-Type", ctype + "; charset=utf-8"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def handle_req(self, body=None):
        u = urlparse(self.path); qs = {k: v[0] for k, v in parse_qs(u.query).items()}
        try:
            if u.path == "/phone.js":
                return self.send((FilePath(__file__).parent/"research"/"phone.js").read_text(),ctype="text/javascript")
            if u.path in ("/api/phone","/api/demo"):
                port = self.server.server_port
                if (self.command != "POST" or self.headers.get("X-Graph-SOC") != "local"
                        or self.headers.get("Host") not in (f"localhost:{port}",f"127.0.0.1:{port}")
                        or self.headers.get("Origin") != "http://"+self.headers["Host"]):
                    return self.send({},403)
                from research.mobile import control
                info = json.loads(body)
                if u.path == "/api/demo":
                    from research.simulation import demo
                    def participants():
                        with drv.session() as session:
                            hosts = session.run("MATCH (h:Host) RETURN DISTINCT h.name AS name").value()
                            users = session.run("MATCH (u:User) RETURN DISTINCT u.name AS name").value()
                            return hosts,users
                    return self.send(demo.command(info["action"],participants,info.get("limits")))
                def shared():
                    return dict(snapshot=dict(soc.snapshot(drv),tools=TOOL_NAMES),
                                centrality=soc.centrality(drv),rules=public_rules())
                return self.send(control(info["action"],info,shared))
            if u.path == "/":
                return self.send(FilePath(__file__).with_name("soc.html").read_text(encoding="utf-8"), ctype="text/html")
            if u.path == "/classic": return self.send(PAGE, ctype="text/html")
            research = FilePath(__file__).with_name("research")
            if u.path == "/results.js":
                from research.protocols import results_script
                return self.send(results_script(), ctype="text/javascript")
            if u.path in ("/lab.js", "/demo.js"):
                return self.send((research / u.path[1:]).read_text(), ctype="text/javascript")
            if u.path in ("/api/compact", "/api/indexed", "/api/measurements"):
                return self.send((research / (u.path[5:]+".json")).read_text())
            if u.path == "/api/pdf" and body:
                from research.report import render
                pdf = render(json.loads(body))
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", str(len(pdf)))
                self.end_headers()
                return self.wfile.write(pdf)
            if u.path == "/api/snapshot": return self.send(dict(soc.snapshot(drv), tools=TOOL_NAMES))
            if u.path == "/api/centrality": return self.send(soc.centrality(drv))
            if u.path == "/api/summary": return self.send(summary())
            if u.path == "/api/rules": return self.send(public_rules())
            if u.path == "/api/run":
                p = {k: int(v) for k, v in qs.items() if k in ("t0", "t1")}; return self.send(run_rule(qs["id"], p))
            if u.path == "/api/risk": return self.send(risk())
            if u.path == "/api/gds": return self.send(gds())
            if u.path == "/api/graph": return self.send(graph(qs.get("hosts", "").split(","), int(qs.get("hops", 0))))
            if u.path == "/api/cypher": return self.send(query(json.loads(body)["q"], read_only=True))
            self.send({"error": "not found"}, 404)
        except Exception as e: self.send({"error": str(e)[:600]}, 500)
    def do_GET(self): self.handle_req()
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0)); self.handle_req(self.rfile.read(n))

PAGE = r"""<!DOCTYPE html><html lang="uk"><head><meta charset="utf-8"><title>Графовий SOC • Neo4j</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<style>
:root{--bg:#0f1115;--card:#181b22;--bd:#2a2f3a;--fg:#e6e8ec;--mut:#8b93a1;--acc:#4f9dff;--red:#ff5c5c;--org:#ffa94d;--grn:#51cf66}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px system-ui,sans-serif}
header{display:flex;gap:14px;align-items:center;padding:10px 16px;border-bottom:1px solid var(--bd);flex-wrap:wrap}
h1{font-size:17px;margin:0}#stat{color:var(--mut);font-size:12px;flex:1}
nav{display:flex;gap:6px;padding:8px 16px;flex-wrap:wrap}nav button{background:var(--card);color:var(--fg);border:1px solid var(--bd);padding:6px 12px;border-radius:7px;cursor:pointer}
nav button.on{background:var(--acc);border-color:var(--acc);color:#fff}
main{display:grid;grid-template-columns:1fr 1fr;gap:12px;padding:0 16px 20px}@media(max-width:900px){main{grid-template-columns:1fr}}
.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:12px;min-width:0}
.card h3{margin:0 0 8px;font-size:14px}
table{border-collapse:collapse;width:100%;font-size:12.5px}th,td{padding:5px 7px;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top}
th{color:var(--mut);font-weight:600}tr.row{cursor:pointer}tr.row:hover{background:#222733}
pre{background:#0b0d11;padding:8px;border-radius:7px;overflow:auto;font-size:11.5px;max-height:220px;margin:6px 0}
.rule{border:1px solid var(--bd);border-radius:9px;padding:9px;margin-bottom:8px}
.rule b{font-size:13.5px}.tag{font-size:11px;background:#262b36;padding:2px 6px;border-radius:5px;color:var(--mut);margin-left:4px}
button.run{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:4px 10px;cursor:pointer;margin-top:6px}
.sev{display:inline-block;height:8px;border-radius:4px;background:linear-gradient(90deg,var(--org),var(--red))}
#net{height:520px;border:1px solid var(--bd);border-radius:8px;background:#0b0d11}
textarea{width:100%;height:110px;background:#0b0d11;color:var(--fg);border:1px solid var(--bd);border-radius:7px;padding:8px;font:12.5px ui-monospace,monospace}
.err{color:var(--red)}.ok{color:var(--grn)}.mut{color:var(--mut)}.full{grid-column:1/-1}
input{background:#0b0d11;color:var(--fg);border:1px solid var(--bd);border-radius:6px;padding:4px 7px;width:90px}
</style></head><body>
<header><a href="/" style="color:#69dcce">← SOC</a><h1>🕸️ Графовий SOC на Neo4j</h1><div id="stat">завантаження…</div></header>
<nav id="nav"></nav><main id="main"></main>
<script>
const $=s=>document.querySelector(s);const J=u=>fetch(u).then(r=>r.json());
const esc=s=>String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;');
let RULES=[],net=null,view='detect';
const tabs=[['detect','Виявлення'],['risk','Ризик хостів'],['gds','Алгоритми (GDS)'],['graph','Граф'],['console','Консоль Cypher']];
$('#nav').innerHTML=tabs.map(t=>`<button data-v="${t[0]}">${t[1]}</button>`).join('');
$('#nav').onclick=e=>{if(e.target.dataset.v){view=e.target.dataset.v;draw()}};
function cell(v){if(Array.isArray(v))return esc(v.join(' → '));if(v&&v._t)return esc(JSON.stringify(v.props||v));return esc(v)}
function tbl(cols,rows,cls){return '<table><tr>'+cols.map(c=>`<th>${esc(c)}</th>`).join('')+'</tr>'+rows.map((r,i)=>`<tr class="${cls||''}" data-i="${i}">`+r.map(v=>`<td>${cell(v)}</td>`).join('')+'</tr>').join('')+'</table>'}
function showGraph(hosts,hops){view='graph';draw(hosts,hops)}
async function draw(hosts,hops){
 document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.v==view));
 const m=$('#main');
 if(view=='detect'){
  m.innerHTML='<div class="card" id="rl"></div><div class="card" id="out"><h3>Результат</h3><p class="mut">Оберіть правило ліворуч і натисніть «Запустити».</p></div>';
  $('#rl').innerHTML='<h3>Правила (Cypher, MITRE ATT&CK)</h3>'+RULES.map(r=>`<div class="rule"><b>${esc(r.title)}</b><span class="tag">${r.mitre}</span><span class="tag">${esc(r.tactic)}</span><div class="mut" style="margin:4px 0">${esc(r.desc)}</div>
   ${r.params?`<span class="mut">вікно ts: <input id="t0_${r.id}" value="0"> – <input id="t1_${r.id}" value="86400"></span><br>`:''}
   <details><summary class="mut">Cypher</summary><pre>${esc(r.q)}</pre></details><button class="run" data-id="${r.id}">▶ Запустити</button></div>`).join('');
  $('#rl').onclick=async e=>{const id=e.target.dataset.id;if(!id)return;const r=RULES.find(x=>x.id==id);
   let u='/api/run?id='+id;if(r.params)u+='&t0='+$('#t0_'+id).value+'&t1='+$('#t1_'+id).value;
   $('#out').innerHTML='<h3>'+esc(r.title)+'</h3><p class="mut">виконується…</p>';
   const d=await J(u);if(d.error){$('#out').innerHTML=`<h3>${esc(r.title)}</h3><p class="err">${esc(d.error)}</p>`;return}
   const hi=d.columns.indexOf('hosts');const cols=d.columns.filter((c,i)=>i!=hi);
   const rows=d.rows.map(x=>x.filter((c,i)=>i!=hi));
   $('#out').innerHTML=`<h3>${esc(r.title)}: ${d.rows.length} знахідок <span class="mut">(${d.ms} мс)</span></h3>`+(d.rows.length?tbl(cols,rows,'row')+'<p class="mut">Клік по рядку показує підграф.</p>':'<p class="ok">Нічого не знайдено.</p>');
   $('#out').onclick=ev=>{const tr=ev.target.closest('tr.row');if(tr)showGraph(d.rows[tr.dataset.i][hi])}}
 }
 if(view=='risk'){m.innerHTML='<div class="card full"><h3>Оцінка ризику хостів</h3><p class="mut">Запускаються всі правила; бал = сума ваг спрацювань + бонус критичності ролі (макс. 100).</p><div id="rk">обчислення… (до хвилини)</div></div>';
  const d=await J('/api/risk');$('#rk').innerHTML=(d.errors&&d.errors.length?`<p class="err">${esc(d.errors.join('; '))}</p>`:'')+
  '<table><tr><th>Хост</th><th>Роль</th><th>Ризик</th><th></th><th>Спрацювання</th></tr>'+d.hosts.map(h=>`<tr class="row" data-h="${h.host}"><td><b>${h.host}</b></td><td>${h.role||''}</td><td>${h.score}</td><td><span class="sev" style="width:${h.score*1.5}px"></span></td><td>${esc(h.alerts.join('; '))}</td></tr>`).join('')+'</table>';
  $('#rk').onclick=e=>{const tr=e.target.closest('tr.row');if(tr)showGraph([tr.dataset.h],1)}}
 if(view=='gds'){m.innerHTML='<div class="card full"><h3>Графові алгоритми Neo4j GDS</h3><div id="g">виконується…</div></div>';
  const d=await J('/api/gds');if(d.error){$('#g').innerHTML='<p class="err">'+esc(d.error)+'</p>';return}
  $('#g').innerHTML=`<p class="mut">Louvain: ${d.communities} спільнот; WCC: ${d.components} компонент зв'язності. Топ-30 за betweenness (клік – сусідство хоста).</p>`+
  '<table><tr><th>Хост</th><th>Роль</th><th>Betweenness</th><th>PageRank</th><th>Степінь</th><th>Спільнота</th></tr>'+d.rows.map(r=>`<tr class="row" data-h="${r.host}"><td><b>${r.host}</b></td><td>${r.role||''}</td><td>${r.betweenness}</td><td>${r.pagerank}</td><td>${r.degree}</td><td>${r.community}</td></tr>`).join('')+'</table>';
  $('#g').onclick=e=>{const tr=e.target.closest('tr.row');if(tr)showGraph([tr.dataset.h],1)}}
 if(view=='graph'){m.innerHTML='<div class="card full"><h3>Граф <span class="mut" id="gi"></span></h3><div style="margin-bottom:8px"><input id="gh" style="width:300px" placeholder="хости через кому: c20,c21,c22,c23,c0"> <button class="run" id="gb">Показати</button> <button class="run" id="gb2">Сусідство 1 хоста</button></div><div id="net"></div></div>';
  const go=async(h,hp)=>{const d=await J('/api/graph?hosts='+encodeURIComponent(h.join(','))+'&hops='+(hp||0));if(d.error){$('#gi').textContent=d.error;return}
   $('#gi').textContent=d.nodes.length+' вузлів, '+d.edges.length+' ребер';const col={dc:'#4f9dff',server:'#ffa94d',workstation:'#8b93a1',ext:'#c084fc'};
   const nodes=new vis.DataSet(d.nodes.map(n=>({...n,color:col[n.group]||'#8b93a1',font:{color:'#fff'},shape:n.group=='ext'?'diamond':'dot',size:n.group=='dc'?24:16})));
   net=new vis.Network($('#net'),{nodes,edges:new vis.DataSet(d.edges.map(e=>({...e,arrows:'to',font:{color:'#cbd2dc',size:10,strokeWidth:0}})))},{physics:{stabilization:true,barnesHut:{springLength:110}},interaction:{hover:true}})};
  $('#gb').onclick=()=>go($('#gh').value.split(',').map(s=>s.trim()));$('#gb2').onclick=()=>go([$('#gh').value.trim()],1);
  if(hosts){$('#gh').value=hosts.join(',');go(hosts,hops)}}
 if(view=='console'){m.innerHTML='<div class="card full"><h3>Консоль Cypher (лише читання)</h3><textarea id="cq">MATCH (h:Host)-[r:REMOTE_AUTH]->(b:Host) RETURN h.name, b.name, r.user, r.ts LIMIT 25</textarea><br><button class="run" id="cb">▶ Виконати</button><div id="co"></div></div>';
  $('#cb').onclick=async()=>{$('#co').innerHTML='<p class="mut">виконується…</p>';const d=await fetch('/api/cypher',{method:'POST',body:JSON.stringify({q:$('#cq').value})}).then(r=>r.json());
   $('#co').innerHTML=d.error?'<p class="err">'+esc(d.error)+'</p>':`<p class="mut">${d.rows.length} рядків, ${d.ms} мс</p>`+tbl(d.columns,d.rows)}}
}
(async()=>{const s=await J('/api/summary');if(s.error){$('#stat').innerHTML='<span class="err">Немає зв\'язку з Neo4j: '+esc(s.error)+'</span>';return}
 $('#stat').textContent=s.nodes.map(x=>x[0]+' '+x[1]).join(' • ')+'  |  '+s.rels.map(x=>x[0]+' '+x[1]).join(' • ');
 RULES=await J('/api/rules');draw()})();
</script></body></html>"""

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    print(f"Панель: http://localhost:{port}   (Neo4j: {URI})")
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
