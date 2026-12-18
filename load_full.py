#!/usr/bin/env python3
"""Повне наповнення Neo4j: 8 типів атак, схема, завантаження, перевірка. Далі: python3 app.py
Запуск:  python3 neo4j_load.py [кількість_подій] [--reset]
Потрібно: pip3 install neo4j ;  Neo4j на bolt://localhost:7687 (логін neo4j, пароль password123)."""
import sys, random, itertools, time, os
from neo4j import GraphDatabase

URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
AUTH = (os.getenv("NEO4J_USER", "neo4j"), os.getenv("NEO4J_PASSWORD", "password123"))
args = [a for a in sys.argv[1:] if not a.startswith("--")]
N = int(args[0]) if args else 60_000
RESET = "--reset" in sys.argv
BATCH, DOM = 5_000, "dom1"

# ---------------------------------------------------------------- генератор
def gen(N, seed=42):
    rnd = random.Random(seed)
    H = max(100, N // 1000); U = 200
    pop = list(itertools.accumulate(1 / (i + 1) ** 0.8 for i in range(H)))
    home = [rnd.sample(range(6, H), 3) for _ in range(U)]
    targ = [rnd.choices(range(H), cum_weights=pop, k=30) for _ in range(U)]
    ev = []  # (ts, user, src, dst, ok, auth_type, logon_type)
    for _ in range(N):
        u = rnd.randrange(U)
        if rnd.random() < 0.3: s = rnd.randrange(H); d = rnd.choices(range(H), cum_weights=pop)[0]
        else: s = rnd.choice(home[u]); d = rnd.choice(targ[u])
        if s != d:
            ev.append((rnd.randrange(86400), f"u{u}", f"c{s}", f"c{d}", rnd.random() > 0.02,
                       rnd.choice(["Kerberos", "NTLM"]), rnd.choice(["Network", "Interactive"])))
    # --- атака 1: brute-force u7: c10 -> c5 (30 невдач + успіх)
    for k in range(30): ev.append((40000 + k * 3, "u7", "c10", "c5", False, "NTLM", "Network"))
    ev.append((40100, "u7", "c10", "c5", True, "NTLM", "Network"))
    # --- атака 2: lateral movement (3 ланцюжки до сервера / контролера домену)
    for u, ch, t in (("u9", ["c20", "c21", "c22", "c23", "c0"], 50000),
                     ("u12", ["c30", "c31", "c32", "c33", "c2"], 20000),
                     ("u15", ["c40", "c41", "c42", "c0"], 70000)):
        for i in range(len(ch) - 1):
            ev.append((t + i * 120, u, ch[i], ch[i + 1], True, "Kerberos", "Network"))
    # --- атака 4: password spraying: c50 -> c3, 16 різних користувачів по 1 невдачі
    for k in range(16): ev.append((30000 + k * 10, f"u{100 + k}", "c50", "c3", False, "NTLM", "Network"))
    # --- атака 5: fan-out / pass-the-hash: svc_backup з c60 на 12 хостів за 5 хвилин
    for k in range(12): ev.append((45000 + k * 25, "svc_backup", "c60", f"c{61 + k}", True, "NTLM", "Network"))
    ev.sort()
    ext = [f"x{i}" for i in range(40)]
    epop = list(itertools.accumulate(1 / (i + 1) for i in range(len(ext))))
    fl = [(rnd.randrange(86400), f"c{rnd.randrange(H)}", rnd.choices(ext, cum_weights=epop)[0],
           int(rnd.lognormvariate(15.5, 1.0))) for _ in range(int(N * 0.15))]
    for k in range(6): fl.append((60000 + k * 60, "c23", "203.0.113.9", 1_000_000_000))      # витік 1
    for k in range(5): fl.append((61000 + k * 60, "c33", "198.51.100.77", 800_000_000))     # витік 2
    for k in range(40): fl.append((10000 + k * 300 + rnd.randint(-2, 2), "c41", "198.51.100.200", 4000))  # beaconing (C2)
    procs = ["chrome.exe", "outlook.exe", "code.exe", "svchost.exe", "python.exe", "teams.exe"]
    pr = [(rnd.randrange(86400), f"u{rnd.randrange(U)}", f"c{rnd.randrange(H)}", rnd.choice(procs)) for _ in range(N // 10)]
    pr += [(50030, "u9", "c21", "mimikatz.exe"), (50150, "u9", "c22", "psexec.exe"), (50300, "u9", "c23", "rclone.exe"),
           (20030, "u12", "c31", "mimikatz.exe"), (70030, "u15", "c41", "mimikatz.exe")]
    users = sorted({e[1] for e in ev} | {p[1] for p in pr}); hosts = [f"c{i}" for i in range(H)]
    ips = sorted({f[2] for f in fl})
    return ev, fl, pr, users, hosts, ips

# ---------------------------------------------------------------- Cypher
SCHEMA = [
 "CREATE CONSTRAINT user_key IF NOT EXISTS FOR (u:User) REQUIRE (u.name, u.domain) IS UNIQUE",
 "CREATE CONSTRAINT host_key IF NOT EXISTS FOR (h:Host) REQUIRE h.name IS UNIQUE",
 "CREATE CONSTRAINT ip_key IF NOT EXISTS FOR (e:ExternalIP) REQUIRE e.addr IS UNIQUE",
 "CREATE INDEX auth_ts IF NOT EXISTS FOR ()-[r:REMOTE_AUTH]-() ON (r.ts)",
 "CREATE INDEX flow_ts IF NOT EXISTS FOR ()-[r:FLOW]-() ON (r.ts)",
 "CREATE INDEX logon_ts IF NOT EXISTS FOR ()-[r:LOGON]-() ON (r.ts)"]
Q_HOSTS = "UNWIND $xs AS n MERGE (h:Host {name:n}) SET h.role = CASE WHEN n='c0' THEN 'dc' WHEN n IN ['c1','c2','c3','c4','c5'] THEN 'server' ELSE 'workstation' END"
Q_USERS = "UNWIND $xs AS n MERGE (:User {name:n, domain:$dom})"
Q_IPS = "UNWIND $xs AS n MERGE (:ExternalIP {addr:n})"
Q_AUTH = """UNWIND $rows AS r
MATCH (u:User {name:r.user, domain:$dom}), (s:Host {name:r.src}), (d:Host {name:r.dst})
CREATE (u)-[:LOGON {ts:r.ts, success:r.ok, logon_type:r.lt, auth_type:r.at, src:r.src}]->(d)
FOREACH (_ IN CASE WHEN r.src <> r.dst THEN [1] ELSE [] END |
  CREATE (s)-[:REMOTE_AUTH {ts:r.ts, user:r.user, success:r.ok, auth_type:r.at}]->(d))"""
Q_FLOW = """UNWIND $rows AS r
MATCH (h:Host {name:r.host}), (e:ExternalIP {addr:r.ext})
CREATE (h)-[:FLOW {ts:r.ts, bytes:r.bytes, dport:443, proto:'TCP'}]->(e)"""
Q_PROC = """UNWIND $rows AS r
MATCH (u:User {name:r.user, domain:$dom}), (h:Host {name:r.host})
CREATE (p:Process {name:r.proc, host:r.host})
CREATE (u)-[:STARTED {ts:r.ts}]->(p)
CREATE (p)-[:ON]->(h)"""
Q_CONN = """MATCH (a:Host)-[r:REMOTE_AUTH {success:true}]->(b:Host)
WITH a, b, count(r) AS cnt
CREATE (a)-[:CONNECTS {cnt:cnt, weight:1.0/cnt}]->(b)"""

def run(sess, q, **p): return sess.run(q, **p).consume()
def batches(xs, n):
    for i in range(0, len(xs), n): yield xs[i:i + n]

def main():
    t0 = time.time()
    ev, fl, pr, users, hosts, ips = gen(N)
    print(f"Згенеровано: {len(ev)} автентифікацій, {len(fl)} потоків, {len(pr)} процесів, {len(hosts)} хостів, {len(users)} користувачів")
    drv = GraphDatabase.driver(URI, auth=AUTH); drv.verify_connectivity()
    with drv.session() as s:
        if "--empty-only" in sys.argv and (RESET or s.run("MATCH (n) RETURN 1 LIMIT 1").single()):
            raise SystemExit("Імпорт скасовано. Потрібна порожня база без --reset.")
        if RESET:
            print("Очищення бази..."); s.run("MATCH (n) CALL { WITH n DETACH DELETE n } IN TRANSACTIONS OF 10000 ROWS").consume()
        for q in SCHEMA: run(s, q)
        run(s, Q_HOSTS, xs=hosts); run(s, Q_USERS, xs=users, dom=DOM); run(s, Q_IPS, xs=ips)
        rows = [dict(ts=t, user=u, src=a, dst=b, ok=ok, at=at, lt=lt) for t, u, a, b, ok, at, lt in ev]
        for i, b in enumerate(batches(rows, BATCH)):
            run(s, Q_AUTH, rows=b, dom=DOM); print(f"  автентифікації: {min((i + 1) * BATCH, len(rows))}/{len(rows)}", end="\r")
        print()
        for b in batches([dict(ts=t, host=h, ext=x, bytes=by) for t, h, x, by in fl], BATCH): run(s, Q_FLOW, rows=b)
        for b in batches([dict(ts=t, user=u, host=h, proc=p) for t, u, h, p in pr], BATCH): run(s, Q_PROC, rows=b, dom=DOM)
        run(s, Q_CONN)
        print(f"Завантажено за {time.time() - t0:.0f} с. Перевірка:")
        for r in s.run("MATCH (n) RETURN labels(n)[0] AS label, count(*) AS cnt ORDER BY cnt DESC"): print("  вузли", r["label"], r["cnt"])
        for r in s.run("MATCH ()-[r]->() RETURN type(r) AS t, count(*) AS cnt ORDER BY cnt DESC"): print("  ребра", r["t"], r["cnt"])
        print("\nGDS: ", end="")
        try:
            s.run("RETURN gds.version() AS version").single(); print("плагін встановлено")
        except Exception: print("плагін НЕ знайдено (алгоритми на вкладці «Алгоритми» будуть недоступні)")
    drv.close(); print("\nГотово. Запустіть панель:  python3 app.py   і відкрийте http://localhost:8000")

if __name__ == "__main__": main()
