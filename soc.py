"""Read-only investigations for the course graph."""
from collections import defaultdict, Counter, deque
from time import perf_counter

AUTH = """MATCH (a:Host)-[r:REMOTE_AUTH]->(b:Host)
RETURN r.ts, a.name, b.name, r.user, r.success, r.auth_type ORDER BY r.ts"""
FLOW = """MATCH (h:Host)-[f:FLOW]->(e:ExternalIP)
RETURN f.ts, h.name, e.addr, f.bytes ORDER BY f.ts"""
PROC = """MATCH (u:User)-[s:STARTED]->(p:Process)-[:ON]->(h:Host)
RETURN s.ts, h.name, u.name, p.name ORDER BY s.ts"""


def snapshot(driver):
    start = perf_counter()
    def read(tx):
        roles = dict(tuple(r) for r in tx.run("MATCH (h:Host) RETURN h.name,h.role"))
        if not roles:
            raise ValueError("Немає хостів. Завантажте дані через load_full.py.")
        auth, flows, procs = [[tuple(r) for r in tx.run(q)] for q in (AUTH, FLOW, PROC)]
        return roles, auth, flows, procs
    with driver.session() as session:
        roles, auth, flows, procs = session.execute_read(read)
    return dict(roles=roles, auth=auth, flows=flows, procs=procs,
                ms=round((perf_counter()-start)*1000), queries=[AUTH,FLOW,PROC])


def centrality(driver):
    # Brandes on the directed, unweighted projection of CONNECTS.
    adj = defaultdict(set)
    with driver.session() as s:
        for a,b in s.run("MATCH (a:Host)-[:CONNECTS]->(b:Host) RETURN a.name,b.name"):
            adj[a].add(b)
            adj[b]
    scores = dict.fromkeys(adj, 0.)
    for src in adj:
        order, prev = [], defaultdict(list)
        paths, dist, queue = Counter({src:1}), {src:0}, deque([src])
        while queue:
            v = queue.popleft()
            order.append(v)
            for w in adj[v]:
                if w not in dist:
                    queue.append(w)
                    dist[w] = dist[v]+1
                if dist[w] == dist[v]+1:
                    paths[w] += paths[v]
                    prev[w].append(v)
        dep = Counter()
        for w in reversed(order):
            for v in prev[w]:
                dep[v] += paths[v]/paths[w]*(1+dep[w])
            if w != src:
                scores[w] += dep[w]
    return sorted([[v,round(scores[v],2),len(adj[v])] for v in adj],key=lambda x:-x[1])
