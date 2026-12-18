"""python3 -m pip install neo4j 'psycopg[binary]' ; python3 research/benchmark.py"""
import json, random, time, secrets, statistics, subprocess, pathlib, contextlib
import neo4j, psycopg, sys
hinted = '--indexed' in sys.argv
compact = '--compact' in sys.argv

def docker(*args):
    return subprocess.check_output(['docker',*args],text=True).strip()

def run():
    with contextlib.ExitStack() as stack:
        password=secrets.token_hex(14)
        def server(image,port,*env):
            cid=docker('run','--rm','-d','--cpus=2','--memory=1g','-p',f'127.0.0.1::{port}',*env,image)
            stack.callback(docker,'stop',cid)
            return int(docker('port',cid,str(port)).split(':')[-1])
        np=server('neo4j:5-community',7687,'-e','NEO4J_AUTH=neo4j/'+password,
                  '-e','NEO4J_server_memory_heap_max__size=384m','-e','NEO4J_server_memory_pagecache_size=192m')
        pp=server('postgres:16',5432,'-e','POSTGRES_PASSWORD='+password)
        d=stack.enter_context(neo4j.GraphDatabase.driver(f'bolt://127.0.0.1:{np}',auth=('neo4j',password)))
        for i in range(120):
            try:
                d.verify_connectivity()
                pg=stack.enter_context(psycopg.connect(host='127.0.0.1',user='postgres',password=password,port=pp,autocommit=True))
                break
            except Exception:
                if i==119:raise
                time.sleep(1)
        s=stack.enter_context(d.session())
        data=dict(seed=42,neo4j=s.run('CALL dbms.components() YIELD versions RETURN versions[0]').single()[0],
                  postgres=pg.execute('show server_version').fetchone()[0],runs=[])
        print(data,flush=True)
        pg.execute('create table ev(src int,dst int,usr int,ts int,ok boolean)')
        pg.execute('create index on ev(usr,src,ts)')
        s.run('CREATE CONSTRAINT host IF NOT EXISTS FOR (h:H) REQUIRE h.i IS UNIQUE').consume()
        s.run('CREATE INDEX byuser FOR ()-[e:E]-() ON (e.usr)').consume()
        s.run('CALL db.awaitIndexes()').consume()
        s.run('UNWIND range(0,999) AS i CREATE (:H {i:i})').consume()
        rng=random.Random(42)
        def event(i):
            if i<4:return (i,i+1,0,i*120,True)
            a=rng.randrange(1000)
            return (a,(a+rng.randrange(1,1000))%1000,rng.randrange(500),rng.randrange(86400),rng.random()>.02)
        last=0
        for n in ((10000,50000,100000,1000000) if compact else (10000,50000,100000)):
            for start in range(last,n,5000):
                batch=[event(j) for j in range(start,start+5000)]
                with pg.cursor().copy("COPY ev FROM STDIN") as cp:
                    for row in batch:cp.write_row(row)
                s.run("""UNWIND $xs AS x MATCH (a:H {i:x[0]}),(b:H {i:x[1]})
                CREATE (a)-[:E {usr:x[2],ts:x[3],ok:x[4]}]->(b)""",xs=batch).consume()
                if (start+5000)%100000==0:print('loaded',start+5000,flush=True)
            last=n
            pg.execute('analyze ev')
            assert s.run('MATCH ()-[r:E]->() RETURN count(r)').single()[0]==pg.execute('select count(*) from ev').fetchone()[0]==n
            cy='MATCH (a:H)-[r1:E]->(b:H) WHERE r1.usr=0 AND r1.ok'
            if hinted:cy=cy.replace(" WHERE"," USING INDEX r1:E(usr) WHERE")
            if compact:
                cy="""MATCH (a:H)-[e:E]->(b:H) USING INDEX e:E(usr)
WHERE e.usr=0 AND e.ok
WITH collect({src:a.i,dst:b.i,t:e.ts}) AS edges
UNWIND edges AS r1"""
            sql='SELECT count(*) FROM ev r1' 
            cond=['r1.usr=0','r1.ok']
            tests=[('fails','MATCH ()-[r:E]->() WHERE NOT r.ok RETURN count(r)','SELECT count(*) FROM ev WHERE NOT ok')]
            for k in (2,3,4):
                src,dst='abcde'[k-1:k+1]
                if compact:
                    used='r1.src,'+','.join(f'r{j}.dst' for j in range(1,k))
                    cy+=f' UNWIND [x IN edges WHERE x.src=r{k-1}.dst AND r{k-1}.t < x.t <= r{k-1}.t+600 AND NOT x.dst IN [{used}]] AS r{k}'
                else:cy+=f' WITH * SKIP 0 MATCH ({src})-[r{k}:E]->({dst}) WHERE r{k}.usr=0 AND r{k}.ok AND r{k-1}.ts < r{k}.ts <= r{k-1}.ts+600 AND NOT {dst} IN ['+','.join('abcde'[:k])+']'
                sql+=f' JOIN ev r{k} ON r{k-1}.dst=r{k}.src'
                cond.extend([f'r{k}.usr=0',f'r{k}.ok',f'r{k}.ts>r{k-1}.ts',f'r{k}.ts<=r{k-1}.ts+600',f'r{k}.dst NOT IN (r1.src,'+','.join(f'r{j}.dst' for j in range(1,k))+')'])
                if hinted:cy=cy.replace(f'r{k}.usr=0',f'r{k}.usr=r1.usr')
                tests.append((str(k),cy+' RETURN count(*)',sql+' WHERE '+' AND '.join(cond)))
            for kind,c,q in tests:
                row=dict(n=n,kind=kind,cypher=c,sql=q,neo=[],pg=[])
                for i in range(9):
                    answers=[]
                    for name in (('neo','pg') if i%2==0 else ('pg','neo')):
                        t=time.perf_counter()
                        value=s.run(c).single()[0] if name=='neo' else pg.execute(q).fetchone()[0]
                        elapsed=round((time.perf_counter()-t)*1000,3)
                        if i>=2:row[name].append(elapsed)
                        answers.append(value)
                    assert answers[0]==answers[1],answers
                row.update(count=value,neo_ms=statistics.median(row['neo']),pg_ms=statistics.median(row['pg']))
                data['runs'].append(row)
                print(n,kind,value,row['neo_ms'],row['pg_ms'],flush=True)
            path=pathlib.Path(__file__).with_name('compact.json' if compact else 'indexed.json' if hinted else 'measurements.json')
            path.with_suffix('.tmp').write_text(json.dumps(data,indent=2))
            path.with_suffix('.tmp').replace(path)
if __name__=='__main__':run()
