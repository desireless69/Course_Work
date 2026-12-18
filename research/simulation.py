"""Transient log records for the classroom viewer. No network or database writes."""
import random
import threading
import time

SCENES = ('chain','bf','spray','fanout','path','pulse','normal')
DEFAULTS = dict(bf=10, spray=8, fanout=8, lm4=4, exfil=3, beacon=10)


def generate(kind, hosts, users):
    rng = random.SystemRandom()
    nodes = rng.sample(hosts, 11)
    people = rng.sample(users, 10)
    a,b = nodes[:2]
    u = people[0]
    ip = '203.0.113.' + str(rng.randint(1,254))
    t = rng.randrange(28800, 64800)
    rows = []

    def record(k,s,d,user=None,volume=None):
        nonlocal t
        t += 60 if kind == 'pulse' else rng.randint(4,19)
        row = dict(k=k,t=t,s=s,d=d)
        if user is not None:
            row['u'] = user
        if volume is not None:
            row['bytes'] = volume
        rows.append(row)

    if kind == 'chain':
        record('Вхід',a,b,u)
        record('Процес',b,'rclone.exe',u)
        for _ in range(3):
            record('Потік',b,ip,volume=rng.randint(550,950)*1000000)
    elif kind == 'path':
        for i in range(4):
            record('Вхід',nodes[i],nodes[i+1],u)
    elif kind == 'bf':
        for _ in range(12):
            record('Відмова',a,b,u)
        record('Вхід',a,b,u)
    elif kind == 'spray':
        for person in people:
            record('Відмова',a,b,person)
    elif kind == 'fanout':
        for host in nodes[1:]:
            record('Вхід',a,host,u)
    elif kind == 'pulse':
        for _ in range(12):
            record('Потік',a,ip,volume=rng.randint(3000,5000))
    elif kind == 'normal':
        record('Відмова',a,b,u)
        record('Вхід',a,b,u)
        record('Процес',b,'outlook.exe',u)
        record('Потік',b,ip,volume=250000)
    return rows


class Simulation:
    def __init__(self):
        self.lock = threading.Lock()
        self.seq = 0
        self.rows = []
        self.kind = ''
        self.limits = DEFAULTS.copy()
        self.paused = None
        self.start = 0
        self.interval = 1

    def command(self, action, source=None, limits=None):
        with self.lock:
            now = time.monotonic()
            if action in SCENES:
                if source is None:
                    raise ValueError('Немає навчального знімка.')
                hosts,users = source()
                if len(hosts)<11 or len(users)<10:
                    raise ValueError('Для демонстрації потрібно 11 хостів і 10 користувачів.')
                self.rows = generate(action,hosts,users)
                self.limits = {k:int((limits or {}).get(k,v)) for k,v in DEFAULTS.items()}
                self.kind = action
                self.interval = 1.8 if len(self.rows)<=5 else .85
                self.seq += 1
                self.start = time.monotonic()
                now = self.start
                self.paused = None
            elif action == 'pause' and self.paused is None:
                self.paused = now
            elif action == 'resume' and self.paused is not None:
                self.start += now-self.paused
                self.paused = None
            elif action == 'reset':
                self.rows = []
                self.kind = ''
                self.paused = None
            count = min(len(self.rows),1+int(((self.paused or now)-self.start)/self.interval))
            return dict(seq=self.seq,kind=self.kind,rows=self.rows[:count],total=len(self.rows),
                        paused=self.paused is not None,limits=self.limits)


demo = Simulation()
