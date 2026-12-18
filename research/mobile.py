"""Temporary LAN viewer for the synthetic course dataset only."""
from research.simulation import demo, SCENES
import ipaddress
import json
import secrets
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

root = Path(__file__).resolve().parents[1]
lock = threading.Lock()
active = None
duration = 1800


def address():
    for interface in ('en0', 'en1', 'en2', 'en3', 'en4', 'en5'):
        result = subprocess.run(['/usr/sbin/ipconfig','getifaddr',interface],
                                capture_output=True, text=True, timeout=2)
        if result.returncode == 0 and result.stdout.strip():
            ip = ipaddress.IPv4Address(result.stdout.strip())
            if any(ip in ipaddress.ip_network(n) for n in
                   ('192.168.0.0/16','10.0.0.0/8','172.16.0.0/12')):
                return str(ip)
    raise ValueError('Підключіть Mac до локальної мережі Wi-Fi або точки доступу.')


def qr_path(url):
    sys.path.insert(0,str(root/'.runtime'))
    try:
        from reportlab.graphics.barcode.qr import QrCodeWidget
    finally:
        sys.path.pop(0)
    qr = QrCodeWidget(url).qr
    qr.make()
    n = qr.getModuleCount()
    return dict(size=n+8, path=''.join(f'M{x+4} {y+4}h1v1h-1z'
                for x in range(n) for y in range(n) if qr.isDark(y,x)))


class Viewer(BaseHTTPRequestHandler):
    def log_message(self,*args): pass

    def do_POST(self):
        s = self.server
        if (time.monotonic() >= s.deadline or self.path != s.prefix+'api/demo'
                or self.headers.get('Origin') != 'http://%s:%s' % s.server_address
                or self.headers.get('X-Graph-SOC') != 'demo'):
            return self.send_error(403)
        action = self.headers.get('X-Scene','')
        if action not in (*SCENES,'pause','resume','reset','state'):
            return self.send_error(400)
        state = demo.command(action,lambda:s.people,s.view.get('limits'))
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Cache-Control','no-store')
        self.end_headers()
        self.wfile.write(json.dumps(state).encode())

    def do_GET(self):
        s = self.server
        if time.monotonic() >= s.deadline or not self.path.startswith(s.prefix):
            return self.send_error(404)
        key = self.path[len(s.prefix):]
        if key == 'state':
            data = json.dumps(s.view).encode()
        elif key in s.files:
            data = s.files[key]
        else:
            return self.send_error(404)
        mime = 'text/html' if not key else 'text/javascript' if key.endswith('.js') else 'application/json'
        self.send_response(200)
        self.send_header('Content-Type',mime+'; charset=utf-8')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Content-Type-Options','nosniff')
        self.end_headers()
        self.wfile.write(data)


def close(s):
    global active
    active = None
    s.deadline = 0
    s.timer.cancel()
    s.shutdown()
    s.server_close()


def expire(s):
    with lock:
        if active is s:
            close(s)


def control(action, view, snapshot):
    global active
    with lock:
        if action == 'stop' and active:
            close(active)
        if action == 'start' and not active:
            ip = address()
            files = {'':(root/'soc.html').read_bytes()}
            from research.protocols import results_script
            files['results.js'] = results_script().encode()
            for name in ('lab.js','phone.js','demo.js'):
                files[name] = (root/'research'/name).read_bytes()
            for name in ('compact','indexed','measurements'):
                path = root/'research'/(name+'.json')
                if path.is_file():
                    files['api/'+name] = path.read_bytes()
            payload = snapshot()
            snap = payload['snapshot']
            people = (list(snap['roles']),sorted({r[3] for r in snap['auth'] if r[3]}))
            for key,value in payload.items():
                files['api/'+key] = json.dumps(value,ensure_ascii=False).encode()
            s = ThreadingHTTPServer((ip,0),Viewer)
            s.prefix = '/'+secrets.token_urlsafe(24)+'/'
            s.url = f'http://{ip}:{s.server_port}{s.prefix}'
            try:
                s.qr = qr_path(s.url)
            except Exception:
                s.server_close()
                raise
            s.people = people
            s.files = files
            s.view = {}
            s.deadline = time.monotonic()+duration
            s.timer = threading.Timer(duration,expire,args=(s,))
            s.timer.daemon = True
            threading.Thread(target=s.serve_forever,daemon=True).start()
            active = s
            s.timer.start()
        if not active:
            return {}
        if action in ('start','sync'):
            active.view = {k:view[k] for k in ('tab','chosen','limits') if k in view}
        remaining = int(active.deadline-time.monotonic())
        if action == 'sync':
            return {'remaining':remaining}
        return dict(url=active.url,remaining=remaining,**active.qr)
