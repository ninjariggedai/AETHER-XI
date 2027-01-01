#!/usr/bin/env python3
import json, os, re, subprocess, sys, threading, time, uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST='127.0.0.1'
PORT=int(os.environ.get('AETHER_WEB_PORT','8787'))
ROOT=Path(__file__).resolve().parent
UI=ROOT/'aether_xi_web_preview.html'

def start_node():
    if len(sys.argv) < 2:
        print('usage: aether_control.py /path/to/aether_xi <listen-port> [peer-host peer-port]...', file=sys.stderr)
        raise SystemExit(2)
    cmd=sys.argv[1:]
    p=subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, bufsize=1)
    return p

node=start_node()
lock=threading.Condition()
command_lock=threading.Lock()
output=[]

def reader():
    for line in node.stdout:
        with lock:
            output.append(line.rstrip('\n'))
            if len(output)>1000: del output[:-1000]
            lock.notify_all()
threading.Thread(target=reader,daemon=True).start()

def send(cmd, wait=3.0):
    # A native sentinel closes each synchronous CLI response. This avoids
    # timing-based output windows and prevents concurrent HTTP requests from
    # claiming one another's output.
    with command_lock:
        token=uuid.uuid4().hex
        marker='__AETHER_BRIDGE_END__'+token
        with lock:
            before=len(output)
            if node.poll() is not None: return ['node process is not running']
            node.stdin.write(cmd.strip()+'\\n')
            node.stdin.write('__bridge_end '+token+'\\n')
            node.stdin.flush()
            deadline=time.monotonic()+wait
            while True:
                for index in range(before,len(output)):
                    if output[index] == marker:
                        return output[before:index]
                remaining=deadline-time.monotonic()
                if remaining <= 0:
                    return ['error: native command response timed out']
                lock.wait(remaining)

def stats():
    lines=send('stats',0.12)
    text='\n'.join(lines)
    m=re.search(r'uptime=(\d+)s',text); uptime=int(m.group(1)) if m else 0
    m=re.search(r'peers=(\d+) routes=(\d+) objects=(\d+) agents=(\d+)',text)
    peers, routes, objects, agents=map(int,m.groups()) if m else (0,0,0,0)
    m=re.search(r'rx=(\d+) tx=(\d+) fwd=(\d+) drop=(\d+)',text)
    rx,tx,fwd,drop=map(int,m.groups()) if m else (0,0,0,0)
    m=re.search(r'bytes-rx=(\d+) bytes-tx=(\d+)',text)
    brx,btx=map(int,m.groups()) if m else (0,0)
    return dict(uptime=uptime,peers=peers,routes=routes,objects=objects,agents=agents,rx=rx,tx=tx,forwarded=fwd,dropped=drop,bytes_rx=brx,bytes_tx=btx,online=node.poll() is None)

def peer_list():
    lines=send('peers',0.15); out=[]
    for line in lines:
        m=re.match(r'\d+\s+(\S+)\s+rtt=(\d+)\s+pred=(\d+)\s+state=(\d+)\s+(.*)',line)
        if m: out.append(dict(id=m.group(1),rtt=int(m.group(2)),predicted_rtt=int(m.group(3)),state=int(m.group(4)),address=m.group(5)))
    return out

def route_list():
    lines=send('routes',0.15); out=[]
    for line in lines:
        m=re.match(r'(\S+) via (\S+) cost=(\d+) lat=(\d+) pred=(\d+) trust=(\d+)',line)
        if m: out.append(dict(destination=m.group(1),via=m.group(2),cost=int(m.group(3)),latency=int(m.group(4)),predicted=int(m.group(5)),trust=int(m.group(6))))
    return out

ALLOWED={'peers','routes','dht','objects','agents','id','stats','help','quit','exit'}
def command(c):
    # One HTTP request must map to exactly one CLI line. Reject all control
    # characters before parsing so a permitted first verb cannot smuggle a
    # second command through stdin (or create ambiguous output attribution).
    if not isinstance(c,str) or not c or len(c)>4096:
        return ['rejected: invalid command']
    if any(ord(ch)<32 or ord(ch)==127 for ch in c):
        return ['rejected: control characters are not allowed']
    c=c.strip()
    if not c:
        return ['rejected: empty command']
    parts=c.split(None,1)
    verb=parts[0].lower()
    if verb in {'send','store','causal','get','agent','connect'}:
        return send(c,0.2)
    if verb in ALLOWED:
        return send(c,0.15)
    return ['rejected: command not allowed by browser bridge']

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def _send_headers(self,code=200,ctype='application/json'):
        self.send_response(code); self.send_header('Content-Type',ctype); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.end_headers()
    def do_GET(self):
        if self.path in ('/','/index.html'):
            try: data=UI.read_bytes()
            except: self._send_headers(404,'text/plain'); self.wfile.write(b'UI not found'); return
            self._send_headers(200,'text/html; charset=utf-8'); self.wfile.write(data); return
        if self.path=='/api/status': data=stats()
        elif self.path=='/api/peers': data=peer_list()
        elif self.path=='/api/routes': data=route_list()
        elif self.path=='/api/log':
            with lock: data=output[-100:]
        else: self._send_headers(404); self.wfile.write(b'{"error":"not found"}'); return
        self._send_headers(); self.wfile.write(json.dumps(data).encode())
    def do_POST(self):
        if self.path!='/api/command': self._send_headers(404); self.wfile.write(b'{"error":"not found"}'); return
        # The bridge is loopback-only. Do not derive trusted origins from the
        # Host header: that would let DNS-rebinding hosts validate themselves.
        # Browser writes must carry an explicit, exact loopback Origin.
        host=self.headers.get('Host','')
        origin=self.headers.get('Origin')
        allowed_hosts={f'127.0.0.1:{PORT}', f'localhost:{PORT}'}
        allowed_origins={f'http://{value}' for value in allowed_hosts}
        if host not in allowed_hosts or origin not in allowed_origins or origin != 'http://'+host:
            self._send_headers(403); self.wfile.write(b'{"error":"origin or host rejected"}'); return
        if self.headers.get_content_type() != 'application/json':
            self._send_headers(415); self.wfile.write(b'{"error":"application/json required"}'); return
        try:
            n=int(self.headers.get('Content-Length','0'))
            if n < 1 or n > 8192: raise ValueError('invalid content length')
            raw=self.rfile.read(n)
            if len(raw) != n: raise ValueError('incomplete request body')
            body=json.loads(raw)
            if not isinstance(body,dict): raise ValueError('JSON object required')
            c=body.get('command','')
            if not isinstance(c,str) or len(c)>4096: raise ValueError('invalid command')
        except (ValueError, TypeError, json.JSONDecodeError):
            self._send_headers(400); self.wfile.write(b'{"error":"bad request"}'); return
        self._send_headers(); self.wfile.write(json.dumps({'output':command(c)}).encode())

srv=ThreadingHTTPServer((HOST,PORT),Handler)
print(f'AETHER browser bridge: http://{HOST}:{PORT}/')
try: srv.serve_forever()
except KeyboardInterrupt: pass
finally:
    try: node.stdin.write('quit\n'); node.stdin.flush()
    except: pass
    try: node.wait(timeout=2)
    except: node.kill()