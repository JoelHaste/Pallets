"""Pallet quote app. Needs only Python 3.9+.
  python app.py adduser NAME   create a login or reset its password
  python app.py                run on http://127.0.0.1:8000
"""
import base64, getpass, hashlib, hmac, json, os, re, sqlite3, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).parent
KINDS = 'customers|estimates|deliveries'

def db():
    c = sqlite3.connect(HERE / 'pallet.db', timeout=10)
    c.execute('create table if not exists users(name text primary key, salt blob, hash blob)')
    c.execute('create table if not exists docs(kind text, id text, body text, by text, primary key(kind,id))')
    return c

def digest(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 300_000)

def query(sql, args=()):
    c = db()
    try:
        with c:
            return c.execute(sql, args).fetchall()
    finally:
        c.close()

class App(BaseHTTPRequestHandler):
    def send(self, code, body=b'', kind='application/json'):
        self.send_response(code)
        if code == 401:
            self.send_header('WWW-Authenticate', 'Basic realm="Pallet quotes"')
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def user(self):
        try:
            name, pw = base64.b64decode(self.headers['Authorization'].split()[1]).decode().split(':', 1)
            row = query('select salt, hash from users where name=?', (name,))
            if row and hmac.compare_digest(digest(pw, row[0][0]), row[0][1]):
                return name
        except Exception:
            pass
        self.send(401)

    def do_GET(self):
        if not self.user():
            return
        if self.path == '/':
            return self.send(200, (HERE / 'index.html').read_bytes(), 'text/html; charset=utf-8')
        m = re.fullmatch(f'/api/({KINDS})', self.path)
        if not m:
            return self.send(404)
        rows = query('select body from docs where kind=?', (m[1],))
        self.send(200, ('[' + ','.join(r[0] for r in rows) + ']').encode())

    def do_PUT(self):
        name = self.user()
        if not name:
            return
        m = re.fullmatch(f'/api/({KINDS})/([a-z0-9]+)', self.path)
        size = int(self.headers.get('Content-Length') or 0)
        if not m or self.headers.get('Content-Type') != 'application/json' or not 0 < size <= 500_000:
            return self.send(400)
        try:
            body = json.loads(self.rfile.read(size))
            assert body['id'] == m[2]
        except Exception:
            return self.send(400)
        query('insert or replace into docs values(?,?,?,?)', (m[1], m[2], json.dumps(body), name))
        self.send(200, b'{}')

if __name__ == '__main__':
    if sys.argv[1:2] == ['adduser'] and len(sys.argv) == 3:
        pw = os.environ.get('APP_PASSWORD') or getpass.getpass('Password (12+ characters): ')
        if len(pw) < 12:
            sys.exit('Password is too short.')
        salt = os.urandom(16)
        query('insert or replace into users values(?,?,?)', (sys.argv[2], salt, digest(pw, salt)))
        print('User saved.')
    else:
        ThreadingHTTPServer((os.environ.get('HOST', '127.0.0.1'), int(os.environ.get('PORT', 8000))), App).serve_forever()
