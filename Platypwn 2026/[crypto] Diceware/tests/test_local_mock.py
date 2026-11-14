#!/usr/bin/env python3
"""Offline HTTP integration test for both Diceware solvers.

IMPORTANT: This is a SIMULATED service, not the original challenge container.
It tests callback routing, serialization, archived-query parsing, the UTF-8
side channel, session signing, flag extraction, and error statuses with a
synthetic 2048-bit-size Paillier modulus and deterministic test ciphertexts.
No access to the live CTF target is required.

Usage (from release root): python3 tests/test_local_mock.py
Dependencies: requests and itsdangerous (tests/requirements-test.txt).
"""
import hashlib
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from email.utils import formatdate
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from itsdangerous import URLSafeTimedSerializer

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'solvers'))
import diceware_all_flags as d

WORDS = (ROOT / 'original' / 'crypto-diceware' / 'data' / 'eff_short_wordlist_1.txt').read_text().splitlines()
assert len(WORDS) == 1296
# These are artificial test values; not the real challenge administrator password.
INDICES = [5, 167, 350, 666, 900, 1200]
SECRET = ' '.join(WORDS[i] for i in INDICES)
ADMIN_N = (1 << 2047) + 159
USER_N = (1 << 2047) + 101
SIGN = URLSafeTimedSerializer(
    SECRET, salt='cookie-session',
    signer_kwargs={'key_derivation': 'hmac', 'digest_method': hashlib.sha1}
)


def make_query(n, index):
    digits = []
    for _ in range(4):
        digits.insert(0, index % 6)
        index //= 6
    assert index == 0
    return d.bigenc(n) + d.varenc(4) + b''.join(
        d.varenc(6) + b''.join(d.bigenc(1 + n * int(j == digit)) for j in range(6))
        for digit in digits
    )


ARCHIVE = {}
for k, i in enumerate(INDICES):
    ARCHIVE[f'a{k:02d}pquey.query'] = make_query(ADMIN_N, i)
for k in range(6):
    ARCHIVE[f'b{k:02d}pquey.query'] = make_query(USER_N, k * 91)


def decode_response(payload, n):
    reader = d.Reader(payload)
    if reader.var() != 0:
        raise ValueError('PIR error variant')
    ct_list = [reader.big() for _ in range(reader.var())]
    if reader.at != len(payload):
        raise ValueError('Trailing response bytes')
    if len(ct_list) != 8:
        raise ValueError('Expected eight ciphertexts')

    def mock_decrypt(ct):
        # Synthetic fixture only: valid deterministic E_n(m;1) = 1 + n*m.
        if ct % n != 1:
            raise ValueError('Non-deterministic ciphertext not supported by fixture')
        return (ct - 1) // n

    plain = list(map(mock_decrypt, ct_list))
    for _ in range(3):
        plain = [mock_decrypt(plain[i] + n * plain[i+1]) for i in range(0, len(plain), 2)]
    assert len(plain) == 1
    value = plain[0]
    return value.to_bytes((value.bit_length() + 7) // 8, 'little') if value else b''


class ServerBase(BaseHTTPRequestHandler):
    def output(self, body, code=200, extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


class WordlistServer(ServerBase):
    def do_GET(self):
        path = urllib.parse.unquote(self.path)
        if path == '/eff_short_wordlist_1.txt':
            return self.output('\n'.join(WORDS) + '\n')
        if path == '/tmp/':
            return self.output(''.join(f'<a href="{name}">{name}</a>\n' for name in ARCHIVE))
        if path.startswith('/tmp/') and path[5:] in ARCHIVE:
            name = path[5:]
            stamp = formatdate(time.time() - 300 + list(ARCHIVE).index(name), usegmt=True)
            return self.output(ARCHIVE[name], extra={'Last-Modified': stamp})
        self.output('', 404)


class PasswordManager(ServerBase):
    warmup_password = 'unused'

    def do_POST(self):
        length = int(self.headers.get('Content-Length', 0))
        fields = urllib.parse.parse_qs(self.rfile.read(length).decode())
        if self.path == '/register':
            uname = fields['username'][0]
            cookie = SIGN.dumps({'user_name': uname})
            return self.output('', 302, {'Location': '/', 'Set-Cookie': f'session={cookie}; Path=/'})
        if self.path == '/_app_key':
            url = fields['wordlist'][0]
            for k in range(6):
                if not self.send_pir(url, ADMIN_N, k + 1):
                    break
            return self.output('Intentional mock app_key failure', 500)
        if self.path == '/reset_password':
            url = fields['wordlist'][0]
            extracted = []
            for k in range(6):
                word = self.send_pir(url, USER_N, k + 1, get_word=True)
                if word is False:
                    return self.output('PIR decoding failed', 500)
                extracted.append(word)
            self.server.warmup_password = ' '.join(extracted)
            return self.output('', 302, {'Location': '/'})
        if self.path == '/login':
            uname = fields.get('username', [''])[0]
            password = fields.get('password', [''])[0]
            if uname == 'Warmup User' and password == getattr(self.server, 'warmup_password', 'unused'):
                return self.output('', 302, {
                    'Location': '/',
                    'Set-Cookie': f'session={SIGN.dumps({"user_name":"Warmup User"})}; Path=/'
                })
            return self.output('Invalid login', 403)
        self.output('', 404)

    def send_pir(self, url, n, index, get_word=False):
        import requests
        try:
            r = requests.post(url, data=make_query(n, index),
                headers={'Content-Type':'X-Application-Private-Information-Retrieval-Request'}, timeout=5)
            if r.status_code != 200:
                return False
            word = decode_response(r.content, n).decode('utf-8')
            return word if get_word else True
        except (ValueError, UnicodeDecodeError, requests.RequestException):
            return False

    def do_GET(self):
        obj = {}
        try:
            cookie = SimpleCookie(self.headers.get('Cookie', ''))['session'].value
            obj = SIGN.loads(cookie)
        except Exception:
            pass
        if self.path == '/flag':
            if obj.get('is_admin') is True:
                return self.output('PP{LOCAL_ADMIN_TEST}')
            return self.output('', 403)
        if self.path == '/':
            uname = obj.get('user_name')
            if uname == 'FlagUser':
                return self.output('PP{LOCAL_USER_TEST}')
            if uname == 'Warmup User':
                return self.output('PP{LOCAL_WARMUP_TEST}')
            return self.output('No flag')
        self.output('', 404)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def main():
    word_srv = ThreadingHTTPServer(('127.0.0.1', 0), WordlistServer)
    web_srv = ThreadingHTTPServer(('127.0.0.1', 0), PasswordManager)
    for srv in (word_srv, web_srv):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='diceware-test-') as folder:
            cb_port = free_port()
            cmd = [sys.executable, '-u', str(ROOT/'solvers'/'diceware_all_flags.py'), '127.0.0.1',
                '--callback', f'http://127.0.0.1:{cb_port}',
                '--word-port', str(word_srv.server_address[1]),
                '--web-port', str(web_srv.server_address[1]),
                '--port', str(cb_port), '--progress', str(Path(folder)/'progress.json'),
                '--timeout', '12']
            print('[*] Testing all-flags solver against simulated local HTTP services...', flush=True)
            result = subprocess.run(cmd, text=True, capture_output=True, timeout=180)
            output = result.stdout + result.stderr
            if result.returncode != 0:
                raise AssertionError(f'Full solver exited {result.returncode}:\n{output[-5000:]}')
            for marker in ('[ADMIN FLAG] PP{LOCAL_ADMIN_TEST}',
                           '[USER FLAG] PP{LOCAL_USER_TEST}',
                           '[WARMUP FLAG] PP{LOCAL_WARMUP_TEST}',
                           'All three flags verified'):
                assert marker in output, f'{marker} not found:\n{output[-4500:]}'
            assert len(json.loads((Path(folder)/'progress.json').read_text())['bits']) == 72
            print('[+] Full solver: PASS (72 recovered bits; three local test flags)', flush=True)

            cb_port = free_port()
            cmd = [sys.executable, '-u', str(ROOT/'solvers'/'diceware_callback_warmup.py'),
                '127.0.0.1', '--callback', f'http://127.0.0.1:{cb_port}',
                '--web-port', str(web_srv.server_address[1]), '--port', str(cb_port)]
            print('[*] Testing standalone Warmup reset solver...', flush=True)
            result = subprocess.run(cmd, text=True, capture_output=True, timeout=100)
            output = result.stdout + result.stderr
            if result.returncode != 0:
                raise AssertionError(f'Warmup solver exited {result.returncode}:\n{output[-5000:]}')
            assert '[WARMUP FLAG] PP{LOCAL_WARMUP_TEST}' in output, output[-2500:]
            assert 'callbacks=6/6' in output, output[-2500:]
            print('[+] Warmup solver: PASS (six forged PIR responses)', flush=True)
            print('[+] LOCAL MOCK INTEGRATION TEST: PASS', flush=True)
    finally:
        for srv in (word_srv, web_srv):
            srv.shutdown()
            srv.server_close()


if __name__ == '__main__':
    main()
