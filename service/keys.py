"""Local test key store. The parent directory belongs to this isolated process."""
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import jwt


def encode(parts):
    return json.dumps(parts, ensure_ascii=True, separators=(',', ':'), sort_keys=True).encode('ascii')


class FileKeys:
    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.lock = threading.Lock()
        for filename in ['ledger', 'session', 'reference']:
            if not (self.folder / filename).is_file():
                self.fresh(filename)
        self.version = max([int(p.suffix[1:]) for p in self.folder.glob('field.*')], default=0)
        if not self.version:
            self.rotate()

    def fresh(self, filename):
        with (self.folder / filename).open('xb') as target:
            target.write(secrets.token_bytes(32))

    def key(self, filename):
        return (self.folder / filename).read_bytes()

    def rotate(self):
        with self.lock:
            version = self.version + 1
            self.fresh(f'field.{version}')
            self.version = version
            return version

    def encrypt(self, value, aad):
        ver = self.version
        nonce = secrets.token_bytes(12)
        cipher = AESGCM(self.key(f'field.{ver}'))
        return ver, nonce, cipher.encrypt(nonce, value.encode('utf8'), encode(aad))

    def decrypt(self, row, aad):
        cipher = AESGCM(self.key(f"field.{row['kid']}"))
        return cipher.decrypt(row['nonce'], row['ciphertext'], encode(aad)).decode('utf8')

    def ref(self, value):
        if value is None:
            return None
        return hmac.digest(self.key('reference'), str(value).encode('utf8'), 'sha256').hex()

    def signature(self, seq, prev, body):
        return hmac.digest(self.key('ledger'), encode([seq, prev, body]), 'sha256').hex()


def ticket(keys, actor, *, lifetime=600):
    now = int(datetime.now(timezone.utc).timestamp())
    return jwt.encode({**actor, 'iss': 'field-vault-demo', 'aud': 'vault',
                       'iat': now, 'exp': now + lifetime}, keys.key('session'), algorithm='HS256')


def decode(keys, jwt_string):
    return jwt.decode(jwt_string, keys.key('session'), algorithms=['HS256'], audience='vault',
                      issuer='field-vault-demo',
                      options={'require': ['iat','exp','sub','role','city','site','candidate']})


def first_difference(rows, keys, anchor=None):
    """Return a one-based ledger sequence number. A trusted head detects suffix loss."""
    prev = '0' * 64
    for index, row in enumerate(rows, 1):
        expected = keys.signature(index, prev, row['body'])
        if row['seq'] != index or row['prev'] != prev or not hmac.compare_digest(row['signature'], expected):
            return index
        prev = row['signature']
    if anchor is not None and anchor != (len(rows), prev):
        return len(rows) + 1
    return None
