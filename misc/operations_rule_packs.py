#!/usr/bin/env python3
"""Signed SOC rule packs (docs/OPERATIONS_COMMAND_APPROVALS.md, section 9).

A SOC forks the base pack, edits it, and signs it with its own Ed25519 key.
Nodes accept a pack only if it is signed by the key their owner pinned for
that pack name, and never accept an older version than one already seen.

Signed file format (JSON):
    {"v": 1, "kid": "<32 hex>", "body": "<base64url pack JSON bytes>", "sig": "<base64url>"}
The signature covers b"TSEC1-PACK\\0" + body bytes, exactly as received; the
body is parsed only after verification (same approach as TSEC1, #379).

SOC usage:
    operations_rule_packs.py keygen  SEED_FILE              # prints public key and kid
    operations_rule_packs.py sign    SEED_FILE PACK.json OUT.json
    operations_rule_packs.py verify  PUBLIC_KEY_HEX SIGNED.json
"""
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

PREFIX = b'TSEC1-PACK\x00'
MAX_BYTES = 1048576


def _b64u(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def _unb64u(text):
    if not isinstance(text, str):
        raise ValueError('Expected base64url text')
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def kid_of(public_key):
    return hashlib.sha256(public_key).hexdigest()[:32]


def _verify_raw(public_key, signature, message):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
            return True
        except InvalidSignature:
            return False
    except ImportError:
        pass
    try:
        import nacl.signing
        import nacl.exceptions
        try:
            nacl.signing.VerifyKey(public_key).verify(message, signature)
            return True
        except nacl.exceptions.BadSignatureError:
            return False
    except ImportError:
        raise ValueError('No Ed25519 library available (python3-cryptography or python3-nacl)')


def _sign_raw(seed, message):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.from_private_bytes(seed)
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return key.sign(message), public
    except ImportError:
        import nacl.signing
        key = nacl.signing.SigningKey(seed)
        return key.sign(message).signature, bytes(key.verify_key)


def sign_pack(seed, pack_bytes):
    if len(pack_bytes) > MAX_BYTES:
        raise ValueError('Pack too large')
    json.loads(pack_bytes)  # refuse to sign something that isn't JSON
    signature, public = _sign_raw(seed, PREFIX + pack_bytes)
    return {'v': 1, 'kid': kid_of(public), 'body': _b64u(pack_bytes), 'sig': _b64u(signature)}, public


def verify_pack(signed, public_key):
    """Return the parsed pack (dict) if the signature verifies with this pinned key, else raise."""
    if not isinstance(signed, dict) or signed.get('v') != 1:
        raise ValueError('Unsupported signed pack format')
    if signed.get('kid') != kid_of(public_key):
        raise ValueError('Pack signed by a different key than the one pinned')
    body, signature = _unb64u(signed.get('body')), _unb64u(signed.get('sig'))
    if len(body) > MAX_BYTES or len(signature) != 64:
        raise ValueError('Malformed signed pack')
    if not _verify_raw(public_key, signature, PREFIX + body):
        raise ValueError('Pack signature does not verify')
    pack = json.loads(body)
    if not isinstance(pack, dict) or not isinstance(pack.get('pack'), str) or not isinstance(pack.get('rules'), list):
        raise ValueError('Pack must name itself and contain a rules list')
    version = pack.get('version')
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValueError('Pack version must be a positive integer')
    pack['_body_sha256'] = hashlib.sha256(body).hexdigest()
    return pack


def main(argv):
    if len(argv) == 3 and argv[1] == 'keygen':
        path = Path(argv[2])
        if path.exists():
            raise SystemExit('Refusing to overwrite an existing key file')
        seed = os.urandom(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w') as target:
            target.write(seed.hex() + '\n')
        _, public = _sign_raw(seed, b'')
        print(json.dumps({'public_key': public.hex(), 'kid': kid_of(public)}))
        return
    if len(argv) == 5 and argv[1] == 'sign':
        seed = bytes.fromhex(Path(argv[2]).read_text().strip())
        signed, public = sign_pack(seed, Path(argv[3]).read_bytes())
        Path(argv[4]).write_text(json.dumps(signed) + '\n')
        print(json.dumps({'signed': argv[4], 'public_key': public.hex(), 'kid': signed['kid']}))
        return
    if len(argv) == 4 and argv[1] == 'verify':
        pack = verify_pack(json.loads(Path(argv[3]).read_text()), bytes.fromhex(argv[2]))
        print(json.dumps({'pack': pack['pack'], 'version': pack['version'], 'rules': len(pack['rules'])}))
        return
    raise SystemExit(__doc__)


if __name__ == '__main__':
    main(sys.argv)
