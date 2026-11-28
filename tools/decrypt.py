"""Decrypt data.enc.json -> tools/private/payload.json (to change the passphrase or edit data offline).
Usage: python tools/decrypt.py "old passphrase"   then   python tools/encrypt.py tools/private/payload.json "new passphrase"
tools/private/ is git-ignored. Never upload it."""
import sys,os,json,base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
here=os.path.dirname(__file__);o=json.load(open(os.path.join(here,'..','data.enc.json')));b=base64.b64decode
k=PBKDF2HMAC(hashes.SHA256(),32,b(o['salt']),o['iter']).derive(sys.argv[1].encode())
os.makedirs(os.path.join(here,'private'),exist_ok=True)
open(os.path.join(here,'private','payload.json'),'wb').write(AESGCM(k).decrypt(b(o['iv']),b(o['ct']),None));print('ok -> tools/private/payload.json')
