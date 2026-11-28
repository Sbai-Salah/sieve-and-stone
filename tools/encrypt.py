"""Encrypt payload.json -> ../data.enc.json (AES-256-GCM, key from PBKDF2-SHA256, 600k iterations).
Usage: python tools/encrypt.py tools/private/payload.json "your passphrase"
NEVER commit anything inside tools/private/ (it is in .gitignore)."""
import sys,os,json,base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
src,pw=sys.argv[1],sys.argv[2]; ITER=600000
salt,iv=os.urandom(16),os.urandom(12)
key=PBKDF2HMAC(hashes.SHA256(),32,salt,ITER).derive(pw.encode())
ct=AESGCM(key).encrypt(iv,open(src,'rb').read(),None)
b=lambda x:base64.b64encode(x).decode()
json.dump(dict(v=1,iter=ITER,salt=b(salt),iv=b(iv),ct=b(ct)),open(os.path.join(os.path.dirname(__file__),'..','data.enc.json'),'w'))
print('ok -> data.enc.json')
