"""Build the passphrase-locked iPad copy of the CFA portal (a static site for GitHub Pages).

usage: python3 -I build_ipad.py <portal index.html> <data dir> <audio dir> <loader template> <key file> <out dir>

The key file holds {"passphrase", "salt", "iter"}; it is created (with a new passphrase) when missing.
Encryption: K = PBKDF2-SHA256(passphrase, salt, iter, 32 bytes); AES key = HKDF-SHA256(K, salt "cfa-portal", info "cfa-aes");
IVs are derived (HKDF(K, "cfa-iv") as an HMAC key over the path and the plaintext's hash), so a file whose content
is unchanged encrypts to the same bytes on every rebuild. Each .enc file is 12-byte IV || AES-256-GCM ciphertext.
The app and the JSON data are gzipped before encryption; recordings are not.
"""
import sys, os, json, gzip, hashlib, hmac, base64, secrets, shutil

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

portal, data_dir, audio_dir, template, key_file, out = sys.argv[1:7]

WORDS = '''amber anchor apple arrow aspen atlas autumn badge bakery bamboo banjo barley basil beacon berry birch bison
blossom border bottle branch breeze brick bridge bronze brook bubble bucket butter cabin cactus camel candle canyon
canvas carbon cargo castle cedar cellar cherry chess cider cinema circle citrus clover cobalt coffee comet copper coral
cotton cradle crane crater cricket crystal dancer daisy delta desert diesel dolphin dragon drum eagle echo elbow ember
engine falcon feather fern ferry fiddle filter flame flint forest fossil fountain galaxy garden garlic gecko ginger
glacier globe golden granite grape gravel guitar hammer harvest hazel helmet heron honey hornet island ivory jacket
jasmine jungle kettle kitten ladder lagoon lantern laser lemon lilac linen lizard lobster locket lotus magnet mango
maple marble meadow melon meteor mirror mitten monkey mosaic motor muffin museum nectar needle nickel noodle nutmeg
oasis ocean olive onion orbit orchid otter oyster paddle palace panda paper parrot pebble pepper piano pickle pilot
pine planet plaza pocket polar pony poppy potato prism puzzle quartz quill rabbit radar radio raven ribbon river robin
rocket saddle saffron salmon satin sierra silver socket spark spider spruce squash stable steam stone sugar summit
sunset tablet tango teapot thunder tiger timber tomato topaz tractor tulip tunnel turtle umbrella valley velvet violet
violin walnut walrus wagon willow window winter wizard zebra zipper'''.split()
assert len(set(WORDS)) == len(WORDS)


def norm(p):  # the unlock page applies the same rule, so capitals and spaces don't matter
    import re
    return re.sub(r'^-+|-+$', '', re.sub(r'[^a-z0-9]+', '-', p.lower()))


if os.path.exists(key_file):
    K = json.load(open(key_file))
else:
    words = [secrets.choice(WORDS) for _ in range(4)]
    K = {'passphrase': '-'.join(words) + '-' + str(secrets.randbelow(90) + 10), 'salt': base64.b64encode(secrets.token_bytes(16)).decode(), 'iter': 600000}
    os.makedirs(os.path.dirname(key_file), exist_ok=True)
    with open(key_file, 'w') as f:
        json.dump(K, f)
    os.chmod(key_file, 0o600)

master = hashlib.pbkdf2_hmac('sha256', norm(K['passphrase']).encode(), base64.b64decode(K['salt']), K['iter'], 32)
hk = lambda info: HKDF(algorithm=hashes.SHA256(), length=32, salt=b'cfa-portal', info=info).derive(master)
aes, ivkey = AESGCM(hk(b'cfa-aes')), hk(b'cfa-iv')


def seal(path, plain):
    iv = hmac.new(ivkey, path.encode() + b'\0' + hashlib.sha256(plain).digest(), 'sha256').digest()[:12]
    return iv + aes.encrypt(iv, plain, None)


if os.path.isdir(out):
    shutil.rmtree(out)
os.makedirs(os.path.join(out, 'data'))
os.makedirs(os.path.join(out, 'audio'))
manifest, sizes = {}, {}


def emit(path, plain, gz):
    body = gzip.compress(plain, compresslevel=9, mtime=0) if gz else plain
    sealed = seal(path, body)
    name = ('app' if path == 'app' else path) + '.enc'
    with open(os.path.join(out, name), 'wb') as f:
        f.write(sealed)
    manifest[path] = hashlib.sha256(sealed).hexdigest()[:10]
    sizes[path] = len(sealed)


emit('app', open(portal, 'rb').read(), True)
for f in sorted(os.listdir(data_dir)):
    assert f.endswith('.json'), f
    raw = open(os.path.join(data_dir, f), 'rb').read()
    json.loads(raw)  # must be valid
    emit('data/' + f, raw, True)
for f in sorted(os.listdir(audio_dir)):
    assert f.endswith('.mp4'), f
    emit('audio/' + f, open(os.path.join(audio_dir, f), 'rb').read(), False)

check_iv = secrets.token_bytes(12)
check = base64.b64encode(check_iv + aes.encrypt(check_iv, b'cfa-portal-ok', None)).decode()
build = hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()[:12]
cfg = {'build': build, 'salt': K['salt'], 'iter': K['iter'], 'check': check, 'files': manifest}
page = open(template, encoding='utf-8').read()
assert page.count('/*CFG*/null') == 1
page = page.replace('/*CFG*/null', json.dumps(cfg, separators=(',', ':')))
open(os.path.join(out, 'index.html'), 'w', encoding='utf-8').write(page)
open(os.path.join(out, '.nojekyll'), 'w').close()
print(json.dumps({'build': build, 'files': len(manifest), 'app_bytes': sizes['app'], 'data_bytes': sum(v for k, v in sizes.items() if k.startswith('data/')), 'audio_bytes': sum(v for k, v in sizes.items() if k.startswith('audio/'))}))
