"""Writes the SBOM and the CBOM for one released image, as CycloneDX 1.6 JSON.

usage: python3 deploy/release/inventory.py <version> <image> <out-dir>

The packages are read from the image itself (set CONTAINER=podman to use Podman).
The cryptography list is written by hand below, and every entry names a line of
source: if that line is no longer there, this script fails, so the list cannot
quietly go out of date and the release stops until it is corrected.
"""
import json, re, io, base64, os, sys, uuid, datetime, subprocess, collections, pathlib

PRODUCT = "anchor"
NAME = "Offset Anchor"
if len(sys.argv) != 4: sys.exit(__doc__)
VERSION, IMAGE, OUT = sys.argv[1], sys.argv[2], sys.argv[3].rstrip("/") + "/"
HERE = pathlib.Path(__file__).resolve().parent
REPO = str(HERE.parents[1]).replace(os.sep, "/") + "/"
ENGINE = os.environ.get("CONTAINER", "docker")
os.makedirs(OUT, exist_ok=True)
NOW = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
COMMIT = subprocess.check_output(["git", "-C", REPO, "rev-parse", "HEAD"], text=True).strip()
missing = []

def engine(*args, stdin=None):
    return subprocess.run([ENGINE, *args], input=stdin, capture_output=True, text=True, encoding="utf-8", check=True).stdout

def in_image(entry, *args, stdin=None):
    return engine("run", "--rm", "-i", "--entrypoint", entry, IMAGE, *args, stdin=stdin)

IMAGE_ID = engine("image", "inspect", "--format", "{{.Id}}", IMAGE).strip().removeprefix("sha256:")

def purl_npm(name, version):
    n = name.replace("@", "%40", 1) if name.startswith("@") else name
    return f"pkg:npm/{n}@{version}"

# ── lockfile integrity ───────────────────────────────────────────────────────
lock = io.open(REPO + "pnpm-lock.yaml", encoding="utf-8").read()
integrity = {}
for m in re.finditer(r"^  '?(@?[^@\s']+(?:/[^@\s']+)?)@([^':\s]+)'?:\n    resolution: \{integrity: (sha512-[A-Za-z0-9+/=]+)", lock, re.M):
    integrity[(m.group(1), m.group(2))] = m.group(3)

npm = json.loads(in_image("node", "-", stdin=(HERE / "collect-npm.cjs").read_text(encoding="utf-8")))
node = json.loads(in_image("node", "-e", 'const t=require("tls");console.log(JSON.stringify({node:process.versions.node,openssl:process.versions.openssl,v8:process.versions.v8,ciphers:t.DEFAULT_CIPHERS.split(":")}))'))
apk_db = in_image("cat", "/lib/apk/db/installed")
ALPINE = in_image("cat", "/etc/alpine-release").strip()
os_lines = []
for block in apk_db.split("\n\n"):
    f = dict(l.split(":", 1) for l in block.splitlines() if l[:2] in ("P:", "V:", "T:"))
    if "P" in f: os_lines.append(f"{f['P']}-{f['V']} - {f.get('T', '')}")
if not os_lines: sys.exit("No Alpine packages found in the image")

def lic(expr):
    if not expr: return []
    if re.fullmatch(r"[A-Za-z0-9.\-+]+", expr): return [{"license": {"id": expr}}]
    return [{"expression": expr}]

components = []
# the runtime
components.append({
    "type": "platform", "bom-ref": "pkg:generic/nodejs@" + node["node"], "name": "Node.js", "version": node["node"],
    "description": "JavaScript runtime the product runs on, from the node:24-alpine base image",
    "licenses": [{"license": {"id": "MIT"}}], "purl": "pkg:generic/nodejs@" + node["node"],
    "externalReferences": [{"type": "website", "url": "https://nodejs.org"}],
    "properties": [{"name": "offset:bundled-openssl", "value": node["openssl"]}, {"name": "offset:v8", "value": node["v8"]}],
})
withhash = 0
for p in npm:
    c = {"type": "library", "bom-ref": purl_npm(p["name"], p["version"]), "name": p["name"], "version": p["version"],
         "purl": purl_npm(p["name"], p["version"]), "scope": "required"}
    if p["license"]: c["licenses"] = lic(p["license"])
    else:
        c["licenses"] = [{"license": {"name": "NOASSERTION"}}]
        c["properties"] = [{"name": "offset:note", "value": "The package's own package.json declares no licence; its repository is the place to check."}]
    ig = integrity.get((p["name"], p["version"]))
    if ig:
        c["hashes"] = [{"alg": "SHA-512", "content": base64.b64decode(ig[len("sha512-"):]).hex()}]; withhash += 1
    if p["homepage"] and p["homepage"].startswith("http"): c["externalReferences"] = [{"type": "website", "url": p["homepage"].replace("git+", "").replace(".git", "")}]
    if p["name"] in ("argon2", "better-sqlite3"):
        c.setdefault("properties", []).append({"name": "offset:native-code", "value": "ships a compiled .node binary"})
    components.append(c)
for l in os_lines:
    m = re.match(r"^(.+?)-(\d[\w.+\-]*?-r\d+) - (.*)$", l)
    if not m: continue
    name, ver, desc = m.groups()
    components.append({"type": "library", "bom-ref": f"pkg:apk/alpine/{name}@{ver}", "name": name, "version": ver, "description": desc,
                       "purl": f"pkg:apk/alpine/{name}@{ver}?arch=x86_64&distro=alpine-{ALPINE}", "scope": "required",
                       "properties": [{"name": "offset:layer", "value": f"container base image (Alpine Linux {ALPINE})"}]})
# the browser bundle: libraries compiled into the web app
web = json.load(io.open(REPO + "apps/web/package.json", encoding="utf-8"))
for name, rng in sorted((web.get("dependencies") or {}).items()):
    components.append({"type": "library", "bom-ref": f"offset-web:{name}", "name": name, "version": rng.lstrip("^~"),
                       "purl": purl_npm(name, rng.lstrip("^~")), "scope": "required",
                       "properties": [{"name": "offset:layer", "value": "compiled into the browser bundle (apps/web); version is the range from package.json, the exact one is in pnpm-lock.yaml"}]})

app_ref = "offset-anchor@" + VERSION
sbom = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
    "metadata": {
        "timestamp": NOW,
        "tools": {"components": [{"type": "application", "name": "offset-sbom-generator", "version": "1", "description": "Read from the released image (node_modules, apk) and pnpm-lock.yaml"}]},
        "component": {
            "type": "application", "bom-ref": app_ref, "name": NAME, "version": VERSION,
            "description": "Free, self-hosted compliance tool. This list covers the released container image",
            "supplier": {"name": "Offset Security"}, "licenses": [{"license": {"id": "Apache-2.0"}}],
            "properties": [
                {"name": "offset:source-commit", "value": COMMIT},
                {"name": "offset:image-id", "value": "sha256:" + IMAGE_ID},
                {"name": "offset:base-image", "value": "node:24-alpine (Alpine Linux " + ALPINE + ", Node.js " + node["node"] + ")"},
                {"name": "offset:scope", "value": "Everything that ships in the runtime image: the application, its production packages, Node.js and the Alpine packages. Development tools and the build stage are not included"},
            ],
        },
        "properties": [{"name": "offset:dependency-graph", "value": "Not included. The components are the complete set that ships; the edges between them are in pnpm-lock.yaml"}],
    },
    "components": components,
}
json.dump(sbom, io.open(OUT + f"sbom-offset-{PRODUCT}-{VERSION}.cdx.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print("SBOM components:", len(components), "| npm:", len(npm), "(with lockfile hash:", withhash, ") | apk:", sum(1 for c in components if c["bom-ref"].startswith("pkg:apk")), "| web:", len(web.get("dependencies") or {}))

# ── CBOM ─────────────────────────────────────────────────────────────────────
def line_of(rel, needle):
    for i, l in enumerate(io.open(REPO + "apps/api/" + rel, encoding="utf-8"), 1):
        if needle in l: return i
    return None
def occ(rel, needle, note=None):
    n = line_of(rel, needle)
    if not n: missing.append(f"{rel}: {needle}")
    o = {"location": "apps/api/" + rel}
    if n: o["line"] = n
    if note: o["additionalContext"] = note
    return o

crypto = []
def algo(ref, name, primitive, params, desc, purpose, occs, **extra):
    props = {"primitive": primitive, "executionEnvironment": "software-plain-ram", "implementationPlatform": "x86_64", "certificationLevel": ["none"]}
    props.update(params)
    crypto.append({"type": "cryptographic-asset", "bom-ref": ref, "name": name, "description": desc,
                   "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
                   "evidence": {"occurrences": occs}, "properties": [{"name": "offset:used-for", "value": purpose}]})
algo("crypto/algo/argon2id", "Argon2id", "kdf", {"parameterSetIdentifier": "m=19456 KiB, t=2, p=1", "cryptoFunctions": ["keyderive"], "classicalSecurityLevel": 128},
     "Password hashing (RFC 9106), OWASP 2024 parameters, via the argon2 package (native)", "Hashing every person's password; a made-up stand-in hash is checked for unknown names so timing does not show who exists",
     [occ("src/auth/password.ts", "argon2.argon2id"), occ("src/routes/auth.ts", "standIn ??=")])
algo("crypto/algo/aes-256-gcm", "AES-256-GCM", "ae", {"mode": "gcm", "parameterSetIdentifier": "256", "cryptoFunctions": ["keygen", "encrypt", "decrypt", "tag"], "classicalSecurityLevel": 256, "nistQuantumSecurityLevel": 5},
     "Authenticated encryption, 96-bit random nonce, full 16-byte tag always required", "Encrypting stored secrets: the mail server password and a certificate's .pfx passphrase",
     [occ("src/lib/secrets.ts", 'const ALGORITHM = "aes-256-gcm"'), occ("src/lib/secrets.ts", "const IV_BYTES")])
algo("crypto/algo/hmac-sha256", "HMAC-SHA-256", "mac", {"parameterSetIdentifier": "256", "cryptoFunctions": ["tag", "verify"], "classicalSecurityLevel": 256},
     "Keyed with SESSION_SECRET; compared with timingSafeEqual", "Signing the session cookie and the known-browser (device) cookie",
     [occ("src/auth/session.ts", 'createHmac("sha256"'), occ("src/auth/device.ts", 'createHmac("sha256"')])
algo("crypto/algo/sha-256", "SHA-256", "hash", {"parameterSetIdentifier": "256", "cryptoFunctions": ["digest"], "classicalSecurityLevel": 128},
     "Used as a plain hash, not as a password hash", "Backup and evidence file integrity, migration checksums, release file checks, the device cookie's password fingerprint, and turning a development FIELD_ENC_KEY into 32 bytes",
     [occ("src/backup/backup-create.ts", 'createHash("sha256")'), occ("src/backup/backup-restore.ts", 'createHash("sha256")'), occ("src/db/migrate.ts", 'createHash("sha256")'),
      occ("src/lib/files.ts", 'createHash("sha256")'), occ("src/update/release.ts", 'createHash("sha256")'), occ("src/auth/device.ts", 'createHash("sha256")'), occ("src/lib/secrets.ts", 'createHash("sha256")')])
algo("crypto/algo/ed25519", "Ed25519", "signature", {"curve": "curve25519", "cryptoFunctions": ["verify"], "classicalSecurityLevel": 128, "nistQuantumSecurityLevel": 0},
     "Verification only; the signing key is not in the product", "Checking that an update release was signed by Offset Security before anything is installed",
     [occ("src/update/release.ts", "verify(null, body"), occ("src/update/release.ts", "TRUSTED_KEYS")])
algo("crypto/algo/csprng", "Cryptographically secure random generator (OpenSSL DRBG via Node crypto)", "drbg", {"cryptoFunctions": ["generate"]},
     "crypto.randomBytes, randomInt and randomUUID; Math.random is used only for a temporary upload file name, never for a secret", "Session ids, CSRF values, temporary passwords, invitation placeholder passwords, the stand-in hash, evidence storage names, nonces",
     [occ("src/auth/session.ts", "randomBytes(32)"), occ("src/routes/users.ts", "randomBytes(32)"), occ("src/routes/auth.ts", "randomBytes(24)"), occ("src/auth/temporary.ts", "randomInt(ALPHABET.length)"), occ("src/lib/files.ts", "randomBytes(16)"), occ("src/lib/secrets.ts", "randomBytes(IV_BYTES)")])
algo("crypto/algo/ct-compare", "Constant-time comparison (timingSafeEqual)", "other", {"cryptoFunctions": ["verify"]},
     "Not an algorithm: the way secret values are compared so timing reveals nothing", "Comparing signed session and known-browser cookies and the CSRF value",
     [occ("src/auth/session.ts", "timingSafeEqual(a, b)"), occ("src/auth/device.ts", "timingSafeEqual(a, b)")])

# protocols
suite_names = [c for c in node["ciphers"] if c.startswith(("TLS_", "ECDHE", "DHE"))]
crypto.append({"type": "cryptographic-asset", "bom-ref": "crypto/protocol/tls", "name": "TLS 1.2 and 1.3 (web server)",
   "description": "The product serves HTTPS itself when a certificate is given, or sits behind the customer's proxy. The minimum is TLS 1.2, set in code. Cipher suites are Node.js's defaults (Node " + node["node"] + ", OpenSSL " + node["openssl"] + "); Offset does not restrict them",
   "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.2, 1.3",
        "cipherSuites": [{"name": n} for n in suite_names]}},
   "evidence": {"occurrences": [occ("src/tls/server.ts", "export const TLS_MIN_VERSION"), occ("src/tls/server.ts", "createHttpsServer(")]},
   "properties": [{"name": "offset:minimum-version", "value": "TLSv1.2"}, {"name": "offset:key-exchange", "value": "Whatever Node.js and OpenSSL negotiate; Offset adds no post-quantum or hybrid group of its own"},
                  {"name": "offset:observation", "value": "The default TLS 1.2 list includes CBC-mode suites (ECDHE/DHE with AES-CBC and SHA-256/384). TLS 1.3 suites are preferred. Restricting to AEAD suites is a possible hardening, not done"}]})
crypto.append({"type": "cryptographic-asset", "bom-ref": "crypto/protocol/tls-smtp", "name": "TLS to the customer's mail server (SMTP)",
   "description": "Chosen in Settings: implicit TLS or STARTTLS; certificates are verified (rejectUnauthorized true) through the nodemailer package",
   "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "as negotiated"}},
   "evidence": {"occurrences": [occ("src/mail/mailer.ts", "rejectUnauthorized: true")]}})
crypto.append({"type": "cryptographic-asset", "bom-ref": "crypto/protocol/update-https", "name": "HTTPS to the release server (updates)",
   "description": "Only when an administrator presses Update; the downloaded manifest is also checked by its Ed25519 signature and every file by SHA-256",
   "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "as negotiated"}},
   "evidence": {"occurrences": [occ("src/update/release.ts", "const res = await fetch(url")]}})

# certificates
crypto.append({"type": "cryptographic-asset", "bom-ref": "crypto/cert/server", "name": "Server certificate (customer-supplied or self-signed)",
   "description": "Uploaded in Settings, or named in the settings file. Refused when expired, not yet valid, with a key that does not belong to it, or with an RSA key under 2048 bits",
   "cryptoProperties": {"assetType": "certificate", "certificateProperties": {"certificateFormat": "X.509", "certificateExtension": ".pem/.crt or .pfx"}},
   "evidence": {"occurrences": [occ("src/tls/certificate.ts", "bits < 2048")]}})

# keys and secrets (related crypto material)
def material(ref, name, mtype, size, alg, desc, where, how, occs):
    crypto.append({"type": "cryptographic-asset", "bom-ref": ref, "name": name, "description": desc,
                   "cryptoProperties": {"assetType": "related-crypto-material",
                                        "relatedCryptoMaterialProperties": {"type": mtype, "size": size, "algorithmRef": alg, "state": "active", "format": "raw"}},
                   "evidence": {"occurrences": occs},
                   "properties": [{"name": "offset:where-kept", "value": where}, {"name": "offset:protected-by", "value": how}]})
material("crypto/mat/session-secret", "SESSION_SECRET", "secret-key", 256, "crypto/algo/hmac-sha256", "Signs session and known-browser cookies. 32 random bytes (64 hex characters); the product refuses to start without a valid one", "The server's environment file (.env), never in the database", "File permissions; kept by the customer", [occ("src/config.ts", "SESSION_SECRET")])
material("crypto/mat/field-enc-key", "FIELD_ENC_KEY", "secret-key", 256, "crypto/algo/aes-256-gcm", "Encrypts stored secrets. 32 random bytes; a development value that is not 64 hex characters is hashed with SHA-256 to length (development only)", "The server's environment file (.env)", "File permissions; kept by the customer. Needed on a restore for the mail password to be readable", [occ("src/lib/secrets.ts", "const raw = config.FIELD_ENC_KEY")])
material("crypto/mat/session-id", "Session ids and CSRF values", "token", 256, "crypto/algo/csprng", "256 random bits each; the session id is signed in the cookie", "Session id in the database; cookies in the browser (HttpOnly for the session)", "HMAC-SHA-256 signature; sessions end on sign-out, password change and disabling", [occ("src/auth/session.ts", "const newId")])
material("crypto/mat/device-cookie", "Known-browser cookie", "token", 256, "crypto/algo/hmac-sha256", "Proves a past sign-in for one account and one password; 30 days; retired by a password change", "The browser (HttpOnly)", "HMAC-SHA-256 over account, expiry and a fingerprint of the password hash", [occ("src/auth/device.ts", "export function rememberDevice")])
material("crypto/mat/password-hash", "Password hashes", "digest", 256, "crypto/algo/argon2id", "Argon2id hash with its own salt per password", "The users table", "Argon2id; upgraded at sign-in if the settings are raised", [occ("src/auth/password.ts", "export function hashPassword")])
material("crypto/mat/temporary-password", "Temporary passwords", "password", 80, "crypto/algo/csprng", "16 characters from a 31-character alphabet (about 79 bits), single use, expire (30 minutes for a reset)", "Hash only, in the password reset table", "Argon2id; spent on first use", [occ("src/auth/temporary.ts", "const ALPHABET")])
material("crypto/mat/evidence-names", "Evidence storage names", "other", 128, "crypto/algo/csprng", "128 random bits as the stored file name, so a name cannot be guessed or chosen by a person", "The evidence folder", "Not secret; unguessable", [occ("src/lib/files.ts", "randomBytes(16)")])
material("crypto/mat/release-key", "Release signing public key", "public-key", 256, "crypto/algo/ed25519", "Offset Security's release key; the private half is not in the product or the repository", "Compiled into the product (update/release.ts)", "Public by nature", [occ("src/update/release.ts", "TRUSTED_KEYS")])
material("crypto/mat/mail-password", "Mail server password and certificate .pfx passphrase", "password", 0, "crypto/algo/aes-256-gcm", "Stored encrypted so a backup or a copy of the database does not reveal them", "The settings table (v1:iv:tag:ciphertext)", "AES-256-GCM under FIELD_ENC_KEY", [occ("src/lib/secrets.ts", "export function encryptSecret")])
material("crypto/mat/server-private-key", "Server certificate private key", "private-key", 0, "crypto/algo/aes-256-gcm", "From the customer's own certificate; kept on the server so the product can serve HTTPS", "The data folder (an uploaded .pfx passphrase is encrypted)", "Operating-system file permissions; disk encryption is the customer's job", [occ("src/tls/certificate.ts", "export function saveUpload")])

# dependencies that provide cryptography
libs = [{"type": "library", "bom-ref": "lib/node-crypto", "name": "Node.js crypto and tls (OpenSSL " + node["openssl"] + ")", "version": node["node"], "description": "Provides AES-GCM, HMAC, SHA-256, Ed25519, the random generator and TLS"},
        {"type": "library", "bom-ref": "lib/argon2", "name": "argon2", "version": next(p["version"] for p in npm if p["name"] == "argon2"), "description": "Native Argon2 implementation used for password hashing"},
        {"type": "library", "bom-ref": "lib/nodemailer", "name": "nodemailer", "version": next(p["version"] for p in npm if p["name"] == "nodemailer"), "description": "SMTP client; TLS to the mail server"}]
cbom = {
    "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
    "metadata": {"timestamp": NOW,
                 "tools": {"components": [{"type": "application", "name": "offset-cbom-generator", "version": "1", "description": "Written from the source code and the shipped Node.js runtime"}]},
                 "component": {"type": "application", "bom-ref": app_ref, "name": NAME, "version": VERSION, "supplier": {"name": "Offset Security"},
                               "properties": [{"name": "offset:source-commit", "value": COMMIT}, {"name": "offset:scope", "value": "Every use of cryptography in the product's own code, the keys and secrets it handles, and the protocols it speaks. Crypto inside third-party packages is only named as a library"}]}},
    "components": libs + crypto,
}
if missing: sys.exit("The CBOM names source lines that are not there:\n  " + "\n  ".join(missing))
json.dump(cbom, io.open(OUT + f"cbom-offset-{PRODUCT}-{VERSION}.cdx.json", "w", encoding="utf-8"), indent=2, ensure_ascii=False)
print("CBOM assets:", len(crypto), collections.Counter(c["cryptoProperties"]["assetType"] for c in crypto))
