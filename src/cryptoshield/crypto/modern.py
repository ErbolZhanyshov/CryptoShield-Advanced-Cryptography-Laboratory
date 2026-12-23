"""Modern cryptographic primitives used by CryptoShield."""
import base64
import binascii
import hashlib
import hmac
import json
import os
from typing import Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITERATIONS = 600_000
MAGIC = b"CSHY2"
HYBRID_VERSION = 2
HYBRID_ALGORITHM = "AES-256-GCM + RSA-OAEP-SHA256 + RSA-PSS-SHA256"
HYBRID_AAD = b"CryptoShield-hybrid-v2"
TEXT_AAD = b"CryptoShield-text-v1"
MAX_HYBRID_PACKAGE_BYTES = 256 * 1024 * 1024  # 256 MiB safety bound
REQUIRED_HYBRID_FIELDS = frozenset(
    {"version", "algorithm", "nonce", "wrapped_key", "ciphertext", "signature"}
)


def _derive(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Parola boş olamaz.")
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, ITERATIONS, 32)


def _b64_decode_strict(value: object, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValueError(f"Geçersiz veya eksik Base64 alanı: {field_name}.")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Alanın Base64 kodlaması geçersiz: {field_name}.") from exc


def aes_encrypt_text(text: str, password: str) -> str:
    salt = os.urandom(16)
    nonce = os.urandom(12)
    ciphertext = AESGCM(_derive(password, salt)).encrypt(
        nonce, text.encode("utf-8"), TEXT_AAD
    )
    return "CS1:" + base64.b64encode(salt + nonce + ciphertext).decode("ascii")


def aes_decrypt_text(token: str, password: str) -> str:
    if not isinstance(token, str) or not token.startswith("CS1:"):
        raise ValueError("Geçersiz CryptoShield metin biçimi (CS1: öneki bekleniyor).")
    try:
        raw = base64.b64decode(token[4:], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("CS1 belirtecinde geçersiz Base64 verisi.") from exc
    if len(raw) < 44:
        raise ValueError("Şifreli veri eksik veya kesilmiş.")
    return (
        AESGCM(_derive(password, raw[:16]))
        .decrypt(raw[16:28], raw[28:], TEXT_AAD)
        .decode("utf-8")
    )


def generate_rsa_keypair(bits: int = 2048) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    if bits not in (2048, 3072, 4096):
        raise ValueError("RSA anahtar uzunluğu 2048, 3072 veya 4096 bit olmalıdır.")
    private = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    return private, private.public_key()


def public_key_fingerprint(public_key: rsa.RSAPublicKey) -> str:
    """Return colon-separated SHA-256 fingerprint of the DER-encoded SPKI public key."""
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(der).digest()
    return ":".join(f"{byte:02x}" for byte in digest)


def export_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def export_private_key(private_key: rsa.RSAPrivateKey, password: str) -> bytes:
    if not password:
        raise ValueError("Özel anahtarı dışa aktarmak için koruma parolası gereklidir.")
    return private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    )


def load_public_key(data: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("PEM verisinde RSA açık anahtarı bulunamadı.")
    return key


def load_private_key(data: bytes, password: str) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(
        data, password=password.encode("utf-8") if password else None
    )
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("PEM verisinde RSA özel anahtarı bulunamadı.")
    return key


def rsa_oaep_encrypt(message: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.encrypt(
        message,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def rsa_oaep_decrypt(ciphertext: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def sign(data: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.sign(
        data,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_signature(data: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
    try:
        public_key.verify(
            signature,
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def hybrid_encrypt(
    data: bytes, recipient_public: rsa.RSAPublicKey, sender_private: rsa.RSAPrivateKey
) -> bytes:
    """AES-GCM encrypts data; RSA-OAEP wraps the AES key; RSA-PSS signs the package payload."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Hibrit şifreleme girdisi bayt (bytes) olmalıdır.")
    if len(data) > MAX_HYBRID_PACKAGE_BYTES:
        raise ValueError("Girdi verisi desteklenen azami paket boyutunu aşıyor.")
    if not isinstance(recipient_public, rsa.RSAPublicKey):
        raise TypeError("Alıcı anahtarı bir RSA açık anahtarı olmalıdır.")
    if not isinstance(sender_private, rsa.RSAPrivateKey):
        raise TypeError("Gönderici anahtarı bir RSA özel anahtarı olmalıdır.")

    aes_key = os.urandom(32)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, bytes(data), HYBRID_AAD)
    wrapped_key = rsa_oaep_encrypt(aes_key, recipient_public)
    payload = {
        "version": HYBRID_VERSION,
        "algorithm": HYBRID_ALGORITHM,
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped_key": base64.b64encode(wrapped_key).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["signature"] = base64.b64encode(sign(canonical, sender_private)).decode("ascii")
    packed = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(packed) > MAX_HYBRID_PACKAGE_BYTES:
        raise ValueError("Kodlanmış paket desteklenen azami boyutu aşıyor.")
    return MAGIC + len(packed).to_bytes(4, "big") + packed


def hybrid_decrypt(
    package: bytes, recipient_private: rsa.RSAPrivateKey, sender_public: rsa.RSAPublicKey
) -> bytes:
    if not isinstance(package, (bytes, bytearray)):
        raise TypeError("Hibrit paket bayt (bytes) olmalıdır.")
    if len(package) > MAX_HYBRID_PACKAGE_BYTES:
        raise ValueError("Paket desteklenen azami boyutu aşıyor.")
    if len(package) < 9 or not package.startswith(MAGIC):
        raise ValueError("Geçersiz CryptoShield hibrit paket başlığı.")
    size = int.from_bytes(package[5:9], "big")
    if size <= 0 or size > MAX_HYBRID_PACKAGE_BYTES or size != len(package) - 9:
        raise ValueError("Paket uzunluğu tutarsız veya dosya bozulmuş.")
    if not isinstance(recipient_private, rsa.RSAPrivateKey):
        raise TypeError("Alıcı anahtarı bir RSA özel anahtarı olmalıdır.")
    if not isinstance(sender_public, rsa.RSAPublicKey):
        raise TypeError("Gönderici anahtarı bir RSA açık anahtarı olmalıdır.")

    try:
        payload = json.loads(bytes(package[9:]).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("Hibrit paket JSON yükü bozuk.") from exc

    if not isinstance(payload, dict):
        raise ValueError("Hibrit paket yükü bir JSON nesnesi olmalıdır.")
    missing = REQUIRED_HYBRID_FIELDS - payload.keys()
    if missing:
        raise ValueError(f"Hibrit pakette zorunlu alanlar eksik: {', '.join(sorted(missing))}.")
    if payload.get("version") != HYBRID_VERSION:
        raise ValueError(f"Desteklenmeyen hibrit paket sürümü: {payload.get('version')!r}.")
    if payload.get("algorithm") != HYBRID_ALGORITHM:
        raise ValueError(f"Desteklenmeyen hibrit paket algoritması: {payload.get('algorithm')!r}.")

    signature = _b64_decode_strict(payload.pop("signature"), "signature")
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if not verify_signature(canonical, signature, sender_public):
        raise InvalidSignature("Paket imzası geçersiz.")

    wrapped_key = _b64_decode_strict(payload["wrapped_key"], "wrapped_key")
    nonce = _b64_decode_strict(payload["nonce"], "nonce")
    ciphertext = _b64_decode_strict(payload["ciphertext"], "ciphertext")
    if len(nonce) != 12:
        raise ValueError("Geçersiz AES-GCM nonce uzunluğu (12 bayt bekleniyor).")

    aes_key = rsa_oaep_decrypt(wrapped_key, recipient_private)
    if len(aes_key) != 32:
        raise ValueError("Çözülen AES anahtar uzunluğu geçersiz (32 bayt bekleniyor).")
    return AESGCM(aes_key).decrypt(nonce, ciphertext, HYBRID_AAD)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_sha256(message: str, secret: str) -> str:
    if not secret:
        raise ValueError("HMAC gizli anahtarı boş olamaz.")
    return hmac.new(secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_hmac(message: str, secret: str, expected: str) -> bool:
    computed = hmac_sha256(message, secret)
    candidate = expected.strip().lower()
    if len(candidate) != 64:
        return False
    return hmac.compare_digest(computed, candidate)


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
