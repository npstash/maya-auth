"""The cryptography of the vault: the key files, the entries, the entry IDs and the fingerprints.

The functions import the parts of the cryptography package only when they need them.
"""

from __future__ import annotations

import hmac
from base64 import b64decode, b64encode
from hashlib import sha256
from pathlib import Path
from secrets import token_bytes

from cryptography.hazmat.primitives.asymmetric import padding, rsa

from maya_creds.vault.errors import CredentialError
from maya_creds.vault.model import ID_HEX

HEADER = b"Salted__"      # openssl enc marks a salted file with this
ITERATIONS = 10_000       # the default of `openssl enc -pbkdf2`
KEY_BITS = 3072


def _derive(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    """Key and IV exactly as `openssl enc -aes-256-cbc -pbkdf2` derives them."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
    material = PBKDF2HMAC(algorithm=hashes.SHA256(), length=48, salt=salt,
                          iterations=ITERATIONS).derive(passphrase.encode())
    return material[:32], material[32:]


def encrypt(data: bytes, passphrase: str) -> bytes:
    """`openssl enc -aes-256-cbc -pbkdf2` output: HEADER, salt, then the ciphertext. For master.enc.key."""
    from cryptography.hazmat.primitives import padding as pkcs7
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    salt = token_bytes(8)
    key, iv = _derive(passphrase, salt)
    pad = pkcs7.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return HEADER + salt + enc.update(pad.update(data) + pad.finalize()) + enc.finalize()


def decrypt(data: bytes, passphrase: str, what: str = "vault") -> bytes:
    """The other direction. CBC has no MAC. Thus a wrong key and a damaged file both
    give a padding failure, or bytes that do not parse."""
    from cryptography.hazmat.primitives import padding as pkcs7
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if not data.startswith(HEADER) or len(data) < 32 or (len(data) - len(HEADER) - 8) % 16:
        raise CredentialError(f"{what} is corrupted: not an openssl enc -aes-256-cbc file")
    key, iv = _derive(passphrase, data[8:16])
    try:
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        unpad = pkcs7.PKCS7(128).unpadder()
        return unpad.update(dec.update(data[16:]) + dec.finalize()) + unpad.finalize()
    except ValueError as exc:
        raise CredentialError(f"could not decrypt the {what} - wrong key or corrupted file") from exc


def _subkey(master: str, info: bytes) -> bytes:
    """A 256-bit key, derived from the master key with HKDF-SHA256."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(b64decode(master))


def entry_id(master: str, name: str) -> str:
    """The ID of an entry: HMAC-SHA256 of the name, keyed with a key from the master key."""
    return hmac.new(_subkey(master, b"credstore entry id"), name.encode(), sha256).hexdigest()[:ID_HEX]


def seal(master: str, name: str, eid: str, plain: bytes) -> str:
    """AES-256-GCM with a key from the master key and the name. The ID is the associated data."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = token_bytes(12)
    key = _subkey(master, b"credstore entry key\0" + name.encode())
    return b64encode(nonce + AESGCM(key).encrypt(nonce, plain, eid.encode())).decode()


def unseal(master: str, name: str, eid: str, data: str) -> bytes:
    """The plaintext of an entry. A wrong key or a damaged entry is an error."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key = _subkey(master, b"credstore entry key\0" + name.encode())
    try:
        raw = b64decode(data)
        return AESGCM(key).decrypt(raw[:12], raw[12:], eid.encode())
    except (InvalidTag, ValueError) as exc:
        raise CredentialError(f"entry {eid} cannot be decrypted - wrong key or damaged vault.json") from exc


def revision(record: dict[str, str]) -> str:
    """Changes with each write of the entry. An edit file keeps it, sync compares it."""
    return sha256(record["data"].encode()).hexdigest()[:16]


def read_key(data: bytes, path: Path) -> str:
    """The master key as `openssl enc -pass file:` reads it: the first line of the file."""
    try:
        key = data.decode("utf-8").split("\n", 1)[0].strip()
    except UnicodeDecodeError:
        key = ""
    if not key:
        raise CredentialError(f"{path} does not hold a usable master key")
    return key


def new_master_key() -> str:
    """256 random bits in one line of base64: `openssl -pass file:` can read it."""
    return b64encode(token_bytes(32)).decode()


def oaep() -> padding.OAEP:
    """RSA-OAEP with SHA-256, as `openssl pkeyutl -pkeyopt rsa_oaep_md:sha256` reads it."""
    from cryptography.hazmat.primitives import hashes
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def public_pem(private: rsa.RSAPrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization as s
    return private.public_key().public_bytes(s.Encoding.PEM, s.PublicFormat.SubjectPublicKeyInfo)


def load_public(path: Path) -> rsa.RSAPublicKey:
    """The RSA public key of `path`. A key of less than KEY_BITS bits is an error."""
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    try:
        key = load_pem_public_key(path.read_bytes())
    except (OSError, ValueError) as exc:
        raise CredentialError(f"{path} is not a usable public key") from exc
    if not isinstance(key, rsa.RSAPublicKey) or key.key_size < KEY_BITS:
        raise CredentialError(f"{path} is not an RSA key of {KEY_BITS} bits or more")
    return key


def fingerprint(public: bytes) -> str:
    """SHA-256 of the DER public key, as
    `openssl pkey -pubin -in X.pub -outform DER | openssl dgst -sha256 -binary | base64`."""
    from cryptography.hazmat.primitives import serialization as s
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    der = load_pem_public_key(public).public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)
    return "SHA256:" + b64encode(sha256(der).digest()).decode().rstrip("=")


def admin_key(pem: bytes) -> rsa.RSAPrivateKey:
    """The admin private key of its PEM text."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    try:
        key = load_pem_private_key(pem, None)
    except (ValueError, TypeError) as exc:
        raise CredentialError("admin.enc.key holds a damaged admin key") from exc
    if not isinstance(key, rsa.RSAPrivateKey):
        raise CredentialError("admin.enc.key holds a damaged admin key")
    return key


def new_private_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
