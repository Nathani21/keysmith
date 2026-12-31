"""Encrypting invoices and customer notes."""

import os

from Crypto.Cipher import AES, DES3
from Crypto.Util.Padding import pad
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = os.environ["STORAGE_KEY"].encode()
IV = b"0123456789abcdef"  # BAD KS004
NOTES_KEY = b"sixteen byte key"  # BAD KS005


def encrypt_invoice(data):
    return AES.new(KEY, AES.MODE_ECB).encrypt(pad(data, 16))  # BAD KS003


def encrypt_card(data):
    cipher = Cipher(algorithms.AES(KEY), modes.ECB())  # BAD KS003
    encryptor = cipher.encryptor()
    return encryptor.update(data) + encryptor.finalize()


def encrypt_legacy(data):
    return DES3.new(KEY[:24], DES3.MODE_CBC, os.urandom(8)).encrypt(pad(data, 8))  # BAD KS003


def encrypt_note(note):
    cipher = AES.new(NOTES_KEY, AES.MODE_CBC, IV)
    return cipher.encrypt(pad(note.encode(), 16))


def encrypt_backup(data):
    nonce = b"\x00" * 12
    return AESGCM(KEY).encrypt(nonce, data, None)  # BAD KS004


def encrypt_stream(data):
    encryptor = Cipher(algorithms.AES(KEY), modes.CTR(KEY[:16])).encryptor()  # BAD KS004
    return encryptor.update(data)


class Vault:
    def __init__(self):
        self.nonce = os.urandom(12)
        self.box = AESGCM(KEY)

    def lock(self, data):
        return self.box.encrypt(self.nonce, data, None)  # BAD KS004


def lock(data):
    nonce = os.urandom(12)
    return nonce + AESGCM(KEY).encrypt(nonce, data, b"invoice")


def unlock(blob):
    return AESGCM(KEY).decrypt(blob[:12], blob[12:], b"invoice")


def lock_cbc(data):
    iv = os.urandom(16)
    return iv + AES.new(KEY, AES.MODE_CBC, iv).encrypt(pad(data, 16))


def lock_eax(data):
    cipher = AES.new(KEY, AES.MODE_EAX)
    text, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce, text, tag


def lock_simple(data):
    return Fernet(os.environ["FERNET_KEY"]).encrypt(data)
