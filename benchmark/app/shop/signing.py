"""Signed invoices and messages for suppliers."""

import rsa as simple_rsa
from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

KEY_BITS = 1024


def supplier_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)  # BAD KS010


def courier_key():
    return RSA.generate(1024)  # BAD KS010


def seal(public_key, secret):
    return public_key.encrypt(secret, padding.PKCS1v15())  # BAD KS010


def seal_simple(public_key, secret):
    return simple_rsa.encrypt(secret, public_key)  # BAD KS010


def sign_invoice(private_key, invoice):
    return private_key.sign(invoice, padding.PKCS1v15(), hashes.SHA1())  # BAD KS010


def textbook(message, exponent, modulus):
    return pow(int.from_bytes(message, "big"), exponent, modulus)  # BAD KS010


def strong_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def curve_key():
    return ec.generate_private_key(ec.SECP256R1())


def modern_key():
    return ed25519.Ed25519PrivateKey.generate()


def seal_well(public_key, secret):
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    return public_key.encrypt(secret, oaep)


def sign_well(private_key, invoice):
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    return private_key.sign(invoice, pss, hashes.SHA256())


def sign_curve(private_key, invoice):
    return private_key.sign(invoice, ec.ECDSA(hashes.SHA256()))
