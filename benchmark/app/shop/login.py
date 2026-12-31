"""Tokens for the mobile app."""

import datetime
import os

import jwt

SECRET = os.environ["JWT_SECRET"]
PUBLIC_KEY = os.environ["PROVIDER_PUBLIC_KEY"]


def make_token(user):
    return jwt.encode({"sub": user.id, "role": user.role}, SECRET, algorithm="HS256")  # BAD KS009


def make_guest_token():
    claims = {"sub": "guest"}
    return jwt.encode(claims, "guest-token-key", algorithm="HS256")  # BAD KS005 KS009


def who_is(token):
    return jwt.decode(token, options={"verify_signature": False})["sub"]  # BAD KS009


def who_is_partner(token):
    return jwt.decode(token, PUBLIC_KEY, algorithms=["RS256", "HS256"])  # BAD KS009


def who_was(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"], options={"verify_exp": False})  # BAD KS009


def from_header(token):
    header = jwt.get_unverified_header(token)
    return jwt.decode(token, SECRET, algorithms=[header["alg"]])  # BAD KS009


def make_token_well(user):
    expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=15)
    return jwt.encode({"sub": user.id, "exp": expires}, SECRET, algorithm="HS256")


def make_token_in_steps(user):
    claims = {"sub": user.id}
    claims["exp"] = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=15)
    return jwt.encode(claims, SECRET, algorithm="HS256")


def read_token(token):
    return jwt.decode(token, SECRET, algorithms=["HS256"])


def key_id(token):
    return jwt.get_unverified_header(token)["kid"]
