"""Reset links, invitations, coupons and sessions."""

import hashlib
import random
import secrets
import string
import time
import uuid
from random import choice, randint

SESSION_IDS = {}


def reset_token():
    return "".join(random.choice(string.ascii_letters) for _ in range(32))  # BAD KS002


def one_time_code():
    otp = randint(100000, 999999)  # BAD KS002
    return str(otp)


def new_session(user_id):
    session_id = hashlib.sha256(str(random.random()).encode()).hexdigest()  # BAD KS002
    SESSION_IDS[session_id] = user_id
    return session_id


def invite(email):
    code = "%06d" % random.randrange(10**6)  # BAD KS002
    return f"https://shop.invalid/join?email={email}&invite={code}"


def api_key_for(user):
    user.api_key = uuid.uuid1().hex  # BAD KS002
    return user.api_key


def reset_link(user):
    stamp = hashlib.md5(f"{user.email}{time.time()}".encode()).hexdigest()  # BAD KS002
    return f"https://shop.invalid/reset?token={stamp}"


def good_reset_token():
    return secrets.token_urlsafe(32)


def good_code():
    return f"{secrets.randbelow(10**6):06d}"


def good_password(length=20):
    pick = random.SystemRandom()
    return "".join(pick.choice(string.ascii_letters + string.digits) for _ in range(length))


def featured(products):
    return random.sample(products, k=min(3, len(products)))


def order_number():
    return f"{int(time.time())}-{randint(100, 999)}"


def greeting():
    return choice(["Hello", "Welcome back", "Good to see you"])


def retry_delay(attempt):
    return 2**attempt + random.random()


def request_id():
    return str(uuid.uuid4())


def token_count(text):
    return len(text.split()) + random.randint(0, 0)
