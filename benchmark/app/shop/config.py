"""Settings for the shop."""

import os

DEBUG = os.environ.get("DEBUG") == "1"
DATABASE_URL = os.environ["DATABASE_URL"]
SECRET_KEY = "corner-shop-2021-secret"  # BAD KS005
SESSION_SECRET = os.environ.get("SESSION_SECRET", "changeme-please")  # BAD KS005
MAIL_PASSWORD = os.environ["MAIL_PASSWORD"]
PASSWORD_MIN_LENGTH = 12
PASSWORD_RESET_URL = "https://shop.invalid/reset"
SECRET_KEY_FILE = "/run/secrets/shop_key"
API_KEY_HEADER = "X-Api-Key"
JWT_ALGORITHM = "HS256"
KDF_ROUNDS = 5000
