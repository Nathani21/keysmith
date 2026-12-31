# Benchmark results

Written by `python benchmark/run.py`. Do not edit by hand.

| Rule | Planted | Found | Missed | False alarms |
|---|---|---|---|---|
| KS001 | 6 | 4 | 2 | 0 |
| KS002 | 11 | 7 | 4 | 0 |
| KS003 | 6 | 6 | 0 | 0 |
| KS004 | 6 | 5 | 1 | 0 |
| KS005 | 8 | 7 | 1 | 0 |
| KS006 | 8 | 6 | 2 | 0 |
| KS007 | 10 | 8 | 2 | 0 |
| KS008 | 11 | 11 | 0 | 0 |
| KS009 | 12 | 12 | 0 | 0 |
| KS010 | 10 | 9 | 1 | 0 |
| **All** | 88 | 75 | 13 | 0 |

## Missed

- KS001 `api/users.ts:10`: `export const hashPin = (pin: string) => crypto.createHash('sha1').update(pin).digest('hex');`
- KS001 `shop/users.py:30`: `h = hashlib.new("sha1")`
- KS002 `api/tokens.ts:27`: `return Buffer.from(`${user.id}:${Date.now()}`).toString('base64');`
- KS002 `shop/tokens.py:30`: `code = "%06d" % random.randrange(10**6)`
- KS002 `shop/tokens.py:35`: `user.api_key = uuid.uuid1().hex`
- KS002 `shop/tokens.py:40`: `stamp = hashlib.md5(f"{user.email}{time.time()}".encode()).hexdigest()`
- KS004 `shop/storage.py:51`: `return self.box.encrypt(self.nonce, data, None)`
- KS005 `api/config.ts:2`: `export const jwtSecret = 'corner-shop-jwt-secret';`
- KS006 `api/users.ts:20`: `return hashPasswordOld(password) === user.passwordHash;`
- KS006 `shop/users.py:26`: `return candidate == user["password_hash"]`
- KS007 `api/users.ts:28`: `return bcrypt.hash(password, saltRounds);`
- KS007 `shop/users.py:45`: `return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, config.KDF_ROUNDS)`
- KS010 `shop/signing.py:32`: `return pow(int.from_bytes(message, "big"), exponent, modulus)`

## False alarms

None.
