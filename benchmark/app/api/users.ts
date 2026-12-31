import crypto from 'node:crypto';
import bcrypt from 'bcrypt';
import argon2 from 'argon2';
import { saltRounds } from './config';

export function hashPasswordOld(password: string): string {
  return crypto.createHash('md5').update(password).digest('hex'); // BAD KS001
}

export const hashPin = (pin: string) => crypto.createHash('sha1').update(pin).digest('hex'); // BAD KS001

export function hashSalted(password: string, salt: string) {
  const hash = crypto.createHash('sha256'); // BAD KS001
  hash.update(salt);
  hash.update(password);
  return hash.digest('hex');
}

export function signInOld(user: { passwordHash: string }, password: string): boolean {
  return hashPasswordOld(password) === user.passwordHash; // BAD KS006
}

export async function quick(password: string) {
  return bcrypt.hash(password, 5); // BAD KS007
}

export async function fromSettings(password: string) {
  return bcrypt.hash(password, saltRounds); // BAD KS007
}

export function derive(password: string, salt: Buffer) {
  return crypto.pbkdf2Sync(password, salt, 1000, 32, 'sha256'); // BAD KS007
}

export function deriveShared(password: string) {
  return crypto.scryptSync(password, 'corner-shop', 32); // BAD KS007
}

export async function light(password: string) {
  return argon2.hash(password, { memoryCost: 1024, timeCost: 1 }); // BAD KS007
}

export async function hashPassword(password: string) {
  return argon2.hash(password);
}

export async function signIn(user: { hash: string }, password: string) {
  return argon2.verify(user.hash, password);
}

export async function hashWithBcrypt(password: string) {
  return bcrypt.hash(password, 12);
}

export function deriveWell(password: string) {
  const salt = crypto.randomBytes(16);
  return { salt, key: crypto.pbkdf2Sync(password, salt, 600_000, 32, 'sha256') };
}

export function avatar(email: string) {
  return crypto.createHash('md5').update(email.trim().toLowerCase()).digest('hex');
}

export function etag(body: Buffer) {
  return crypto.createHash('sha1').update(body).digest('base64');
}

export function confirmPassword(password: string, confirm: string) {
  if (password !== confirm) throw new Error('the passwords are different');
}
