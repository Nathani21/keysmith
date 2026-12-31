import { randomBytes, randomInt, randomUUID } from 'node:crypto';

export function resetToken(): string {
  return Math.random().toString(36).slice(2); // BAD KS002
}

export function createOtp() {
  const otp = Math.floor(100000 + Math.random() * 900000); // BAD KS002
  return otp.toString();
}

export function sessionId(): string {
  let id = '';
  const letters = 'abcdefghijklmnopqrstuvwxyz0123456789';
  for (let i = 0; i < 32; i++) {
    id += letters.charAt(Math.floor(Math.random() * letters.length)); // BAD KS002
  }
  return id;
}

export const invite = (email: string) => ({
  email,
  inviteCode: Math.random().toString(16).slice(2, 10), // BAD KS002
});

export function apiKey(user: { id: number }) {
  return Buffer.from(`${user.id}:${Date.now()}`).toString('base64'); // BAD KS002
}

export const goodToken = () => randomBytes(32).toString('base64url');
export const goodOtp = () => randomInt(100000, 1000000).toString();
export const requestId = () => randomUUID();

export function shuffle<T>(items: T[]): T[] {
  return [...items].sort(() => Math.random() - 0.5);
}

export function jitter(ms: number) {
  return ms + Math.random() * 100;
}

export function pickBanner(banners: string[]) {
  return banners[Math.floor(Math.random() * banners.length)];
}

export function tokenExpired(token: { expires: number }) {
  return token.expires < Date.now();
}
