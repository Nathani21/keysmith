import jwt from 'jsonwebtoken';
import { SignJWT, jwtVerify } from 'jose';

const secret = process.env.JWT_SECRET!;

export function makeToken(user: { id: string; role: string }) {
  return jwt.sign({ sub: user.id, role: user.role }, secret); // BAD KS009
}

export function makeGuestToken() {
  return jwt.sign({ sub: 'guest' }, 'guest-token-key', { expiresIn: '1h' }); // BAD KS005
}

export function readLoose(token: string) {
  return jwt.verify(token, secret, { algorithms: ['HS256', 'none'] as jwt.Algorithm[] }); // BAD KS009
}

export function readMixed(token: string, publicKey: string) {
  return jwt.verify(token, publicKey, { algorithms: ['RS256', 'HS256'] }); // BAD KS009
}

export function readOld(token: string) {
  return jwt.verify(token, secret, { algorithms: ['HS256'], ignoreExpiration: true }); // BAD KS009
}

export async function makeJose(id: string) {
  return new SignJWT({ sub: id }) // BAD KS009
    .setProtectedHeader({ alg: 'HS256' })
    .sign(new TextEncoder().encode(secret));
}

export function makeTokenWell(user: { id: string }) {
  return jwt.sign({ sub: user.id }, secret, { algorithm: 'HS256', expiresIn: '15m' });
}

export function readToken(token: string) {
  return jwt.verify(token, secret, { algorithms: ['HS256'] });
}

export async function makeJoseWell(id: string) {
  return new SignJWT({ sub: id })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime('15m')
    .sign(new TextEncoder().encode(secret));
}

export async function readJose(token: string) {
  return jwtVerify(token, new TextEncoder().encode(secret), { algorithms: ['HS256'] });
}
