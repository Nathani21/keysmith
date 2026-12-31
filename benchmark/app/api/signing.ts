import crypto from 'node:crypto';

export const supplierKeys = () => crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // BAD KS010

export function seal(key: string, secret: Buffer) {
  return crypto.publicEncrypt({ key, padding: crypto.constants.RSA_PKCS1_PADDING }, secret); // BAD KS010
}

export function signInvoice(invoice: string, privateKey: string) {
  return crypto.createSign('RSA-SHA1').update(invoice).sign(privateKey, 'base64'); // BAD KS010
}

export const strongKeys = () => crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });
export const curveKeys = () => crypto.generateKeyPairSync('ed25519');

export function sealWell(key: string, secret: Buffer) {
  return crypto.publicEncrypt({ key, oaepHash: 'sha256' }, secret);
}

export function signWell(invoice: string, privateKey: string) {
  return crypto.createSign('RSA-SHA256').update(invoice).sign(privateKey, 'base64');
}
