import JSEncrypt from 'jsencrypt';

export function sealCard(publicKey, card) {
  const box = new JSEncrypt();
  box.setPublicKey(publicKey);
  return box.encrypt(card); // BAD KS010
}

export async function strongKey() {
  return crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function newCardKey() {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
