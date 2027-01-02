const crypto = require('crypto');
const CryptoJS = require('crypto-js');

const key = Buffer.from(process.env.STORAGE_KEY, 'hex');
const iv = Buffer.from('0123456789abcdef'); // BAD KS004

exports.encryptInvoice = (data) => {
  const cipher = crypto.createCipheriv('aes-256-ecb', key, null); // BAD KS003
  return Buffer.concat([cipher.update(data), cipher.final()]);
};

exports.encryptLegacy = (data) => {
  const cipher = crypto.createCipheriv('des-ede3-cbc', key.subarray(0, 24), crypto.randomBytes(8)); // BAD KS003
  return Buffer.concat([cipher.update(data), cipher.final()]);
};

exports.encryptBrowser = (text) =>
  CryptoJS.AES.encrypt(text, CryptoJS.enc.Utf8.parse(process.env.WEB_KEY), { mode: CryptoJS.mode.ECB }); // BAD KS003

exports.encryptNote = (note) => {
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv);
  return cipher.update(note, 'utf8', 'hex') + cipher.final('hex');
};

exports.encryptBackup = (data) => {
  const cipher = crypto.createCipheriv('aes-256-gcm', key, Buffer.alloc(12)); // BAD KS004
  return Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
};

exports.encryptWithWord = (text) => CryptoJS.AES.encrypt(text, 'corner shop').toString(); // BAD KS005

exports.lock = (data) => {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  return Buffer.concat([nonce, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
};

exports.unlock = (blob) => {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, blob.subarray(0, 12), { authTagLength: 16 });
  decipher.setAuthTag(blob.subarray(-16));
  return Buffer.concat([decipher.update(blob.subarray(12, -16)), decipher.final()]);
};
