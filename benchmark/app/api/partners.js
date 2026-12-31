const https = require('https');
const tls = require('tls');
const axios = require('axios');
const fs = require('fs');

const agent = new https.Agent({ rejectUnauthorized: false }); // BAD KS008

exports.stock = (sku) => axios.get(`https://stock.partner.invalid/${sku}`, { httpsAgent: agent });

exports.connect = (host) => tls.connect({ host, port: 443, checkServerIdentity: () => undefined }); // BAD KS008

exports.oldServer = (host) => tls.connect({ host, port: 443, minVersion: 'TLSv1' }); // BAD KS008

if (process.env.PARTNER_MODE === 'legacy') {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'; // BAD KS008
}

const strict = new https.Agent({ ca: fs.readFileSync('/etc/ssl/partner-ca.pem'), rejectUnauthorized: true });
exports.orders = () => axios.get('https://orders.partner.invalid', { httpsAgent: strict });
exports.modern = (host) => tls.connect({ host, port: 443, minVersion: 'TLSv1.2' });
