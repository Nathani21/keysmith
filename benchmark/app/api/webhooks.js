const crypto = require('crypto');

function signatureOf(body) {
  return crypto.createHmac('sha256', process.env.WEBHOOK_SECRET).update(body).digest('hex');
}

exports.payment = (req, res) => {
  const expected = signatureOf(req.rawBody);
  if (req.headers['x-signature'] !== expected) { // BAD KS006
    return res.status(403).end();
  }
  res.sendStatus(200);
};

exports.checkApiKey = (req, res, next) => {
  if (req.get('x-api-key') === process.env.API_KEY) return next(); // BAD KS006
  res.sendStatus(401);
};

exports.checkCsrf = (req, res, next) => {
  if (req.body.csrfToken != req.session.csrfToken) return res.sendStatus(400); // BAD KS006
  next();
};

exports.shipping = (req, res) => {
  const expected = Buffer.from(signatureOf(req.rawBody));
  const given = Buffer.from(req.get('x-signature') ?? '');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    return res.sendStatus(403);
  }
  res.sendStatus(200);
};

exports.hasKey = (apiKey) => apiKey !== undefined && apiKey !== '';
exports.isBearer = (tokenType) => tokenType === 'Bearer';
