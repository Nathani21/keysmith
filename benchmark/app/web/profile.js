import jwt from 'jsonwebtoken';

export function currentUser(token) {
  const claims = jwt.decode(token); // BAD KS009
  return { id: claims.sub, isAdmin: claims.role === 'admin' };
}
