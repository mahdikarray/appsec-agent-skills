const signingSecret = process.env.JWT_SECRET || 'dev-fallback-secret';

export function verifyUnsafe(jwt, token) {
  const decoded = jwt.decode(token);
  jwt.verify(token, signingSecret);
  jwt.verify(token, signingSecret, { algorithms: ['none', 'HS256'] });
  jwt.verify(token, signingSecret, { algorithms: ['HS256'], ignoreExpiration: true });
  return decoded;
}
