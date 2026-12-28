export function verifyStrict(jwt, token, publicKey) {
  const issuer = process.env.JWT_ISSUER;
  const audience = process.env.JWT_AUDIENCE;
  if (!issuer || !audience) {
    throw new Error('Missing JWT issuer or audience configuration');
  }
  return jwt.verify(token, publicKey, {
    algorithms: ['RS256'],
    issuer,
    audience,
    clockTolerance: 15,
  });
}
