const ALLOWED_ORIGINS = new Set(['https://app.example.com']);

export function configureWeb(app, cors) {
  app.use(
    cors({
      origin(origin, callback) {
        callback(null, Boolean(origin && ALLOWED_ORIGINS.has(origin)));
      },
      credentials: true,
    })
  );
  app.use((req, res, next) => {
    res.cookie('sid', 'abc', { httpOnly: true, secure: true, sameSite: 'lax' });
    next();
  });
}
