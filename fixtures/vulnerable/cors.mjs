export function configureWeb(app, cors) {
  app.use(cors({ origin: true, credentials: true }));
  app.use((req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', req.headers.origin);
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.cookie('sid', 'abc', { httpOnly: false, sameSite: 'none' });
    next();
  });
}
