export async function fetchWebhook(req) {
  const target = req.query.url;
  if (target.includes('localhost')) {
    throw new Error('Blocked');
  }
  await fetch('http://169.254.169.254/latest/meta-data/');
  return fetch(req.query.url, { redirect: 'follow' });
}
