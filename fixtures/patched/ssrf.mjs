const ALLOWED_HOSTS = new Set(['api.example.com']);

export async function fetchPartnerStatus(pathSegment) {
  const endpoint = new URL(`/v1/${encodeURIComponent(pathSegment)}`, 'https://api.example.com');
  if (endpoint.protocol !== 'https:' || !ALLOWED_HOSTS.has(endpoint.hostname)) {
    throw new Error('Disallowed destination');
  }
  return fetch(endpoint.toString(), { redirect: 'manual' });
}
