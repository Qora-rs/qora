import data from '../../data/traefik-2026-11-30.json';

export function GET() {
  return new Response(JSON.stringify(data, null, 2) + '\n', {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}
