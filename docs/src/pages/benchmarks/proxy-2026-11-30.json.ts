import data from '../../data/proxy-2026-11-30.json';

export function GET() {
  return new Response(JSON.stringify(data) + '\n', {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
}
