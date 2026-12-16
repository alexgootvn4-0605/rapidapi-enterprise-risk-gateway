import { routeRequest } from './worker.mjs';

async function test() {
  for (const url of [
    'https://api.local/health',
    'https://api.local/v1/cisa-kev?limit=2',
    'https://api.local/v1/clinical-trials?condition=oncology&limit=2',
    'https://api.local/v1/federal-register?q=ai&limit=2',
    'https://api.local/v1/fda-recalls?category=drug&limit=2',
    'https://api.local/v1/crypto-markets?limit=2',
  ]) {
    const res = await routeRequest(new Request(url), { PUBLIC_DEMO_MODE: 'true' });
    const data = await res.json();
    console.log(res.status, new URL(url).pathname, JSON.stringify(data).slice(0, 150));
    if (res.status !== 200) throw new Error(`Failed ${url}: ${res.status}`);
  }
  const unauth = await routeRequest(new Request('https://api.local/v1/cisa-kev'), {
    RAPIDAPI_PROXY_SECRET: 'secret',
    PUBLIC_DEMO_MODE: 'false',
  });
  if (unauth.status !== 401) throw new Error(`Expected 401, got ${unauth.status}`);
  console.log('API3_AUTH_GATE_401=PASS');
}
test().catch((e) => { console.error(e); process.exit(1); });
