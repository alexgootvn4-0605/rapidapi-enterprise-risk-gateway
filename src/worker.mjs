import openapiSpec from '../openapi.json' with { type: 'json' };

const UA = 'DevIntelEnterpriseRiskGateway/1.0 (contact: alexgootvn4@gmail.com)';
const CORS_HEADERS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, OPTIONS',
  'access-control-allow-headers': 'Content-Type, Authorization, X-RapidAPI-Proxy-Secret, X-Zyla-Secret',
};

function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length === 0 || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function isAuthorized(request, env = {}) {
  const expectedRapidSecret = env.RAPIDAPI_PROXY_SECRET;
  const expectedZylaSecret = env.ZYLA_API_SECRET;
  if ((!expectedRapidSecret && !expectedZylaSecret) || env.PUBLIC_DEMO_MODE === 'true') {
    return true;
  }
  const rapidSecret = request.headers.get('X-RapidAPI-Proxy-Secret');
  const zylaSecret = request.headers.get('X-Zyla-Secret');
  return (
    (Boolean(expectedRapidSecret) && timingSafeEqual(rapidSecret, expectedRapidSecret)) ||
    (Boolean(expectedZylaSecret) && timingSafeEqual(zylaSecret, expectedZylaSecret))
  );
}

async function fetchJson(url, timeoutMs = 15000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers: { 'User-Agent': UA, Accept: 'application/json' }, signal: ctrl.signal });
    if (!res.ok) throw new Error(`Upstream HTTP ${res.status}`);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
      'cache-control': status === 200 ? 'public, max-age=180' : 'no-store',
    },
  });
}

async function handleCisaKev(url) {
  const q = (url.searchParams.get('q') || '').trim().toLowerCase();
  const ransomwareOnly = url.searchParams.get('ransomware') === 'true';
  const limit = Math.min(100, Math.max(1, Number(url.searchParams.get('limit') || 20)));
  const data = await fetchJson('https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json');
  const items = (data.vulnerabilities || [])
    .filter((v) => {
      if (ransomwareOnly && String(v.knownRansomwareCampaignUse || '').toLowerCase() !== 'known') return false;
      if (q && !`${v.cveID} ${v.vendorProject} ${v.product} ${v.vulnerabilityName}`.toLowerCase().includes(q)) return false;
      return true;
    })
    .sort((a, b) => String(b.dateAdded || '').localeCompare(String(a.dateAdded || '')))
    .slice(0, limit)
    .map((v) => ({
      cveId: v.cveID, vendor: v.vendorProject, product: v.product, name: v.vulnerabilityName,
      dateAdded: v.dateAdded, dueDate: v.dueDate, knownRansomware: v.knownRansomwareCampaignUse,
      cwes: v.cwes || [], requiredAction: v.requiredAction, nvdUrl: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
    }));
  return jsonResponse({ catalogVersion: data.catalogVersion, totalCatalog: data.count, count: items.length, items });
}

async function handleClinicalTrials(url) {
  const condition = (url.searchParams.get('condition') || 'oncology').trim();
  const status = (url.searchParams.get('status') || 'RECRUITING').trim();
  const limit = Math.min(50, Math.max(1, Number(url.searchParams.get('limit') || 15)));
  const params = new URLSearchParams({ 'query.cond': condition, pageSize: String(limit) });
  if (status && status !== 'ALL') params.set('filter.overallStatus', status);
  const data = await fetchJson(`https://clinicaltrials.gov/api/v2/studies?${params.toString()}`);
  const items = (data.studies || []).map((s) => {
    const ps = s.protocolSection || {};
    const idm = ps.identificationModule || {};
    const cc = ps.contactsLocationsModule?.centralContacts?.[0] || null;
    return {
      nctId: idm.nctId, title: idm.briefTitle, status: ps.statusModule?.overallStatus,
      phases: ps.designModule?.phases || [], sponsor: ps.sponsorCollaboratorsModule?.leadSponsor?.name,
      enrollment: ps.designModule?.enrollmentInfo?.count ?? null,
      contactName: cc?.name || null, contactEmail: cc?.email || null,
      studyUrl: `https://clinicaltrials.gov/study/${idm.nctId}`,
    };
  });
  return jsonResponse({ condition, status, count: items.length, items });
}

async function handleFederalRegister(url) {
  const q = (url.searchParams.get('q') || '').trim();
  const docType = (url.searchParams.get('type') || '').trim().toUpperCase();
  const limit = Math.min(50, Math.max(1, Number(url.searchParams.get('limit') || 15)));
  const params = new URLSearchParams({ per_page: String(limit) });
  if (q) params.set('conditions[term]', q);
  if (docType) params.append('conditions[type][]', docType);
  const data = await fetchJson(`https://www.federalregister.gov/api/v1/documents.json?${params.toString()}`);
  const items = (data.results || []).map((r) => ({
    documentNumber: r.document_number, type: r.type, title: r.title, publicationDate: r.publication_date,
    agencies: (r.agencies || []).map((a) => a.name).filter(Boolean),
    htmlUrl: r.html_url, pdfUrl: r.pdf_url || null,
  }));
  return jsonResponse({ count: items.length, items });
}

async function handleFdaRecalls(url) {
  const category = ['drug', 'food', 'device'].includes(url.searchParams.get('category')) ? url.searchParams.get('category') : 'drug';
  const limit = Math.min(50, Math.max(1, Number(url.searchParams.get('limit') || 15)));
  const data = await fetchJson(`https://api.fda.gov/${category}/enforcement.json?limit=${limit}&sort=report_date:desc`);
  const items = (data.results || []).map((r) => ({
    recallNumber: r.recall_number, category, classification: r.classification, status: r.status,
    firm: r.recalling_firm, state: r.state, initiationDate: r.recall_initiation_date,
    reason: r.reason_for_recall, product: String(r.product_description || '').slice(0, 260),
  }));
  return jsonResponse({ category, count: items.length, items });
}

async function handleCryptoTrending(url) {
  const limit = Math.min(50, Math.max(1, Number(url.searchParams.get('limit') || 15)));
  const [markets, trending] = await Promise.all([
    fetchJson(`https://api.coingecko.com/api/v3/coins/markets?vs_currency=usd&order=market_cap_desc&per_page=${limit}&page=1&sparkline=false`).catch(() => []),
    fetchJson('https://api.coingecko.com/api/v3/search/trending').catch(() => ({ coins: [] })),
  ]);
  return jsonResponse({
    trendingCoins: (trending.coins || []).slice(0, 10).map((c) => ({ id: c.item?.id, symbol: c.item?.symbol, name: c.item?.name, rank: c.item?.market_cap_rank })),
    topMarkets: (markets || []).map((m) => ({ id: m.id, symbol: m.symbol, name: m.name, priceUsd: m.current_price, change24hPct: m.price_change_percentage_24h, marketCapUsd: m.market_cap, volume24hUsd: m.total_volume })),
  });
}

export async function routeRequest(request, env = {}) {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  if (url.pathname === '/health' || url.pathname === '/') {
    return jsonResponse({
      service: 'DevIntel Enterprise Risk, Cyber, Clinical Trials & RegTech API',
      status: 'ok',
      endpoints: ['/v1/cisa-kev', '/v1/clinical-trials', '/v1/federal-register', '/v1/fda-recalls', '/v1/crypto-markets'],
    });
  }
  if (url.pathname === '/openapi.json') {
    return jsonResponse(openapiSpec, 200);
  }

  if (!isAuthorized(request, env)) {
    return jsonResponse({ error: 'Unauthorized: provide valid X-RapidAPI-Proxy-Secret or X-Zyla-Secret' }, 401);
  }

  try {
    switch (url.pathname) {
      case '/v1/cisa-kev': return await handleCisaKev(url);
      case '/v1/clinical-trials': return await handleClinicalTrials(url);
      case '/v1/federal-register': return await handleFederalRegister(url);
      case '/v1/fda-recalls': return await handleFdaRecalls(url);
      case '/v1/crypto-markets': return await handleCryptoTrending(url);
      default: return jsonResponse({ error: 'Not found' }, 404);
    }
  } catch (err) {
    return jsonResponse({ error: String(err) }, 502);
  }
}

export default { fetch(request, env) { return routeRequest(request, env); } };
