import { pathToFileURL } from 'node:url';

const UA = 'stack-update-checker-probe/0';

// check() helpers: require status, then let test() judge the body; any parse error is a failure.
const expect = (status, test, what) => (res, body) => {
  if (res.status !== status) return `status ${res.status}, want ${status}`;
  try { return test(body) ? null : what; } catch (e) { return `${what}: ${e.message}`; }
};
const json = (test, what, status = 200) => expect(status, (b) => test(JSON.parse(b)), what);

const lodash = { package: { ecosystem: 'npm', name: 'lodash' }, version: '4.17.15' };
const osv = (queries) => ({
  method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ queries }),
});
const github = { headers: { accept: 'application/vnd.github+json' } };

export const contracts = [
  {
    name: 'npm abbreviated react', url: 'https://registry.npmjs.org/react',
    init: { headers: { accept: 'application/vnd.npm.install-v1+json' } }, conditional: 'etag',
    check: json((d) => d.name === 'react' && d['dist-tags'].latest && d.versions[d['dist-tags'].latest] && !d.readme, 'not an abbreviated packument'),
  },
  {
    name: 'npm react latest', url: 'https://registry.npmjs.org/react/latest', init: {},
    check: json((d) => d.name === 'react' && /^\d+\.\d+\.\d+/.test(d.version), 'no name/version'),
  },
  {
    name: 'github releases', url: 'https://api.github.com/repos/facebook/react/releases', init: github, conditional: 'etag',
    check: json((d) => d.length > 0 && d[0].tag_name && 'published_at' in d[0], 'no releases'),
  },
  {
    name: 'github advisories', url: 'https://api.github.com/advisories?ecosystem=npm&affects=lodash@4.17.15', init: github,
    check: json((d) => d.length > 0 && d.every((a) => a.ghsa_id && a.vulnerabilities.some((v) => v.package.name === 'lodash')), 'no lodash advisories'),
  },
  {
    name: 'gitlab releases.atom', url: 'https://gitlab.com/gitlab-org/cli/-/releases.atom', init: {},
    check: expect(200, (b) => /<feed[\s>]/.test(b) && /<entry[\s>]/.test(b), 'not an atom feed with entries'),
  },
  {
    name: 'osv querybatch', url: 'https://api.osv.dev/v1/querybatch',
    init: osv([lodash, { package: { ecosystem: 'npm', name: 'react' }, version: '18.2.0' }]),
    check: json((d) => d.results.length === 2 && d.results[0].vulns?.length > 0 && !d.results[1].vulns, 'results wrong or out of order'),
  },
  {
    name: 'osv querybatch 1001', url: 'https://api.osv.dev/v1/querybatch', init: osv(Array(1001).fill(lodash)),
    check: expect(400, () => true, ''),
  },
  {
    name: 'cisa kev', url: 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', init: {},
    conditional: 'last-modified',
    check: json((d) => d.vulnerabilities.length > 0 && d.vulnerabilities[0].cveID, 'no vulnerabilities'),
  },
];

const VALIDATORS = { etag: 'if-none-match', 'last-modified': 'if-modified-since' };

async function probe({ url, init, check, conditional }, fetchFn) {
  const get = (u, extra) => {
    const headers = new Headers(init.headers);
    headers.set('user-agent', UA);
    for (const [k, v] of Object.entries(extra ?? {})) headers.set(k, v);
    return fetchFn(u, { ...init, headers, redirect: 'manual', signal: AbortSignal.timeout(10_000) });
  };
  let res = await get(url);
  // One same-host redirect (GitHub 301s renamed repos to /repositories/{id}).
  const location = res.headers.get('location');
  if (res.status >= 300 && res.status < 400 && location) {
    const next = new URL(location, url);
    if (next.origin !== new URL(url).origin) return `cross-origin redirect to ${next.origin}`;
    url = next.href;
    res = await get(url);
  }
  const problem = check(res, await res.text());
  if (problem || !conditional) return problem;
  const value = res.headers.get(conditional);
  if (!value) return `no ${conditional} header`;
  const again = await get(url, { [VALIDATORS[conditional]]: value });
  await again.text();
  return again.status === 304 ? null : `conditional refetch: status ${again.status}, want 304`;
}

export async function run(contracts, fetchFn = fetch) {
  const rows = [];
  for (const c of contracts) {
    try {
      const problem = await probe(c, fetchFn);
      rows.push({ name: c.name, ok: !problem, detail: problem ?? 'ok' });
    } catch (e) {
      rows.push({ name: c.name, ok: false, detail: `${e.message}${e.cause ? ` (${e.cause.message})` : ''}` });
    }
  }
  return rows;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const rows = await run(contracts);
  console.table(rows);
  process.exitCode = rows.every((r) => r.ok) ? 0 : 1;
}
