import type {
  CountItem,
  CountryDependencies,
  CountryDependency,
  CountryDependencyEdge,
  CountryDependencyRole,
  DependencyRole,
  ResolverCoverage,
  ResolverCoverageRow,
  ResolverProviderCountry,
  ResolverProviderRow,
  ResolverProviders,
  SearchResponse,
  SortField,
  SortOrder,
  Stats,
} from './types';

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function getJSON<T>(path: string, params: URLSearchParams, token: string, signal: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;

  const response = await fetch(`${path}?${params}`, { headers, signal });
  if (!response.ok) {
    const detail = (await response.text().catch(() => '')).trim().slice(0, 300);
    throw new ApiError(response.status, detail || `${response.status} ${response.statusText}`);
  }
  return (await response.json()) as T;
}

export interface SearchParams {
  q: string;
  limit: number;
  offset: number;
  sort: SortField;
  order: SortOrder;
}

export async function fetchSearch(p: SearchParams, token: string, signal: AbortSignal): Promise<SearchResponse> {
  const params = new URLSearchParams({
    q: p.q,
    limit: String(p.limit),
    offset: String(p.offset),
    include_total: 'true',
    sort: p.sort,
    order: p.order,
  });
  const body = await getJSON<SearchResponse>('/search', params, token, signal);
  return { ...body, results: body.results ?? [] };
}

const items = (value: CountItem[] | null | undefined): CountItem[] => (Array.isArray(value) ? value : []);

const count = (value: unknown): number => (typeof value === 'number' && Number.isFinite(value) && value > 0 ? value : 0);

type RawCoverage = Partial<Record<keyof ResolverCoverageRow, unknown>>;

const coverage = (value: RawCoverage[] | null | undefined): ResolverCoverageRow[] =>
  Array.isArray(value)
    ? value
        .filter((row) => row !== null && typeof row === 'object')
        .map((row) => ({
          tld: typeof row.tld === 'string' ? row.tld : '',
          country: typeof row.country === 'string' ? row.country : '',
          checked: count(row.checked),
          resolved: count(row.resolved),
          a: count(row.a),
          aaaa: count(row.aaaa),
          mx: count(row.mx),
          ns: count(row.ns),
          txt: count(row.txt),
          cname: count(row.cname),
        }))
    : [];

export async function fetchResolverCoverage(token: string, signal: AbortSignal): Promise<ResolverCoverage> {
  const body = await getJSON<{ window_days?: unknown; rows?: RawCoverage[] | null }>(
    '/resolver-coverage',
    new URLSearchParams(),
    token,
    signal,
  );
  return { window_days: count(body.window_days) || 30, rows: coverage(body.rows) };
}

type RawProvider = Partial<Record<keyof ResolverProviderRow, unknown>>;

const providers = (value: RawProvider[] | null | undefined): ResolverProviderRow[] =>
  Array.isArray(value)
    ? value
        .filter((row) => row !== null && typeof row === 'object')
        .map((row) => ({
          tld: typeof row.tld === 'string' ? row.tld : '',
          provider: typeof row.provider === 'string' ? row.provider : '',
          organization: typeof row.organization === 'string' ? row.organization : '',
          asns: Array.isArray(row.asns) ? row.asns.filter((n): n is number => typeof n === 'number' && n > 0) : [],
          countries: Array.isArray(row.countries)
            ? row.countries
                .filter((c): c is ResolverProviderCountry => c !== null && typeof c === 'object' && typeof c.country === 'string' && c.country !== '')
                .map((c) => ({ country: c.country, domains: count(c.domains) }))
            : [],
          hosting: count(row.hosting),
          dns: count(row.dns),
          mail: count(row.mail),
        }))
        .filter((row) => row.provider !== '')
    : [];

export async function fetchResolverProviders(token: string, signal: AbortSignal): Promise<ResolverProviders> {
  const body = await getJSON<{ window_days?: unknown; rows?: RawProvider[] | null }>(
    '/resolver-providers',
    new URLSearchParams(),
    token,
    signal,
  );
  return { window_days: count(body.window_days) || 30, rows: providers(body.rows) };
}

const roles: Record<DependencyRole, true> = { hosting: true, dns: true, mail: true };
const isRole = (value: unknown): value is DependencyRole => typeof value === 'string' && Object.hasOwn(roles, value);
const text = (value: unknown): string => (typeof value === 'string' ? value : '');
const records = (value: unknown): Record<string, unknown>[] =>
  Array.isArray(value) ? value.filter((row): row is Record<string, unknown> => row !== null && typeof row === 'object') : [];

export async function fetchCountryDependencies(token: string, signal: AbortSignal): Promise<CountryDependencies> {
  const body = await getJSON<{ window_days?: unknown; countries?: unknown }>(
    '/country-dependencies',
    new URLSearchParams(),
    token,
    signal,
  );
  const countries: CountryDependency[] = records(body.countries)
    .filter((c) => text(c.country) !== '')
    .map((c) => ({
      country: text(c.country),
      tlds: Array.isArray(c.tlds) ? c.tlds.filter((t): t is string => typeof t === 'string') : [],
      domains: count(c.domains),
      roles: records(c.roles)
        .filter((r) => isRole(r.role))
        .map((r): CountryDependencyRole => ({
          role: r.role as DependencyRole,
          domains: count(r.domains),
          domestic: count(r.domestic),
          mixed: count(r.mixed),
          foreign: count(r.foreign),
        })),
      edges: records(c.edges)
        .filter((e) => isRole(e.role))
        .map((e): CountryDependencyEdge => ({
          role: e.role as DependencyRole,
          asn: count(e.asn),
          organization: text(e.organization),
          as_domain: text(e.as_domain),
          location: text(e.location),
          domains: count(e.domains),
        })),
    }));
  return { window_days: count(body.window_days) || 30, countries };
}

export async function fetchStats(q: string, token: string, signal: AbortSignal): Promise<Stats> {
  const body = await getJSON<Partial<Stats>>('/stats', new URLSearchParams({ q }), token, signal);
  return {
    total_services: body.total_services ?? 0,
    total_hosts: body.total_hosts ?? 0,
    total_domains: body.total_domains ?? 0,
    services_by_port: items(body.services_by_port),
    top_software: items(body.top_software),
    services_by_country: items(body.services_by_country),
    observations_over_time: items(body.observations_over_time),
  };
}
