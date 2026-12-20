export const sortFields = [
  { value: 'last_seen', label: 'Last seen' },
  { value: 'first_seen', label: 'First seen' },
  { value: 'port', label: 'Port' },
  { value: 'protocol', label: 'Protocol' },
  { value: 'software', label: 'Software' },
  { value: 'version', label: 'Version' },
  { value: 'country', label: 'Country' },
  { value: 'city', label: 'City' },
  { value: 'asn', label: 'ASN' },
  { value: 'ip_address', label: 'IP address' },
] as const;

export type SortField = (typeof sortFields)[number]['value'];
export type SortOrder = 'asc' | 'desc';

export interface ServiceRow {
  ip_address: string;
  port: number;
  protocol: string;
  software?: string;
  version?: string;
  country_code?: string;
  city?: string;
  asn?: number;
  organization?: string;
  first_seen: string;
  last_seen: string;
}

export interface SearchResponse {
  results: ServiceRow[];
  total: number | null;
  limit: number;
  offset: number;
  has_more: boolean;
}

export interface CountItem {
  label: string;
  count: number;
}

export interface ResolverCoverageRow {
  tld: string;
  country: string;
  checked: number;
  resolved: number;
  a: number;
  aaaa: number;
  mx: number;
  ns: number;
  txt: number;
  cname: number;
}

export interface ResolverCoverage {
  window_days: number;
  rows: ResolverCoverageRow[];
}

export interface ResolverProviderCountry {
  country: string;
  domains: number;
}

export interface ResolverProviderRow {
  tld: string;
  provider: string;
  organization: string;
  asns: number[];
  countries: ResolverProviderCountry[];
  hosting: number;
  dns: number;
  mail: number;
}

export interface ResolverProviders {
  window_days: number;
  rows: ResolverProviderRow[];
}

export type DependencyRole = 'hosting' | 'dns' | 'mail';

export interface CountryDependencyRole {
  role: DependencyRole;
  domains: number;
  /** Every located server is in the country. */
  domestic: number;
  /** Servers both inside and outside the country. */
  mixed: number;
  /** Every located server is outside the country. */
  foreign: number;
}

export interface CountryDependencyEdge {
  role: DependencyRole;
  asn: number;
  organization: string;
  as_domain: string;
  /** Country code of the server IPs, empty when unknown. */
  location: string;
  domains: number;
}

export interface CountryDependency {
  country: string;
  tlds: string[];
  domains: number;
  roles: CountryDependencyRole[];
  edges: CountryDependencyEdge[];
}

export interface CountryDependencies {
  window_days: number;
  countries: CountryDependency[];
}

export interface Stats {
  total_services: number;
  total_hosts: number;
  total_domains: number;
  services_by_port: CountItem[];
  top_software: CountItem[];
  services_by_country: CountItem[];
  observations_over_time: CountItem[];
}
