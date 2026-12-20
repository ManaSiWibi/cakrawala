export const ADMIN_TOKEN_KEY = 'cakrawala.adminToken';

export type JobType = 'resolver' | 'scanner' | 'grabber';
export const jobTypes: readonly JobType[] = ['resolver', 'scanner', 'grabber'];

export const grabberProtocols = [
  'http',
  'tls',
  'ssh',
  'smtp',
  'ftp',
  'imap',
  'pop3',
  'mongodb',
  'mysql',
  'postgres',
  'redis',
  'telnet',
  'bacnet',
  'fox',
  'modbus',
  'ntp',
  'oracle',
  'smb',
] as const;
export type GrabberProtocol = (typeof grabberProtocols)[number];

export interface ResolverParameters {
  workers: number;
  skip_recent_days: number;
  only_new: boolean;
}

export interface ScannerParameters {
  days: number;
  workers: number;
  ports: string;
  transport: 'tcp' | 'udp';
  tld?: string;
}

export interface GrabberParameters {
  protocols: GrabberProtocol[];
  days: number;
  workers: number;
  rescan: boolean;
  tld?: string;
}

export type JobParameters = ResolverParameters | ScannerParameters | GrabberParameters;

export interface JobRequest {
  type: JobType;
  parameters: JobParameters;
}

export interface AdminStatus {
  active_services: number;
  hosts: number;
  domains: number;
  services_24h: number;
  dns_records_24h: number;
  domains_24h: number;
  scanner_failures_24h: number;
  grabber_failures_24h: number;
}

export interface AdminJob {
  id: string;
  type: string;
  parameters: Record<string, unknown>;
  status: string;
  started_at: string | null;
  finished_at: string | null;
  exit_code: number | null;
}

/** Job limits mirrored from the server's allowlist; the server remains authoritative. */
export const limits = {
  resolver: { workers: [1, 200], skipRecentDays: [0, 30] },
  scanner: { days: [1, 7], workers: [1, 100], maxPorts: 32, maxTld: 253 },
  grabber: { days: [1, 7], workers: [1, 100], maxProtocols: 3, maxTld: 253 },
} as const;

const activeStatuses: Record<string, true> = {
  running: true,
  pending: true,
  queued: true,
  starting: true,
  cancelling: true,
  canceling: true,
};

export function isActive(job: AdminJob): boolean {
  return Object.hasOwn(activeStatuses, job.status);
}

export class AdminApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function request<T>(path: string, token: string, signal: AbortSignal | undefined, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json', Authorization: `Bearer ${token}` };
  if (init.body !== undefined) headers['Content-Type'] = 'application/json';

  const response = await fetch(path, { ...init, headers, signal, cache: 'no-store' });
  if (!response.ok) {
    let detail = '';
    try {
      detail = (await response.text()).trim().slice(0, 300);
      // The API may answer with {"error":"..."}; show just the message.
      const parsed: unknown = JSON.parse(detail);
      if (parsed && typeof parsed === 'object' && 'error' in parsed && typeof parsed.error === 'string') {
        detail = parsed.error;
      }
    } catch {
      // Plain-text body or empty: keep what we have.
    }
    throw new AdminApiError(response.status, detail || `${response.status} ${response.statusText}`);
  }
  return (await response.json()) as T;
}

const count = (value: number | null | undefined): number => (typeof value === 'number' ? value : 0);

export async function fetchAdminStatus(token: string, signal?: AbortSignal): Promise<AdminStatus> {
  const body = await request<Partial<AdminStatus>>('/admin/status', token, signal);
  return {
    active_services: count(body.active_services),
    hosts: count(body.hosts),
    domains: count(body.domains),
    services_24h: count(body.services_24h),
    dns_records_24h: count(body.dns_records_24h),
    domains_24h: count(body.domains_24h),
    scanner_failures_24h: count(body.scanner_failures_24h),
    grabber_failures_24h: count(body.grabber_failures_24h),
  };
}

function normalizeJob(job: Partial<AdminJob>): AdminJob {
  return {
    id: job.id ?? '',
    type: job.type ?? '',
    parameters: job.parameters && typeof job.parameters === 'object' ? job.parameters : {},
    status: job.status ?? '',
    started_at: job.started_at ?? null,
    finished_at: job.finished_at ?? null,
    exit_code: job.exit_code ?? null,
  };
}

export async function fetchAdminJobs(token: string, limit = 20, signal?: AbortSignal): Promise<AdminJob[]> {
  const body = await request<{ jobs?: Partial<AdminJob>[] | null }>(`/admin/jobs?limit=${limit}`, token, signal);
  return (body.jobs ?? []).map(normalizeJob);
}

export async function createAdminJob(token: string, job: JobRequest): Promise<AdminJob> {
  const body = await request<Partial<AdminJob>>('/admin/jobs', token, undefined, {
    method: 'POST',
    body: JSON.stringify(job),
  });
  return normalizeJob(body);
}

export async function cancelAdminJob(token: string, id: string): Promise<void> {
  await request<unknown>(`/admin/jobs/${encodeURIComponent(id)}/cancel`, token, undefined, { method: 'POST' });
}

const portPattern = /^\d{1,5}$/;

/** Returns a normalized comma-separated port list, or an error message. */
export function parsePorts(input: string): { ports: string; error?: undefined } | { ports?: undefined; error: string } {
  const parts = input
    .split(',')
    .map((p) => p.trim())
    .filter((p) => p !== '');
  if (parts.length === 0) return { error: 'Enter at least one port.' };
  if (parts.length > limits.scanner.maxPorts) return { error: `At most ${limits.scanner.maxPorts} ports.` };
  const seen = new Set<number>();
  for (const part of parts) {
    if (!portPattern.test(part)) return { error: `Invalid port "${part.slice(0, 20)}": use plain numbers separated by commas.` };
    const n = Number(part);
    if (n < 1 || n > 65535) return { error: `Port ${n} is out of range (1-65535).` };
    seen.add(n);
  }
  return { ports: [...seen].join(',') };
}

const tldPattern = /^[A-Za-z0-9.-]+$/;

/** Validates an optional TLD filter; returns an error message or ''. */
export function tldError(input: string): string {
  const value = input.trim();
  if (value === '') return '';
  if (value.length > limits.scanner.maxTld) return `At most ${limits.scanner.maxTld} characters.`;
  if (!tldPattern.test(value)) return 'Use only letters, digits, dots and hyphens.';
  return '';
}

export function intInRange(value: unknown, min: number, max: number): boolean {
  return typeof value === 'number' && Number.isInteger(value) && value >= min && value <= max;
}
