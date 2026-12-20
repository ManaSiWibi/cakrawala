export interface Filters {
  software: string;
  version: string;
  port: string;
  country: string;
  city: string;
  asn: string;
  cidr: string;
  cctld: string;
}

export type FilterKey = keyof Filters;

export const emptyFilters: Readonly<Filters> = {
  software: '',
  version: '',
  port: '',
  country: '',
  city: '',
  asn: '',
  cidr: '',
  cctld: '',
};

export const filterFields: ReadonlyArray<{
  key: FilterKey;
  label: string;
  placeholder: string;
  inputmode?: 'numeric';
  maxlength?: number;
}> = [
  { key: 'software', label: 'Software', placeholder: 'nginx' },
  { key: 'version', label: 'Version', placeholder: '1.25' },
  { key: 'port', label: 'Port', placeholder: '443', inputmode: 'numeric', maxlength: 5 },
  { key: 'country', label: 'Country', placeholder: 'US', maxlength: 2 },
  { key: 'city', label: 'City', placeholder: 'New York' },
  { key: 'asn', label: 'ASN', placeholder: '15169', inputmode: 'numeric' },
  { key: 'cidr', label: 'CIDR / IP', placeholder: '203.0.113.0/24' },
  { key: 'cctld', label: 'Domain ccTLD', placeholder: 'id (also matches co.id)', maxlength: 3 },
];

export class FilterError extends Error {}

// The server tokenizer has no escape character: a value containing whitespace
// must be wrapped in a quote character that does not occur inside it.
function quote(label: string, value: string): string {
  if (!/[\s'"]/.test(value)) return value;
  if (!value.includes('"')) return `"${value}"`;
  if (!value.includes("'")) return `'${value}'`;
  throw new FilterError(`${label} cannot contain both single and double quotes.`);
}

function normalize(key: FilterKey, label: string, raw: string): string {
  const value = raw.trim();
  switch (key) {
    case 'port': {
      const port = Number(value);
      if (!/^\d+$/.test(value) || port < 1 || port > 65535) {
        throw new FilterError('Port must be a number between 1 and 65535.');
      }
      return String(port);
    }
    case 'asn': {
      const digits = value.replace(/^as/i, '');
      if (!/^\d+$/.test(digits)) throw new FilterError('ASN must be numeric, e.g. 15169 or AS15169.');
      return digits;
    }
    case 'country':
      if (!/^[a-z]{2}$/i.test(value)) throw new FilterError('Country must be a two-letter code.');
      return value.toUpperCase();
    case 'cctld':
      if (!/^[a-z]{2}$/i.test(value.replace(/^\./, ''))) {
        throw new FilterError('Domain ccTLD must be a two-letter suffix, e.g. id or uk.');
      }
      return value.replace(/^\./, '').toLowerCase();
    default:
      return quote(label, value);
  }
}

/** Encodes non-empty filters into the search `q` grammar (`field:value` tokens). */
export function buildQuery(filters: Filters): string {
  const tokens: string[] = [];
  for (const { key, label } of filterFields) {
    if (filters[key].trim() === '') continue;
    tokens.push(`${key}:${normalize(key, label, filters[key])}`);
  }
  return tokens.join(' ');
}
