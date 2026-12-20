import { countryLabel } from './format';
import type { CountryDependency, DependencyRole } from './types';

// Three-column flow: government domains -> hosting network (ASN) -> server location.
// Thickness is the number of domains. A domain can use several networks, so a column's flows can add up to more
// than the country's domain count; the role summary beside the graph carries the exact figure.

export type Tone = 'domestic' | 'foreign' | 'neutral';

export interface GraphNode {
  id: string;
  column: 0 | 1 | 2;
  label: string;
  detail: string;
  value: number;
  tone: Tone;
  x: number;
  y: number;
  h: number;
}

export interface GraphLink {
  id: string;
  source: GraphNode;
  target: GraphNode;
  value: number;
  tone: Tone;
  y0: number;
  y1: number;
  h: number;
}

export interface Graph {
  width: number;
  height: number;
  nodeWidth: number;
  nodes: GraphNode[];
  links: GraphLink[];
}

const WIDTH = 1000;
const NODE_WIDTH = 14;
const LEFT = 190;
const RIGHT = 250;
const PAD = 10;
const MIN_NODE = 3;
// A label is two lines (name + detail), about 30px tall. Every node gets at least this much vertical room,
// so neighbouring labels cannot overlap however small the node itself is.
const LABEL_SLOT = 34;
const MIN_HEIGHT = 280;
const MAX_NETWORKS = 8;
const MAX_LOCATIONS = 7;

export const OTHER_NETWORKS = 'net:other';
export const OTHER_LOCATIONS = 'loc:other';

interface Bucket {
  id: string;
  label: string;
  detail: string;
  value: number;
  tone: Tone;
}

/** The ASN number is kept in `detail` so the graph always shows both the network name and the AS. */
function networkBucket(asn: number, organization: string, asDomain: string): Pick<Bucket, 'id' | 'label' | 'detail'> {
  if (asn === 0) return { id: 'net:0', label: 'Unknown network', detail: 'no ASN' };
  return { id: `net:${asn}`, label: organization || asDomain || `AS${asn}`, detail: `AS${asn}` };
}

export function truncate(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

let measurer: CanvasRenderingContext2D | null | undefined;

// Rendered width of a graph label. Measured with the page's real font: the width of capitals varies a lot between
// fonts, so a per-character estimate lets all-caps network names run into the next column.
function labelWidth(text: string): number {
  measurer ??= document.createElement('canvas').getContext('2d');
  if (!measurer) return text.length * 9;
  measurer.font = `600 12px ${getComputedStyle(document.body).fontFamily}`;
  return measurer.measureText(text).width;
}

/** Shortens `text` with an ellipsis so it renders within `maxPx`. */
export function fit(text: string, maxPx: number): string {
  if (labelWidth(text) <= maxPx) return text;
  const chars = [...text];
  let keep = chars.length - 1;
  while (keep > 1 && labelWidth(`${chars.slice(0, keep).join('').trimEnd()}…`) > maxPx) keep--;
  return `${chars.slice(0, keep).join('').trimEnd()}…`;
}

/** Collapses everything after the first `keep` buckets into one trailing "other" bucket. */
function capBuckets(buckets: Bucket[], keep: number, other: Omit<Bucket, 'value'>, label: (rest: number) => string): Map<string, string> {
  const sorted = [...buckets].sort((a, b) => b.value - a.value || a.id.localeCompare(b.id));
  const target = new Map<string, string>();
  for (const [i, bucket] of sorted.entries()) target.set(bucket.id, i < keep ? bucket.id : other.id);
  const rest = sorted.slice(keep);
  if (rest.length > 0) {
    buckets.splice(0, buckets.length, ...sorted.slice(0, keep), {
      ...other,
      label: label(rest.length),
      value: rest.reduce((sum, b) => sum + b.value, 0),
    });
  } else {
    buckets.splice(0, buckets.length, ...sorted);
  }
  return target;
}

export function buildGraph(country: CountryDependency, role: DependencyRole): Graph | undefined {
  const edges = country.edges.filter((edge) => edge.role === role && edge.domains > 0);
  if (edges.length === 0) return undefined;

  const networks = new Map<string, Bucket>();
  const locations = new Map<string, Bucket>();
  for (const edge of edges) {
    const net = networkBucket(edge.asn, edge.organization, edge.as_domain);
    const network = networks.get(net.id) ?? { ...net, value: 0, tone: 'neutral' as Tone };
    network.value += edge.domains;
    networks.set(net.id, network);

    const id = `loc:${edge.location}`;
    const tone: Tone = !edge.location ? 'neutral' : edge.location === country.country ? 'domestic' : 'foreign';
    const location = locations.get(id) ?? {
      id,
      label: edge.location ? countryLabel(edge.location) : 'Unknown location',
      detail: tone === 'domestic' ? 'in country' : tone === 'foreign' ? 'abroad' : 'not located',
      value: 0,
      tone,
    };
    location.value += edge.domains;
    locations.set(id, location);
  }

  const networkList = [...networks.values()];
  const locationList = [...locations.values()];
  const networkOf = capBuckets(networkList, MAX_NETWORKS, { id: OTHER_NETWORKS, label: '', detail: '', tone: 'neutral' }, (n) => `${n} other networks`);
  const locationOf = capBuckets(locationList, MAX_LOCATIONS, { id: OTHER_LOCATIONS, label: '', detail: '', tone: 'neutral' }, (n) => `${n} other locations`);

  const flows = new Map<string, number>();
  for (const edge of edges) {
    const key = `${networkOf.get(networkBucket(edge.asn, '', '').id)}|${locationOf.get(`loc:${edge.location}`)}`;
    flows.set(key, (flows.get(key) ?? 0) + edge.domains);
  }

  const total = networkList.reduce((sum, n) => sum + n.value, 0);
  const columns: GraphNode[][] = [
    [{ id: 'country', column: 0, label: truncate(countryLabel(country.country), 26), detail: country.tlds.map((t) => `.${t}`).join(' '), value: total, tone: 'neutral', x: 0, y: 0, h: 0 }],
    networkList.map((n) => ({ ...n, column: 1 as const, x: 0, y: 0, h: 0 })),
    locationList.map((l) => ({ ...l, column: 2 as const, x: 0, y: 0, h: 0 })),
  ];

  const height = Math.max(MIN_HEIGHT, Math.max(columns[1].length, columns[2].length) * LABEL_SLOT + PAD);
  // One scale for every column keeps a flow the same thickness from end to end. Each node also needs LABEL_SLOT of
  // room, so the scale is reduced until the column with the most nodes fits with all of its slots.
  const scale = Math.min(...columns.map((col) => (height - LABEL_SLOT * col.length) / col.reduce((sum, n) => sum + n.value, 0)));
  const innerWidth = WIDTH - LEFT - RIGHT;
  const columnX = [LEFT, LEFT + (innerWidth - NODE_WIDTH) / 2, LEFT + innerWidth - NODE_WIDTH];
  for (const [index, column] of columns.entries()) {
    // A node occupies max(its own height, LABEL_SLOT); the node is centred in its slot so the label stays beside it.
    const slots = column.map((node) => {
      node.h = Math.max(MIN_NODE, node.value * scale);
      node.x = columnX[index];
      return Math.max(node.h, LABEL_SLOT);
    });
    const used = slots.reduce((sum, s) => sum + s, 0);
    let top = (height - used) / 2;
    for (const [i, node] of column.entries()) {
      node.y = top + (slots[i] - node.h) / 2;
      top += slots[i];
    }
  }

  const byId = new Map(columns.flat().map((node) => [node.id, node]));
  const pending: Array<{ source: GraphNode; target: GraphNode; value: number }> = [];
  for (const network of columns[1]) pending.push({ source: columns[0][0], target: network, value: network.value });
  for (const [key, value] of flows) {
    const [from, to] = key.split('|');
    const source = byId.get(from);
    const target = byId.get(to);
    if (source && target) pending.push({ source, target, value });
  }

  const links: GraphLink[] = pending.map(({ source, target, value }) => ({
    id: `${source.id}>${target.id}`,
    source,
    target,
    value,
    tone: target.column === 2 ? target.tone : 'neutral',
    h: Math.max(1, value * scale),
    y0: 0,
    y1: 0,
  }));
  // Stack links inside each node in the order of the node at their other end so ribbons do not cross needlessly.
  const outgoing = new Map<string, number>();
  for (const link of [...links].sort((a, b) => a.target.y - b.target.y)) {
    const offset = outgoing.get(link.source.id) ?? 0;
    link.y0 = link.source.y + offset + link.h / 2;
    outgoing.set(link.source.id, offset + link.h);
  }
  const incoming = new Map<string, number>();
  for (const link of [...links].sort((a, b) => a.source.y - b.source.y || a.y0 - b.y0)) {
    const offset = incoming.get(link.target.id) ?? 0;
    link.y1 = link.target.y + offset + link.h / 2;
    incoming.set(link.target.id, offset + link.h);
  }

  return { width: WIDTH, height, nodeWidth: NODE_WIDTH, nodes: columns.flat(), links };
}

export function linkPath(link: GraphLink, nodeWidth: number): string {
  const x0 = link.source.x + nodeWidth;
  const x1 = link.target.x;
  const mid = (x0 + x1) / 2;
  return `M${x0},${link.y0} C${mid},${link.y0} ${mid},${link.y1} ${x1},${link.y1}`;
}
