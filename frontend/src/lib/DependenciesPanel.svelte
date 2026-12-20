<script lang="ts">
  import { onMount } from 'svelte';
  import { ApiError, fetchCountryDependencies } from './api';
  import { buildGraph, fit, linkPath, truncate } from './dependencyGraph';
  import { countryLabel, numberFormat, percent } from './format';
  import type { CountryDependencies, CountryDependency, DependencyRole } from './types';

  let { token, onunauthorized }: { token: string; onunauthorized: () => void } = $props();

  const ROLES: ReadonlyArray<{ role: DependencyRole; label: string; what: string }> = [
    { role: 'hosting', label: 'Hosting', what: 'web servers (A/AAAA records)' },
    { role: 'dns', label: 'DNS', what: 'authoritative nameservers (NS records)' },
    { role: 'mail', label: 'Mail', what: 'mail servers (MX records)' },
  ];

  let data = $state<CountryDependencies>();
  let error = $state('');
  let loading = $state(false);
  let selected = $state('');
  let role = $state<DependencyRole>('hosting');
  let request: AbortController | undefined;

  async function load() {
    request?.abort();
    const controller = (request = new AbortController());
    loading = true;
    error = '';
    try {
      const response = await fetchCountryDependencies(token, controller.signal);
      if (controller.signal.aborted) return;
      data = response;
    } catch (cause) {
      if (controller.signal.aborted) return;
      if (cause instanceof ApiError && cause.status === 401) {
        onunauthorized();
        error = 'Authentication required: enter the API token.';
      } else {
        error = cause instanceof Error ? cause.message : String(cause);
      }
    } finally {
      if (request === controller) loading = false;
    }
  }

  onMount(() => {
    void load();
    return () => request?.abort();
  });

  const countries = $derived(data?.countries ?? []);
  const country = $derived<CountryDependency | undefined>(countries.find((c) => c.country === selected) ?? countries[0]);
  const roleSummary = $derived(country?.roles.find((r) => r.role === role));
  const graph = $derived(country ? buildGraph(country, role) : undefined);
  const roleInfo = $derived(ROLES.find((r) => r.role === role) ?? ROLES[0]);
  const tableEdges = $derived(country?.edges.filter((e) => e.role === role) ?? []);
  const days = $derived(data?.window_days ?? 30);

  const located = (r: { domestic: number; mixed: number; foreign: number }) => r.domestic + r.mixed + r.foreign;
  const share = (part: number, r: { domestic: number; mixed: number; foreign: number }) => percent(part, located(r));
  const width = (part: number, r: { domestic: number; mixed: number; foreign: number }) =>
    located(r) > 0 ? `${(part / located(r)) * 100}%` : '0';
  const networkName = (e: { asn: number; organization: string; as_domain: string }) =>
    e.asn === 0 ? 'Unknown network' : e.organization || e.as_domain || `AS${e.asn}`;
</script>

<section class="panel" aria-labelledby="dep-heading">
  <div class="head">
    <div>
      <h2 id="dep-heading">Country DPI dependencies</h2>
      <p class="muted note">
        Where government domains (<span class="mono">gov.xx</span>, <span class="mono">go.xx</span>, <span class="mono">mil.xx</span>…)
        depend on infrastructure, from DNS data resolved in the last {days} days. Each domain is followed to the
        network (ASN) behind its servers and the country those servers are in.
      </p>
    </div>
    <div class="controls">
      <div class="field">
        <label for="dep-country">Country</label>
        <select id="dep-country" value={country?.country ?? ''} onchange={(e) => (selected = e.currentTarget.value)} disabled={countries.length === 0}>
          {#each countries as c (c.country)}
            <option value={c.country}>{countryLabel(c.country)} · {numberFormat.format(c.domains)}</option>
          {/each}
        </select>
      </div>
      <fieldset class="field roles">
        <legend>Dependency</legend>
        <div class="seg">
          {#each ROLES as r (r.role)}
            <label class:on={role === r.role}>
              <input type="radio" name="dep-role" value={r.role} bind:group={role} />
              {r.label}
            </label>
          {/each}
        </div>
      </fieldset>
    </div>
  </div>

  {#if error}
    <p class="alert" role="alert">Could not load country dependencies: {error}</p>
  {/if}

  {#if loading && !data}
    <p class="state">Loading country dependencies… the first load can take about 15 seconds.</p>
  {:else if data && countries.length === 0}
    <p class="state">No government domains were resolved in the last {days} days.</p>
  {/if}

  {#if country}
    <div class="summary" aria-busy={loading}>
      <div class="kpi">
        <span class="muted">Government domains</span>
        <strong>{numberFormat.format(country.domains)}</strong>
        <span class="muted small mono">{country.tlds.map((t) => `.${t}`).join(' ')}</span>
      </div>
      {#if roleSummary}
        <div class="kpi">
          <span class="muted">{roleInfo.label} · domains with records</span>
          <strong>{numberFormat.format(roleSummary.domains)}</strong>
          <span class="muted small">{percent(roleSummary.domains, country.domains)} of all</span>
        </div>
        <div class="kpi wide">
          <span class="muted">Where the {roleInfo.label.toLowerCase()} servers are</span>
          <div class="split" role="img" aria-label={`Domestic ${share(roleSummary.domestic, roleSummary)}, mixed ${share(roleSummary.mixed, roleSummary)}, foreign ${share(roleSummary.foreign, roleSummary)}`}>
            <span class="seg-domestic" style:width={width(roleSummary.domestic, roleSummary)}></span>
            <span class="seg-mixed" style:width={width(roleSummary.mixed, roleSummary)}></span>
            <span class="seg-foreign" style:width={width(roleSummary.foreign, roleSummary)}></span>
          </div>
          <ul class="legend">
            <li><i class="swatch seg-domestic"></i>Domestic <strong>{share(roleSummary.domestic, roleSummary)}</strong> <span class="muted">({numberFormat.format(roleSummary.domestic)})</span></li>
            <li><i class="swatch seg-mixed"></i>Mixed <strong>{share(roleSummary.mixed, roleSummary)}</strong> <span class="muted">({numberFormat.format(roleSummary.mixed)})</span></li>
            <li><i class="swatch seg-foreign"></i>Foreign <strong>{share(roleSummary.foreign, roleSummary)}</strong> <span class="muted">({numberFormat.format(roleSummary.foreign)})</span></li>
          </ul>
          <span class="muted small">
            Of {numberFormat.format(located(roleSummary))} domains whose servers have a known location. Mixed = servers both in
            and outside the country.
          </span>
        </div>
      {:else}
        <div class="kpi wide"><span class="muted">No {roleInfo.label.toLowerCase()} records for {countryLabel(country.country)}.</span></div>
      {/if}
    </div>

    <h3 id="graph-heading">
      {countryLabel(country.country)} → {roleInfo.label} network → server location
    </h3>
    {#if graph}
      <!-- A scrollable region must be keyboard-focusable so the graph can be panned without a mouse. -->
      <!-- svelte-ignore a11y_no_noninteractive_tabindex -->
      <div class="graph-scroll" tabindex="0" role="region" aria-labelledby="graph-heading">
        <svg viewBox={`0 0 ${graph.width} ${graph.height}`} width={graph.width} height={graph.height} role="img" aria-labelledby="graph-title graph-desc">
          <title id="graph-title">{countryLabel(country.country)} government {roleInfo.label.toLowerCase()} dependencies</title>
          <desc id="graph-desc">
            Flow from {countryLabel(country.country)} government domains through the networks hosting their {roleInfo.what} to the
            countries where those servers are located. The same data is in the table below.
          </desc>
          {#each graph.links as link (link.id)}
            <path d={linkPath(link, graph.nodeWidth)} class={`link ${link.tone}`} stroke-width={link.h}>
              <title>{link.source.label} → {link.target.label}: {numberFormat.format(link.value)} domains</title>
            </path>
          {/each}
          {#each graph.nodes as node (node.id)}
            <rect x={node.x} y={node.y} width={graph.nodeWidth} height={node.h} class={`node ${node.tone}`}>
              <title>{node.label}{node.detail ? ` (${node.detail})` : ''}: {numberFormat.format(node.value)} domains</title>
            </rect>
            {#if node.column === 0}
              <text x={node.x - 8} y={node.y + node.h / 2 - 2} text-anchor="end" class="lbl strong">{node.label}</text>
              <text x={node.x - 8} y={node.y + node.h / 2 + 14} text-anchor="end" class="lbl sub">{truncate(node.detail, 20)}</text>
            {:else}
              <text x={node.x + graph.nodeWidth + 8} y={node.y + node.h / 2 - (node.detail ? 2 : -4)} class="lbl strong halo">{fit(node.label, node.column === 1 ? 232 : 210)}</text>
              {#if node.detail}
                <text x={node.x + graph.nodeWidth + 8} y={node.y + node.h / 2 + 13} class="lbl sub halo">{node.detail} · {numberFormat.format(node.value)}</text>
              {/if}
            {/if}
          {/each}
        </svg>
      </div>
      <ul class="legend graph-legend">
        <li><i class="swatch seg-domestic"></i>Server in {countryLabel(country.country)}</li>
        <li><i class="swatch seg-foreign"></i>Server abroad</li>
        <li><i class="swatch seg-unknown"></i>Not located / grouped</li>
        <li class="muted">Flow thickness = domains. A domain can use several networks, so flows can add up to more than its row total. Showing the largest {graph.nodes.filter((n) => n.column === 1).length} networks.</li>
      </ul>
    {:else if !loading}
      <p class="state">No {roleInfo.label.toLowerCase()} dependency data for {countryLabel(country.country)}.</p>
    {/if}

    <h3 id="edges-heading">Networks and locations</h3>
    <div class="table-wrap" aria-busy={loading}>
      <table>
        <caption class="sr-only">
          {countryLabel(country.country)} government {roleInfo.label.toLowerCase()} dependencies: domains per network and server location
        </caption>
        <thead>
          <tr>
            <th scope="col">Network</th>
            <th scope="col">ASN</th>
            <th scope="col">Server location</th>
            <th scope="col" class="num">Domains</th>
            <th scope="col" class="num">Share</th>
          </tr>
        </thead>
        <tbody>
          {#each tableEdges as edge (`${edge.asn}|${edge.location}`)}
            <tr>
              <th scope="row" data-label="Network" title={edge.as_domain}>{networkName(edge)}</th>
              <td data-label="ASN" class="mono">{edge.asn ? `AS${edge.asn}` : '—'}</td>
              <td data-label="Server location">
                {edge.location ? countryLabel(edge.location) : 'Not located'}
                {#if edge.location}<span class="tag" class:home={edge.location === country.country}>{edge.location === country.country ? 'domestic' : 'foreign'}</span>{/if}
              </td>
              <td data-label="Domains" class="num">{numberFormat.format(edge.domains)}</td>
              <td data-label="Share" class="num">{percent(edge.domains, roleSummary?.domains ?? 0)}</td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}

  {#if countries.length > 1}
    <h3 id="compare-heading">All countries compared</h3>
    <p class="muted note">Share of domains, among those with a located server, whose servers are all foreign. Select a row's country above to see its graph.</p>
    <div class="table-wrap">
      <table>
        <caption class="sr-only">Government domains by country and the share whose hosting, DNS and mail servers are located abroad</caption>
        <thead>
          <tr>
            <th scope="col">Country</th>
            <th scope="col" class="num">Domains</th>
            {#each ROLES as r (r.role)}
              <th scope="col" class="num">{r.label} abroad</th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each countries as c (c.country)}
            <tr class:current={c.country === country?.country}>
              <th scope="row" data-label="Country">
                <button type="button" class="link-btn" onclick={() => (selected = c.country)} aria-pressed={c.country === country?.country}>{countryLabel(c.country)}</button>
              </th>
              <td data-label="Domains" class="num">{numberFormat.format(c.domains)}</td>
              {#each ROLES as r (r.role)}
                {@const summary = c.roles.find((x) => x.role === r.role)}
                <td data-label={`${r.label} abroad`} class="num" title={summary ? `${numberFormat.format(summary.foreign)} of ${numberFormat.format(located(summary))} located domains` : ''}>
                  {#if summary && located(summary) > 0}
                    <span class="pct">
                      <span class="bar" aria-hidden="true"><span style:width={`${(summary.foreign / located(summary)) * 100}%`}></span></span>
                      {share(summary.foreign, summary)}
                    </span>
                  {:else}—{/if}
                </td>
              {/each}
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  {/if}
</section>

<style>
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: var(--shadow);
    padding: 1rem 1.1rem 1.1rem;
    min-width: 0;
  }
  .head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 0.75rem;
  }
  h2 {
    margin: 0 0 0.75rem;
    font-size: 1.05rem;
  }
  h3 {
    margin: 1.25rem 0 0.6rem;
    font-size: 1rem;
  }
  .muted {
    color: var(--muted);
  }
  .small {
    font-size: 0.8rem;
  }
  .note {
    margin: -0.4rem 0 0.75rem;
    font-size: 0.85rem;
    max-width: 65ch;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
    align-items: flex-start;
  }
  .field {
    display: grid;
    gap: 0.25rem;
    min-width: 12rem;
    border: 0;
    padding: 0;
    margin: 0;
  }
  label,
  legend {
    font-size: 0.8rem;
    font-weight: 600;
    color: #334155;
    padding: 0;
  }
  select {
    width: 100%;
    padding: 0.5rem 0.65rem;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: #fff;
    color: var(--text);
  }
  .seg {
    display: inline-flex;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  .seg label {
    position: relative;
    padding: 0.5rem 0.9rem;
    background: #fff;
    font-weight: 600;
    cursor: pointer;
  }
  .seg label + label {
    border-left: 1px solid var(--border);
  }
  .seg label.on {
    background: var(--accent);
    color: #fff;
  }
  .seg input {
    position: absolute;
    opacity: 0;
    inset: 0;
    cursor: pointer;
  }
  .seg label:has(:focus-visible) {
    outline: 2px solid var(--accent);
    outline-offset: -2px;
  }
  .alert {
    margin: 0.75rem 0 0;
    padding: 0.6rem 0.8rem;
    border-radius: 8px;
    border: 1px solid #fecaca;
    background: var(--danger-bg);
    color: var(--danger);
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }
  .state {
    margin: 1rem 0;
    color: var(--muted);
    text-align: center;
  }
  .summary {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 0.75rem;
    margin-top: 0.5rem;
  }
  .kpi {
    display: grid;
    gap: 0.2rem;
    align-content: start;
    padding: 0.8rem 1rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
  }
  .kpi.wide {
    grid-column: span 2;
  }
  .kpi strong {
    font-size: 1.6rem;
  }
  .split {
    display: flex;
    height: 14px;
    border-radius: 7px;
    overflow: hidden;
    background: #e2e8f0;
    margin: 0.3rem 0;
  }
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem 1rem;
    margin: 0.2rem 0;
    padding: 0;
    list-style: none;
    font-size: 0.85rem;
  }
  .legend strong {
    font-size: inherit;
  }
  .graph-legend {
    margin-top: 0.5rem;
  }
  .swatch {
    display: inline-block;
    width: 0.8rem;
    height: 0.8rem;
    margin-right: 0.35rem;
    border-radius: 3px;
    vertical-align: -1px;
  }
  .seg-domestic {
    background: #2563eb;
  }
  .seg-mixed {
    background: #7c3aed;
  }
  .seg-foreign {
    background: #d97706;
  }
  .seg-unknown {
    background: #94a3b8;
  }
  .graph-scroll {
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: #fff;
  }
  svg {
    display: block;
    min-width: 760px;
    max-width: 100%;
    height: auto;
  }
  .node.domestic {
    fill: #2563eb;
  }
  .node.foreign {
    fill: #d97706;
  }
  .node.neutral {
    fill: #64748b;
  }
  .link {
    fill: none;
    stroke-opacity: 0.35;
  }
  .link:hover {
    stroke-opacity: 0.6;
  }
  .link.domestic {
    stroke: #2563eb;
  }
  .link.foreign {
    stroke: #d97706;
  }
  .link.neutral {
    stroke: #94a3b8;
  }
  .lbl {
    font-size: 12px;
    fill: var(--text);
  }
  .lbl.strong {
    font-weight: 600;
  }
  .lbl.sub {
    font-size: 11px;
    fill: var(--muted);
  }
  .halo {
    paint-order: stroke;
    stroke: #fff;
    stroke-width: 4px;
    stroke-linejoin: round;
  }
  .table-wrap {
    overflow-x: auto;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.9rem;
  }
  th,
  td {
    padding: 0.55rem 0.7rem;
    text-align: left;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  thead th {
    background: #f8fafc;
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: #334155;
  }
  tbody tr:hover,
  tr.current {
    background: #f8fafc;
  }
  .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .tag {
    margin-left: 0.4rem;
    padding: 0.05rem 0.4rem;
    border-radius: 999px;
    background: #fef3c7;
    color: #92400e;
    font-size: 0.75rem;
    font-weight: 600;
  }
  .tag.home {
    background: #dbeafe;
    color: #1e40af;
  }
  .pct {
    display: inline-flex;
    align-items: center;
    gap: 0.5rem;
  }
  .bar {
    display: inline-block;
    width: 5rem;
    height: 0.5rem;
    border-radius: 999px;
    background: #e2e8f0;
    overflow: hidden;
  }
  .bar > span {
    display: block;
    height: 100%;
    background: #d97706;
  }
  .link-btn {
    padding: 0;
    border: 0;
    background: none;
    color: var(--accent-strong);
    font-weight: 600;
    text-decoration: underline;
    cursor: pointer;
  }
  @media (max-width: 640px) {
    .kpi.wide {
      grid-column: auto;
    }
    .table-wrap table,
    .table-wrap thead,
    .table-wrap tbody,
    .table-wrap tr,
    .table-wrap th,
    .table-wrap td {
      display: block;
      white-space: normal;
    }
    .table-wrap thead {
      position: absolute;
      width: 1px;
      height: 1px;
      overflow: hidden;
      clip-path: inset(50%);
    }
    .table-wrap tr {
      padding: 0.5rem 0;
      border-bottom: 1px solid var(--border);
    }
    .table-wrap th,
    .table-wrap td {
      display: flex;
      justify-content: space-between;
      gap: 1rem;
      padding: 0.25rem 0.5rem;
      border: 0;
      text-align: right;
    }
    .table-wrap th::before,
    .table-wrap td::before {
      content: attr(data-label);
      color: var(--muted);
      font-weight: 600;
      text-align: left;
    }
  }
</style>
