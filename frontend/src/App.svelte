<script lang="ts">
  import { onMount } from 'svelte';
  import ChartCard from './lib/ChartCard.svelte';
  import AdminPanel from './lib/AdminPanel.svelte';
  import { fetchResolverCoverage, fetchResolverProviders, fetchSearch, fetchStats, ApiError } from './lib/api';
  import { buildQuery, emptyFilters, filterFields, FilterError, type Filters } from './lib/query';
  import {
    sortFields,
    type ResolverCoverage,
    type ResolverProviders,
    type SearchResponse,
    type SortField,
    type SortOrder,
    type Stats,
  } from './lib/types';

  const NO_COUNTRY = '__none__';
  // Government second-level labels under a ccTLD: gov.my, go.id, go.th, gouv.fr, gob.mx, mil.id.
  const GOV_LABELS = new Set(['gov', 'go', 'gouv', 'gob', 'govt', 'mil']);
  const coverageTypes = ['a', 'aaaa', 'mx', 'ns', 'txt', 'cname'] as const;

  const PAGE_SIZE = 25;
  const TOKEN_KEY = 'cakrawala.apiToken';

  const columns: ReadonlyArray<{ field: SortField; label: string }> = [
    { field: 'ip_address', label: 'IP address' },
    { field: 'port', label: 'Port' },
    { field: 'protocol', label: 'Protocol' },
    { field: 'software', label: 'Software' },
    { field: 'version', label: 'Version' },
    { field: 'country', label: 'Country' },
    { field: 'city', label: 'City' },
    { field: 'asn', label: 'ASN' },
    { field: 'last_seen', label: 'Last seen' },
  ];

  const regionNames = new Intl.DisplayNames(undefined, { type: 'region' });
  // DisplayNames throws on malformed codes and echoes unknown ones; fall back to the bare code either way.
  function countryLabel(code: string | undefined): string {
    if (!code) return '—';
    try {
      const name = regionNames.of(code.trim().toUpperCase());
      return name && name !== code.trim().toUpperCase() ? `${name} (${code})` : code;
    } catch {
      return code;
    }
  }

  const numberFormat = new Intl.NumberFormat();
  const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  const percentFormat = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });

  const percent = (part: number, whole: number) => (whole > 0 ? percentFormat.format(Math.min(part / whole, 1)) : '—');

  let filters = $state<Filters>({ ...emptyFilters });
  let filterError = $state('');
  let token = $state(sessionStorage.getItem(TOKEN_KEY) ?? '');
  let needsToken = $state(false);

  // Hash routing keeps pages server-agnostic: the Go handler only ever serves index.html.
  type Route = 'explorer' | 'dns' | 'admin';
  const ROUTES: Record<string, Route> = { '#/dns': 'dns', '#/admin': 'admin' };
  const TITLES: Record<Route, string> = {
    explorer: 'Cakrawala — Service intelligence',
    dns: 'DNS coverage — Cakrawala',
    admin: 'Scan administration — Cakrawala',
  };
  let route = $state<Route>(ROUTES[location.hash] ?? 'explorer');
  let mainEl = $state<HTMLElement>();

  // Applied state: what the displayed results and charts correspond to.
  let activeQuery = $state('');
  let sort = $state<SortField>('last_seen');
  let order = $state<SortOrder>('desc');
  let offset = $state(0);

  let search = $state<SearchResponse>();
  let searchError = $state('');
  let searchLoading = $state(false);

  let stats = $state<Stats>();
  let statsError = $state('');
  let statsLoading = $state(false);

  // Resolver coverage is independent of the search query: loaded once, not per search.
  let coverage = $state<ResolverCoverage>();
  let coverageError = $state('');
  let coverageLoading = $state(false);
  let coverageCountry = $state('');
  let coverageSearch = $state('');
  let coverageKind = $state<'all' | 'gov' | 'other'>('all');
  let providers = $state<ResolverProviders>();
  let providersError = $state('');
  let providersLoading = $state(false);

  let searchRequest: AbortController | undefined;
  let statsRequest: AbortController | undefined;
  let coverageRequest: AbortController | undefined;
  let providersRequest: AbortController | undefined;

  function failure(error: unknown): string {
    if (error instanceof ApiError && error.status === 401) {
      needsToken = true;
      return 'Authentication required: enter the API token.';
    }
    return error instanceof Error ? error.message : String(error);
  }

  async function loadSearch() {
    searchRequest?.abort();
    const controller = (searchRequest = new AbortController());
    searchLoading = true;
    searchError = '';
    try {
      const response = await fetchSearch(
        { q: activeQuery, limit: PAGE_SIZE, offset, sort, order },
        token,
        controller.signal,
      );
      if (controller.signal.aborted) return;
      search = response;
    } catch (error) {
      if (controller.signal.aborted) return;
      searchError = failure(error);
    } finally {
      if (searchRequest === controller) searchLoading = false;
    }
  }

  async function loadStats() {
    statsRequest?.abort();
    const controller = (statsRequest = new AbortController());
    statsLoading = true;
    statsError = '';
    try {
      const response = await fetchStats(activeQuery, token, controller.signal);
      if (controller.signal.aborted) return;
      stats = response;
    } catch (error) {
      if (controller.signal.aborted) return;
      statsError = failure(error);
    } finally {
      if (statsRequest === controller) statsLoading = false;
    }
  }

  async function loadCoverage() {
    coverageRequest?.abort();
    const controller = (coverageRequest = new AbortController());
    coverageLoading = true;
    coverageError = '';
    try {
      const response = await fetchResolverCoverage(token, controller.signal);
      if (controller.signal.aborted) return;
      coverage = response;
    } catch (error) {
      if (controller.signal.aborted) return;
      coverageError = failure(error);
    } finally {
      if (coverageRequest === controller) coverageLoading = false;
    }
  }

  async function loadProviders() {
    providersRequest?.abort();
    const controller = (providersRequest = new AbortController());
    providersLoading = true;
    providersError = '';
    try {
      const response = await fetchResolverProviders(token, controller.signal);
      if (controller.signal.aborted) return;
      providers = response;
    } catch (error) {
      if (controller.signal.aborted) return;
      providersError = failure(error);
    } finally {
      if (providersRequest === controller) providersLoading = false;
    }
  }

  function runAll() {
    offset = 0;
    void loadSearch();
    void loadStats();
  }

  function submit(event: SubmitEvent) {
    event.preventDefault();
    try {
      activeQuery = buildQuery(filters);
    } catch (error) {
      if (!(error instanceof FilterError)) throw error;
      filterError = error.message;
      return;
    }
    filterError = '';
    runAll();
  }

  function reset() {
    filters = { ...emptyFilters };
    filterError = '';
    activeQuery = '';
    runAll();
  }

  function changeSort(field: SortField, direction?: SortOrder) {
    if (direction) {
      order = direction;
    } else if (field === sort) {
      order = order === 'asc' ? 'desc' : 'asc';
    } else {
      order = field === 'last_seen' || field === 'first_seen' ? 'desc' : 'asc';
    }
    sort = field;
    offset = 0;
    void loadSearch();
  }

  function page(delta: number) {
    offset = Math.max(0, offset + delta * PAGE_SIZE);
    void loadSearch();
  }

  // Each page loads its own data on first visit; revisiting keeps what is already loaded.
  function enterRoute() {
    if (route === 'dns') {
      if (!coverage && !coverageLoading) void loadCoverage();
      if (!providers && !providersLoading) void loadProviders();
    } else if (route === 'explorer' && !search && !stats && !searchLoading && !statsLoading) {
      runAll();
    }
  }

  function saveToken(event: SubmitEvent) {
    event.preventDefault();
    token = token.trim();
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
    needsToken = false;
    if (route === 'dns') {
      void loadCoverage();
      void loadProviders();
    } else if (route === 'explorer') {
      runAll();
    }
  }

  onMount(() => {
    enterRoute();
    return () => {
      searchRequest?.abort();
      statsRequest?.abort();
      coverageRequest?.abort();
      providersRequest?.abort();
    };
  });

  $effect(() => {
    document.title = TITLES[route];
  });

  const rows = $derived(search?.results ?? []);
  const rangeText = $derived.by(() => {
    if (!search || rows.length === 0) return '';
    const from = search.offset + 1;
    const to = search.offset + rows.length;
    const total = search.total === null ? '' : ` of ${numberFormat.format(search.total)}`;
    return `${numberFormat.format(from)}–${numberFormat.format(to)}${total}`;
  });
  const ariaSort = (field: SortField) => (field === sort ? (order === 'asc' ? 'ascending' : 'descending') : 'none');
  const summary = $derived([
    { label: 'Services', value: stats?.total_services },
    { label: 'Hosts', value: stats?.total_hosts },
    { label: 'Domains', value: stats?.total_domains },
  ]);

  const coverageAll = $derived(coverage?.rows ?? []);
  const coverageDays = $derived(coverage?.window_days ?? 30);
  const coverageCountries = $derived([...new Set(coverageAll.map((row) => row.country).filter(Boolean))].sort());
  const hasGenericTlds = $derived(coverageAll.some((row) => !row.country));
  // A selection that vanished after a stats reload falls back to "all countries".
  const countryFilter = $derived(
    coverageCountry === NO_COUNTRY ? (hasGenericTlds ? NO_COUNTRY : '') : coverageCountries.includes(coverageCountry) ? coverageCountry : '',
  );
  const coverageRows = $derived.by(() => {
    const needle = coverageSearch.trim().toLowerCase().replace(/^\./, '');
    return coverageAll
      .filter((row) => {
        if (countryFilter === NO_COUNTRY ? row.country !== '' : countryFilter !== '' && row.country !== countryFilter) return false;
        if (coverageKind !== 'all') {
          const isGov = row.country !== '' && row.tld.includes('.') && GOV_LABELS.has(row.tld.split('.')[0].toLowerCase());
          if (isGov !== (coverageKind === 'gov')) return false;
        }
        return needle === '' || row.tld.toLowerCase().includes(needle);
      })
      .sort((x, y) => y.checked - x.checked || x.tld.localeCompare(y.tld));
  });
  const coverageTotals = $derived(
    coverageRows.reduce(
      (sum, row) => ({
        checked: sum.checked + row.checked,
        resolved: sum.resolved + row.resolved,
        a: sum.a + row.a,
        aaaa: sum.aaaa + row.aaaa,
        mx: sum.mx + row.mx,
        ns: sum.ns + row.ns,
        txt: sum.txt + row.txt,
        cname: sum.cname + row.cname,
      }),
      { checked: 0, resolved: 0, a: 0, aaaa: 0, mx: 0, ns: 0, txt: 0, cname: 0 },
    ),
  );

  const PROVIDER_LIMIT = 15;
  // Domains belong to exactly one TLD, so per-TLD provider counts add up across the filtered TLDs.
  const providerRows = $derived.by(() => {
    const visible = new Set(coverageRows.map((row) => row.tld));
    const byProvider = new Map<
      string,
      { provider: string; organization: string; asns: Set<number>; countries: Map<string, number>; hosting: number; dns: number; mail: number }
    >();
    for (const row of providers?.rows ?? []) {
      if (!visible.has(row.tld)) continue;
      const sum = byProvider.get(row.provider) ?? {
        provider: row.provider,
        organization: row.organization,
        asns: new Set<number>(),
        countries: new Map<string, number>(),
        hosting: 0,
        dns: 0,
        mail: 0,
      };
      sum.hosting += row.hosting;
      sum.dns += row.dns;
      sum.mail += row.mail;
      for (const asn of row.asns) sum.asns.add(asn);
      for (const { country, domains } of row.countries) sum.countries.set(country, (sum.countries.get(country) ?? 0) + domains);
      byProvider.set(row.provider, sum);
    }
    return [...byProvider.values()]
      .map((sum) => ({ ...sum, topCountries: [...sum.countries].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0])) }))
      .sort((x, y) => y.hosting + y.dns + y.mail - (x.hosting + x.dns + x.mail) || x.provider.localeCompare(y.provider));
  });
</script>

<svelte:window
  onhashchange={() => {
    route = ROUTES[location.hash] ?? 'explorer';
    enterRoute();
    scrollTo(0, 0);
    mainEl?.focus({ preventScroll: true });
  }}
/>

<a
  class="skip"
  href="#main"
  onclick={(event) => {
    event.preventDefault();
    mainEl?.focus();
  }}>Skip to content</a
>

<header class="top">
  <div class="wrap bar">
    <div>
      <h1>Cakrawala</h1>
      <p class="muted">Internet-facing service explorer</p>
    </div>
    <nav class="pages" aria-label="Pages">
      <a href="#/" aria-current={route === 'explorer' ? 'page' : undefined}>Explorer</a>
      <a href="#/dns" aria-current={route === 'dns' ? 'page' : undefined}>DNS coverage</a>
      <a href="#/admin" aria-current={route === 'admin' ? 'page' : undefined}>Administration</a>
    </nav>
    {#if needsToken || token}
      <form class="token" onsubmit={saveToken}>
        <label for="token">API token</label>
        <input id="token" type="password" autocomplete="off" bind:value={token} />
        <button type="submit" class="secondary">Save</button>
      </form>
    {/if}
  </div>
</header>

<main class="wrap" id="main" tabindex="-1" bind:this={mainEl}>
  {#if route === 'admin'}
  <AdminPanel />
  {/if}

  {#if route === 'explorer'}
  <section aria-labelledby="filters-heading" class="panel">
    <h2 id="filters-heading">Filters</h2>
    <form onsubmit={submit} novalidate>
      <div class="fields">
        {#each filterFields as field (field.key)}
          <div class="field">
            <label for={`f-${field.key}`}>{field.label}</label>
            <input
              id={`f-${field.key}`}
              name={field.key}
              type="text"
              autocomplete="off"
              spellcheck="false"
              inputmode={field.inputmode}
              maxlength={field.maxlength}
              placeholder={field.placeholder}
              bind:value={filters[field.key]}
            />
          </div>
        {/each}
      </div>
      {#if filterError}
        <p class="alert" role="alert">{filterError}</p>
      {/if}
      <div class="actions">
        <button type="submit" disabled={searchLoading || statsLoading}>Search</button>
        <button type="button" class="secondary" onclick={reset}>Reset</button>
        {#if activeQuery}
          <code class="active" title="Active query">{activeQuery}</code>
        {/if}
      </div>
    </form>
  </section>

  <section aria-labelledby="overview-heading">
    <h2 id="overview-heading" class="sr-only">Overview</h2>
    {#if statsError}
      <p class="alert" role="alert">Could not load statistics: {statsError}</p>
    {/if}
    <div class="kpis" aria-busy={statsLoading}>
      {#each summary as kpi (kpi.label)}
        <div class="kpi">
          <span class="muted">{kpi.label}</span>
          <strong>{kpi.value === undefined ? '—' : numberFormat.format(kpi.value)}</strong>
        </div>
      {/each}
    </div>
    <div class="charts">
      <ChartCard title="Services by port" kind="bar" items={stats?.services_by_port ?? []} loading={statsLoading} />
      <ChartCard title="Top software" kind="hbar" items={stats?.top_software ?? []} loading={statsLoading} />
      <ChartCard title="Services by country" kind="doughnut" items={stats?.services_by_country ?? []} loading={statsLoading} />
      <ChartCard title="Observations over time" kind="line" items={stats?.observations_over_time ?? []} loading={statsLoading} />
    </div>
  </section>

  {/if}

  {#if route === 'dns'}
  <section aria-labelledby="coverage-heading" class="panel coverage">
    <div class="results-head">
      <div>
        <h2 id="coverage-heading">DNS resolver coverage</h2>
        <p class="muted note">
          Subdomains resolved in the last {coverageDays} days, by TLD. Record columns count domains with an active record
          of that type.
        </p>
      </div>
      <div class="coverage-controls">
        <div class="field">
          <label for="coverage-country">Country</label>
          <select id="coverage-country" value={countryFilter} onchange={(e) => (coverageCountry = e.currentTarget.value)}>
            <option value="">All countries</option>
            {#each coverageCountries as code (code)}
              <option value={code}>{code}</option>
            {/each}
            {#if hasGenericTlds}
              <option value={NO_COUNTRY}>No country (generic TLDs)</option>
            {/if}
          </select>
        </div>
        <div class="field">
          <label for="coverage-kind">Type</label>
          <select id="coverage-kind" bind:value={coverageKind}>
            <option value="all">All TLDs</option>
            <option value="gov">Government (gov, go, gouv, mil…)</option>
            <option value="other">Non-government</option>
          </select>
        </div>
        <div class="field">
          <label for="coverage-tld">TLD</label>
          <input
            id="coverage-tld"
            type="search"
            autocomplete="off"
            spellcheck="false"
            placeholder="e.g. id, co.id, com"
            bind:value={coverageSearch}
          />
        </div>
      </div>
    </div>

    {#if coverageError}
      <p class="alert" role="alert">Could not load resolver coverage: {coverageError}</p>
    {/if}

    <div class="table-wrap" aria-busy={coverageLoading} class:loading={coverageLoading}>
      <table>
        <caption class="sr-only">
          DNS resolver coverage by TLD over the last {coverageDays} days: domains checked, domains resolved, and domains
          with an active record of each type
        </caption>
        <thead>
          <tr>
            <th scope="col">TLD</th>
            <th scope="col">Country</th>
            <th scope="col" class="num">Checked</th>
            <th scope="col" class="num">Resolved</th>
            <th scope="col" class="num">Resolved %</th>
            {#each coverageTypes as type (type)}
              <th scope="col" class="num">{type.toUpperCase()}</th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each coverageRows as row (`${row.tld}|${row.country}`)}
            <tr>
              <th scope="row" class="mono" data-label="TLD">.{row.tld}</th>
              <td data-label="Country">{row.country || '—'}</td>
              <td data-label="Checked" class="num">{numberFormat.format(row.checked)}</td>
              <td data-label="Resolved" class="num">{numberFormat.format(row.resolved)}</td>
              <td data-label="Resolved %" class="num">
                <span class="pct">
                  <span class="bar" aria-hidden="true"><span style:width={percent(row.resolved, row.checked) === '—' ? '0' : `${Math.min(100, (row.resolved / row.checked) * 100)}%`}></span></span>
                  {percent(row.resolved, row.checked)}
                </span>
              </td>
              {#each coverageTypes as type (type)}
                <td data-label={type.toUpperCase()} class="num" title={`${percent(row[type], row.checked)} of checked`}>
                  {numberFormat.format(row[type])}
                </td>
              {/each}
            </tr>
          {/each}
        </tbody>
        {#if coverageRows.length > 0}
          <tfoot>
            <tr>
              <th scope="row" data-label="TLD">Total</th>
              <td data-label="Country">{countryFilter === NO_COUNTRY ? '—' : countryFilter || 'All'}</td>
              <td data-label="Checked" class="num">{numberFormat.format(coverageTotals.checked)}</td>
              <td data-label="Resolved" class="num">{numberFormat.format(coverageTotals.resolved)}</td>
              <td data-label="Resolved %" class="num">{percent(coverageTotals.resolved, coverageTotals.checked)}</td>
              {#each coverageTypes as type (type)}
                <td data-label={type.toUpperCase()} class="num">{numberFormat.format(coverageTotals[type])}</td>
              {/each}
            </tr>
          </tfoot>
        {/if}
      </table>
      {#if coverageLoading && coverageAll.length === 0}
        <p class="state">Loading resolver coverage…</p>
      {:else if !coverageLoading && !coverageError && coverage && coverageRows.length === 0}
        <p class="state">
          {coverageAll.length === 0
            ? `No domains resolved in the last ${coverageDays} days.`
            : 'No TLDs match the selected country, type and search.'}
        </p>
      {/if}
    </div>

    <div class="providers">
      <h3 id="providers-heading">Top providers</h3>
      <p class="muted note">
        Who hosts the {countryFilter === NO_COUNTRY ? 'generic TLDs' : countryFilter ? countryFilter : coverageKind === 'gov' ? 'government' : 'selected'} domains, by
        the network behind each record: <strong>Hosting</strong> = A/AAAA address, <strong>DNS</strong> = nameserver (NS),
        <strong>Mail</strong> = MX. Counts are domains; a domain can use one provider for several roles. Showing the top
        {PROVIDER_LIMIT} providers.
      </p>
      {#if providersError}
        <p class="alert" role="alert">Could not load providers: {providersError}</p>
      {/if}
      <div class="table-wrap" aria-busy={providersLoading} class:loading={providersLoading}>
        <table>
          <caption class="sr-only">
            Top infrastructure providers for the selected TLDs: domains using each provider for hosting, DNS and mail
          </caption>
          <thead>
            <tr>
              <th scope="col">Provider</th>
              <th scope="col">Organization</th>
              <th scope="col">ASN</th>
              <th scope="col">IP location</th>
              <th scope="col" class="num">Hosting</th>
              <th scope="col" class="num">Hosting %</th>
              <th scope="col" class="num">DNS</th>
              <th scope="col" class="num">Mail</th>
            </tr>
          </thead>
          <tbody>
            {#each providerRows.slice(0, PROVIDER_LIMIT) as row (row.provider)}
              <tr>
                <th scope="row" class="mono" data-label="Provider">{row.provider}</th>
                <td data-label="Organization">{row.organization || '—'}</td>
                <td data-label="ASN" class="asn mono" title={[...row.asns].map((n) => `AS${n}`).join(', ')}>
                  {#each [...row.asns].slice(0, 3) as asn, i (asn)}{i > 0 ? ', ' : ''}AS{asn}{/each}{#if row.asns.size > 3}<span class="muted"> +{row.asns.size - 3}</span>{/if}
                  {#if row.asns.size === 0}—{/if}
                </td>
                <td data-label="IP location" class="asn" title={row.topCountries.map(([code, n]) => `${countryLabel(code)}: ${numberFormat.format(n)}`).join('\n')}>
                  {#each row.topCountries.slice(0, 3) as [code], i (code)}{i > 0 ? ', ' : ''}{countryLabel(code)}{/each}{#if row.topCountries.length > 3}<span class="muted"> +{row.topCountries.length - 3}</span>{/if}
                  {#if row.topCountries.length === 0}—{/if}
                </td>
                <td data-label="Hosting" class="num">{numberFormat.format(row.hosting)}</td>
                <td data-label="Hosting %" class="num">{percent(row.hosting, coverageTotals.checked)}</td>
                <td data-label="DNS" class="num">{numberFormat.format(row.dns)}</td>
                <td data-label="Mail" class="num">{numberFormat.format(row.mail)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
        {#if providersLoading && !providers}
          <p class="state">Loading providers…</p>
        {:else if !providersLoading && !providersError && providers && providerRows.length === 0}
          <p class="state">No provider data for the selected TLDs.</p>
        {/if}
      </div>
    </div>
  </section>
  {/if}

  {#if route === 'explorer'}
  <section aria-labelledby="results-heading" class="panel">
    <div class="results-head">
      <h2 id="results-heading">Services <span class="muted range" aria-live="polite">{rangeText}</span></h2>
      <div class="sorter">
        <label for="sort-field">Sort by</label>
        <select id="sort-field" value={sort} onchange={(e) => changeSort(e.currentTarget.value as SortField, order)}>
          {#each sortFields as option (option.value)}
            <option value={option.value}>{option.label}</option>
          {/each}
        </select>
        <label for="sort-order" class="sr-only">Sort order</label>
        <select id="sort-order" value={order} onchange={(e) => changeSort(sort, e.currentTarget.value as SortOrder)}>
          <option value="desc">Descending</option>
          <option value="asc">Ascending</option>
        </select>
      </div>
    </div>

    {#if searchError}
      <p class="alert" role="alert">{searchError}</p>
    {/if}

    <div class="table-wrap" aria-busy={searchLoading} class:loading={searchLoading}>
      <table>
        <thead>
          <tr>
            {#each columns as column (column.field)}
              <th scope="col" aria-sort={ariaSort(column.field)}>
                <button type="button" class="sort" onclick={() => changeSort(column.field)}>
                  {column.label}
                  <span aria-hidden="true" class="arrow">{column.field === sort ? (order === 'asc' ? '▲' : '▼') : ''}</span>
                </button>
              </th>
            {/each}
          </tr>
        </thead>
        <tbody>
          {#each rows as row (`${row.ip_address}|${row.port}|${row.protocol}`)}
            <tr>
              <td data-label="IP address" class="mono">{row.ip_address}</td>
              <td data-label="Port" class="mono">{row.port}</td>
              <td data-label="Protocol">{row.protocol}</td>
              <td data-label="Software">{row.software || '—'}</td>
              <td data-label="Version">{row.version || '—'}</td>
              <td data-label="Country">{countryLabel(row.country_code)}</td>
              <td data-label="City">{row.city || '—'}</td>
              <td data-label="ASN" class="asn">
                {#if row.asn}
                  <span class="mono">AS{row.asn}</span>
                  {#if row.organization}<span class="muted"> · {row.organization}</span>{/if}
                {:else}
                  —
                {/if}
              </td>
              <td data-label="Last seen">
                <time datetime={row.last_seen}>{dateFormat.format(new Date(row.last_seen))}</time>
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
      {#if searchLoading && rows.length === 0}
        <p class="state">Loading services…</p>
      {:else if !searchLoading && !searchError && search && rows.length === 0}
        <p class="state">No services match this query.</p>
      {/if}
    </div>

    <nav class="pager" aria-label="Pagination">
      <button type="button" class="secondary" disabled={offset === 0 || searchLoading} onclick={() => page(-1)}>
        Previous
      </button>
      <span class="muted">Page {Math.floor(offset / PAGE_SIZE) + 1}</span>
      <button type="button" class="secondary" disabled={!search?.has_more || searchLoading} onclick={() => page(1)}>
        Next
      </button>
    </nav>
  </section>
  {/if}
</main>

<style>
  .wrap {
    max-width: 1280px;
    margin: 0 auto;
    padding: 0 1rem;
  }
  main {
    display: grid;
    /* minmax(0, 1fr): without it the column grows to the widest table and the page scrolls sideways. */
    grid-template-columns: minmax(0, 1fr);
    gap: 1.25rem;
    padding-block: 1.25rem 3rem;
  }
  main:focus {
    outline: none;
  }
  .skip {
    position: absolute;
    left: 0.75rem;
    top: -4rem;
    z-index: 10;
    padding: 0.5rem 0.9rem;
    border-radius: 8px;
    background: #fff;
    color: var(--accent-strong);
    font-weight: 600;
    text-decoration: none;
    box-shadow: var(--shadow);
  }
  .skip:focus {
    top: 0.75rem;
  }
  .top {
    background: linear-gradient(120deg, #0f172a, #1e3a8a);
    color: #fff;
    padding-block: 1.1rem;
  }
  .top .bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 1rem;
    flex-wrap: wrap;
  }
  h1 {
    margin: 0;
    font-size: 1.5rem;
    letter-spacing: 0.01em;
  }
  .pages {
    display: flex;
    flex-wrap: wrap;
    gap: 0.25rem;
    min-width: 0;
  }
  .pages a {
    padding: 0.4rem 0.85rem;
    border-radius: 8px;
    color: #cbd5e1;
    font-size: 0.9rem;
    font-weight: 600;
    text-decoration: none;
  }
  .pages a:hover {
    background: rgba(255, 255, 255, 0.1);
    color: #fff;
  }
  .pages a[aria-current='page'] {
    background: rgba(255, 255, 255, 0.18);
    color: #fff;
  }
  h2 {
    margin: 0 0 0.75rem;
    font-size: 1.05rem;
  }
  .top .muted {
    color: #cbd5e1;
    margin: 0;
    font-size: 0.9rem;
  }
  .muted {
    color: var(--muted);
  }
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    overflow: hidden;
    clip-path: inset(50%);
    white-space: nowrap;
  }
  .panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: var(--shadow);
    padding: 1rem 1.1rem 1.1rem;
  }

  .fields {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 0.75rem;
  }
  .field {
    display: grid;
    gap: 0.25rem;
  }
  label {
    font-size: 0.8rem;
    font-weight: 600;
    color: #334155;
  }
  input,
  select {
    width: 100%;
    padding: 0.5rem 0.65rem;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: #fff;
    color: var(--text);
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem;
    margin-top: 0.9rem;
  }
  button {
    padding: 0.5rem 1.1rem;
    border: 1px solid var(--accent);
    border-radius: 8px;
    background: var(--accent);
    color: #fff;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s;
  }
  button:hover:not(:disabled) {
    background: var(--accent-strong);
  }
  button.secondary {
    background: #fff;
    color: var(--text);
    border-color: var(--border);
  }
  button.secondary:hover:not(:disabled) {
    background: #f1f5f9;
  }
  button:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .active {
    padding: 0.25rem 0.55rem;
    background: #eff6ff;
    border-radius: 6px;
    color: var(--accent-strong);
    font-size: 0.85rem;
    overflow-wrap: anywhere;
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
  .token {
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }
  .token label {
    color: #e2e8f0;
  }
  .token input {
    width: 14rem;
  }

  .kpis {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 0.75rem;
    margin-bottom: 0.75rem;
  }
  .kpi {
    display: grid;
    padding: 0.8rem 1rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: var(--shadow);
  }
  .kpi strong {
    font-size: 1.6rem;
  }
  .charts {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 420px), 1fr));
    gap: 0.75rem;
  }

  .results-head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 0.75rem;
  }
  .range {
    font-weight: 400;
    font-size: 0.9rem;
    margin-left: 0.4rem;
  }
  .sorter {
    display: flex;
    align-items: center;
    gap: 0.5rem;
  }
  .sorter select {
    width: auto;
  }
  .table-wrap {
    position: relative;
    overflow-x: auto;
    transition: opacity 0.15s;
  }
  .table-wrap.loading {
    opacity: 0.6;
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
  th {
    background: #f8fafc;
    padding: 0;
  }
  tbody tr:hover {
    background: #f8fafc;
  }
  .sort {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 0.4rem;
    width: 100%;
    padding: 0.55rem 0.7rem;
    border: 0;
    border-radius: 0;
    background: transparent;
    color: #334155;
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  .sort:hover:not(:disabled) {
    background: #eef2f7;
  }
  .arrow {
    min-width: 0.8em;
    font-size: 0.7rem;
    color: var(--accent);
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .note {
    margin: -0.4rem 0 0.75rem;
    font-size: 0.85rem;
    max-width: 60ch;
  }
  .coverage-controls {
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem;
  }
  .coverage-controls .field {
    min-width: 11rem;
  }
  .coverage th {
    padding: 0.55rem 0.7rem;
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: #334155;
  }
  .coverage tbody th,
  .coverage tfoot th {
    text-transform: none;
    font-size: 0.9rem;
    background: transparent;
    color: var(--text);
  }
  .coverage tfoot th,
  .coverage tfoot td {
    font-weight: 700;
    background: #f8fafc;
  }
  .coverage .num {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .pct {
    display: inline-flex;
    align-items: center;
    justify-content: flex-end;
    gap: 0.5rem;
  }
  .bar {
    display: inline-block;
    width: 3.5rem;
    height: 0.45rem;
    border-radius: 999px;
    background: #e2e8f0;
    overflow: hidden;
  }
  .bar > span {
    display: block;
    height: 100%;
    background: var(--accent);
  }
  td.asn {
    white-space: normal;
    min-width: 14rem;
    max-width: 24rem;
  }
  .providers {
    margin-top: 1.5rem;
  }
  .providers h3 {
    margin: 0 0 0.25rem;
    font-size: 1rem;
  }
  .state {
    margin: 0;
    padding: 2rem 1rem;
    text-align: center;
    color: var(--muted);
  }
  .pager {
    display: flex;
    justify-content: flex-end;
    align-items: center;
    gap: 0.75rem;
    margin-top: 0.9rem;
  }

  @media (max-width: 760px) {
    .pages {
      width: 100%;
    }
    .pages a {
      padding: 0.5rem 0.7rem;
    }
    .token {
      width: 100%;
    }
    .token input {
      flex: 1;
      width: auto;
    }
    thead {
      display: none;
    }
    table,
    tbody,
    tr,
    td {
      display: block;
    }
    tr {
      padding: 0.5rem 0;
      border-bottom: 1px solid var(--border);
    }
    td {
      display: flex;
      justify-content: space-between;
      gap: 1rem;
      border: 0;
      padding: 0.2rem 0.4rem;
      white-space: normal;
      text-align: right;
    }
    td::before {
      content: attr(data-label);
      color: var(--muted);
      font-size: 0.78rem;
      text-transform: uppercase;
      text-align: left;
    }
    .pager {
      justify-content: space-between;
    }
    .coverage tfoot,
    .coverage tbody th,
    .coverage tfoot th {
      display: block;
    }
    .coverage tbody th,
    .coverage tfoot th {
      padding: 0.2rem 0.4rem;
      border: 0;
    }
    .coverage th[data-label]::before {
      content: attr(data-label);
      color: var(--muted);
      font-size: 0.78rem;
      text-transform: uppercase;
      margin-right: 1rem;
    }
    .coverage .num {
      text-align: right;
    }
  }
</style>
