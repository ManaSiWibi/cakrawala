<script lang="ts">
  import { untrack } from 'svelte';
  import {
    ADMIN_TOKEN_KEY,
    AdminApiError,
    cancelAdminJob,
    createAdminJob,
    fetchAdminJobs,
    fetchAdminStatus,
    grabberProtocols,
    intInRange,
    isActive,
    jobTypes,
    limits,
    parsePorts,
    tldError,
    type AdminJob,
    type AdminStatus,
    type GrabberProtocol,
    type JobRequest,
    type JobType,
  } from './admin';

  const POLL_MS = 15_000;
  const JOB_LIMIT = 20;

  const numberFormat = new Intl.NumberFormat();
  const dateFormat = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' });

  const typeDescriptions: Record<JobType, string> = {
    resolver: 'Resolve domains from the configured domain list and enrich hosts.',
    scanner: 'Scan explicit ports on known hosts.',
    grabber: 'Grab banners for selected protocols from known services.',
  };

  let token = $state(sessionStorage.getItem(ADMIN_TOKEN_KEY) ?? '');
  let tokenInput = $state('');

  let status = $state<AdminStatus>();
  let jobs = $state<AdminJob[]>([]);
  let loaded = $state(false);
  let loadError = $state('');
  let disabled = $state(false);
  let updatedAt = $state<Date>();

  let actionError = $state('');
  let actionNotice = $state('');
  let busy = $state(false);

  // Form state.
  let type = $state<JobType>('resolver');
  let resolverWorkers = $state<number | null>(50);
  let resolverSkipDays = $state<number | null>(0);
  let resolverOnlyNew = $state(false);

  let scannerDays = $state<number | null>(3);
  let scannerWorkers = $state<number | null>(100);
  let scannerPorts = $state('80,443');
  let scannerTransport = $state<'tcp' | 'udp'>('tcp');
  let scannerTld = $state('');

  let grabberProtocolsSelected = $state<GrabberProtocol[]>(['http']);
  let grabberDays = $state<number | null>(3);
  let grabberWorkers = $state<number | null>(100);
  let grabberRescan = $state(false);
  let grabberTld = $state('');

  // Pending confirmations (launch request or job id to cancel).
  let confirmLaunch = $state<JobRequest>();
  let confirmCancel = $state<AdminJob>();

  let refreshRequest: AbortController | undefined;

  const activeJob = $derived(jobs.find(isActive));

  const draft = $derived.by((): { request?: JobRequest; errors: Record<string, string> } => {
    const errors: Record<string, string> = {};
    const range = (label: string, value: number | null, [min, max]: readonly [number, number]) => {
      if (!intInRange(value, min, max)) errors[label] = `Enter a whole number from ${min} to ${max}.`;
    };

    if (type === 'resolver') {
      range('workers', resolverWorkers, limits.resolver.workers);
      range('skip', resolverSkipDays, limits.resolver.skipRecentDays);
      if (Object.keys(errors).length > 0) return { errors };
      return {
        errors,
        request: {
          type,
          parameters: {
            workers: resolverWorkers as number,
            skip_recent_days: resolverSkipDays as number,
            only_new: resolverOnlyNew,
          },
        },
      };
    }

    if (type === 'scanner') {
      range('days', scannerDays, limits.scanner.days);
      range('workers', scannerWorkers, limits.scanner.workers);
      const ports = parsePorts(scannerPorts);
      if (ports.error) errors.ports = ports.error;
      const tld = tldError(scannerTld);
      if (tld) errors.tld = tld;
      if (Object.keys(errors).length > 0) return { errors };
      const parameters = {
        days: scannerDays as number,
        workers: scannerWorkers as number,
        ports: ports.ports as string,
        transport: scannerTransport,
        ...(scannerTld.trim() ? { tld: scannerTld.trim() } : {}),
      };
      return { errors, request: { type, parameters } };
    }

    range('days', grabberDays, limits.grabber.days);
    range('workers', grabberWorkers, limits.grabber.workers);
    if (grabberProtocolsSelected.length === 0) errors.protocols = 'Select at least one protocol.';
    else if (grabberProtocolsSelected.length > limits.grabber.maxProtocols)
      errors.protocols = `Select at most ${limits.grabber.maxProtocols} protocols.`;
    const tld = tldError(grabberTld);
    if (tld) errors.tld = tld;
    if (Object.keys(errors).length > 0) return { errors };
    const parameters = {
      protocols: [...grabberProtocolsSelected],
      days: grabberDays as number,
      workers: grabberWorkers as number,
      rescan: grabberRescan,
      ...(grabberTld.trim() ? { tld: grabberTld.trim() } : {}),
    };
    return { errors, request: { type, parameters } };
  });

  function describeError(error: unknown): string {
    if (error instanceof AdminApiError) {
      if (error.status === 401) return 'The admin token was rejected.';
      if (error.status === 503) {
        return 'Admin is disabled: the server has no ADMIN_TOKEN configured. An operator must set ADMIN_TOKEN on the API service and restart it.';
      }
      return error.message;
    }
    return error instanceof Error ? error.message : String(error);
  }

  function signOut() {
    refreshRequest?.abort();
    sessionStorage.removeItem(ADMIN_TOKEN_KEY);
    token = '';
    status = undefined;
    jobs = [];
    loaded = false;
    loadError = '';
    disabled = false;
    updatedAt = undefined;
    actionError = '';
    actionNotice = '';
    confirmLaunch = undefined;
    confirmCancel = undefined;
  }

  function saveToken(event: SubmitEvent) {
    event.preventDefault();
    const value = tokenInput.trim();
    if (!value) return;
    sessionStorage.setItem(ADMIN_TOKEN_KEY, value);
    token = value;
    tokenInput = '';
  }

  async function refresh(currentToken: string) {
    refreshRequest?.abort();
    const controller = (refreshRequest = new AbortController());
    try {
      const [nextStatus, nextJobs] = await Promise.all([
        fetchAdminStatus(currentToken, controller.signal),
        fetchAdminJobs(currentToken, JOB_LIMIT, controller.signal),
      ]);
      if (controller.signal.aborted) return;
      status = nextStatus;
      jobs = nextJobs;
      loadError = '';
      disabled = false;
      updatedAt = new Date();
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof AdminApiError && error.status === 401) {
        signOut();
        loadError = describeError(error);
        return;
      }
      disabled = error instanceof AdminApiError && error.status === 503;
      loadError = describeError(error);
    } finally {
      if (refreshRequest === controller) loaded = true;
    }
  }

  // Poll while the panel is displayed and a token is present; the cleanup runs on destroy.
  $effect(() => {
    const current = token;
    if (!current) return;
    untrack(() => void refresh(current));
    const timer = setInterval(() => {
      if (!document.hidden) void refresh(current);
    }, POLL_MS);
    return () => {
      clearInterval(timer);
      refreshRequest?.abort();
    };
  });

  function requestLaunch() {
    actionError = '';
    actionNotice = '';
    confirmCancel = undefined;
    if (draft.request) confirmLaunch = draft.request;
  }

  async function launch() {
    const request = confirmLaunch;
    if (!request || busy) return;
    busy = true;
    actionError = '';
    try {
      const job = await createAdminJob(token, request);
      actionNotice = `Started ${job.type || request.type} job ${job.id}.`;
      confirmLaunch = undefined;
      await refresh(token);
    } catch (error) {
      actionError = describeError(error);
      confirmLaunch = undefined;
      void refresh(token);
    } finally {
      busy = false;
    }
  }

  async function cancel() {
    const job = confirmCancel;
    if (!job || busy) return;
    busy = true;
    actionError = '';
    actionNotice = '';
    try {
      await cancelAdminJob(token, job.id);
      actionNotice = `Cancellation requested for job ${job.id}.`;
      confirmCancel = undefined;
      await refresh(token);
    } catch (error) {
      actionError = describeError(error);
      confirmCancel = undefined;
      void refresh(token);
    } finally {
      busy = false;
    }
  }

  function toggleProtocol(protocol: GrabberProtocol, checked: boolean) {
    grabberProtocolsSelected = checked
      ? [...grabberProtocolsSelected, protocol]
      : grabberProtocolsSelected.filter((p) => p !== protocol);
  }

  function focusOnMount(node: HTMLElement) {
    node.focus();
  }

  function formatDate(value: string | null): string {
    if (!value) return '—';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? value : dateFormat.format(date);
  }

  function formatParameters(parameters: Record<string, unknown>): string {
    return Object.entries(parameters)
      .map(([key, value]) => `${key}=${Array.isArray(value) ? value.join(',') : String(value)}`)
      .join(' ');
  }

  const kpis = $derived(
    status
      ? [
          { label: 'Active services', value: status.active_services },
          { label: 'Hosts', value: status.hosts },
          { label: 'Domains', value: status.domains },
          { label: 'Services (24h)', value: status.services_24h },
          { label: 'DNS records (24h)', value: status.dns_records_24h },
          { label: 'Domains (24h)', value: status.domains_24h },
          { label: 'Scanner failures (24h)', value: status.scanner_failures_24h, bad: status.scanner_failures_24h > 0 },
          { label: 'Grabber failures (24h)', value: status.grabber_failures_24h, bad: status.grabber_failures_24h > 0 },
        ]
      : [],
  );
</script>

<section class="admin" aria-labelledby="admin-heading">
  <div class="head">
    <div>
      <h2 id="admin-heading">Scan administration</h2>
      <p class="muted small">
        Operator actions run allowlisted jobs on the server, one at a time.
        {#if updatedAt}Updated {dateFormat.format(updatedAt)}; refreshes every {POLL_MS / 1000}s.{/if}
      </p>
    </div>
    {#if token}
      <div class="actions">
        <button type="button" class="secondary" onclick={() => refresh(token)}>Refresh</button>
        <button type="button" class="secondary" onclick={signOut}>Forget admin token</button>
      </div>
    {/if}
  </div>

  {#if !token}
    <form class="panel token" onsubmit={saveToken}>
      <div class="field">
        <label for="admin-token">Admin token</label>
        <input
          id="admin-token"
          type="password"
          autocomplete="off"
          spellcheck="false"
          bind:value={tokenInput}
          aria-describedby="admin-token-help"
        />
        <span id="admin-token-help" class="muted small">
          This is the server's ADMIN_TOKEN, separate from the search API token. Kept in this browser tab's session storage only.
        </span>
      </div>
      <button type="submit" disabled={!tokenInput.trim()}>Unlock</button>
    </form>
    {#if loadError}
      <p class="alert" role="alert">{loadError}</p>
    {/if}
  {:else if disabled}
    <p class="alert" role="alert">{loadError}</p>
  {:else}
    {#if loadError}
      <p class="alert" role="alert">Could not refresh admin data: {loadError}</p>
    {/if}
    {#if actionError}
      <p class="alert" role="alert">{actionError}</p>
    {/if}
    {#if actionNotice}
      <p class="notice" role="status">{actionNotice}</p>
    {/if}

    <div class="kpis" aria-busy={!loaded} aria-label="Scan metrics" role="group">
      {#if kpis.length > 0}
        {#each kpis as kpi (kpi.label)}
          <div class="kpi" class:bad={kpi.bad}>
            <span class="muted small">{kpi.label}</span>
            <strong>{numberFormat.format(kpi.value)}</strong>
          </div>
        {/each}
      {:else}
        <p class="state">{loaded ? 'No status available.' : 'Loading status…'}</p>
      {/if}
    </div>

    <div class="grid">
      <section class="panel" aria-labelledby="run-heading">
        <h3 id="run-heading">Run a job</h3>
        {#if activeJob}
          <p class="muted small" role="status">
            A {activeJob.type} job is {activeJob.status}; wait for it to finish or cancel it before starting another.
          </p>
        {/if}
        <form
          onsubmit={(event) => {
            event.preventDefault();
            requestLaunch();
          }}
          novalidate
        >
          <div class="field">
            <label for="job-type">Job type</label>
            <select id="job-type" bind:value={type} aria-describedby="job-type-help">
              {#each jobTypes as t (t)}
                <option value={t}>{t}</option>
              {/each}
            </select>
            <span id="job-type-help" class="muted small">{typeDescriptions[type]}</span>
          </div>

          {#if type === 'resolver'}
            <div class="fields">
              <div class="field">
                <label for="r-workers">Workers ({limits.resolver.workers[0]}–{limits.resolver.workers[1]})</label>
                <input
                  id="r-workers"
                  type="number"
                  inputmode="numeric"
                  min={limits.resolver.workers[0]}
                  max={limits.resolver.workers[1]}
                  step="1"
                  bind:value={resolverWorkers}
                  aria-invalid={draft.errors.workers ? 'true' : undefined}
                  aria-describedby={draft.errors.workers ? 'r-workers-err' : undefined}
                />
                {#if draft.errors.workers}<span id="r-workers-err" class="field-error">{draft.errors.workers}</span>{/if}
              </div>
              <div class="field">
                <label for="r-skip">Skip recent days ({limits.resolver.skipRecentDays[0]}–{limits.resolver.skipRecentDays[1]})</label>
                <input
                  id="r-skip"
                  type="number"
                  inputmode="numeric"
                  min={limits.resolver.skipRecentDays[0]}
                  max={limits.resolver.skipRecentDays[1]}
                  step="1"
                  bind:value={resolverSkipDays}
                  aria-invalid={draft.errors.skip ? 'true' : undefined}
                  aria-describedby={draft.errors.skip ? 'r-skip-err' : undefined}
                />
                {#if draft.errors.skip}<span id="r-skip-err" class="field-error">{draft.errors.skip}</span>{/if}
              </div>
            </div>
            <label class="check"><input type="checkbox" bind:checked={resolverOnlyNew} /> Only new domains</label>
          {:else if type === 'scanner'}
            <div class="fields">
              <div class="field">
                <label for="s-days">Days ({limits.scanner.days[0]}–{limits.scanner.days[1]})</label>
                <input
                  id="s-days"
                  type="number"
                  inputmode="numeric"
                  min={limits.scanner.days[0]}
                  max={limits.scanner.days[1]}
                  step="1"
                  bind:value={scannerDays}
                  aria-invalid={draft.errors.days ? 'true' : undefined}
                  aria-describedby={draft.errors.days ? 's-days-err' : undefined}
                />
                {#if draft.errors.days}<span id="s-days-err" class="field-error">{draft.errors.days}</span>{/if}
              </div>
              <div class="field">
                <label for="s-workers">Workers ({limits.scanner.workers[0]}–{limits.scanner.workers[1]})</label>
                <input
                  id="s-workers"
                  type="number"
                  inputmode="numeric"
                  min={limits.scanner.workers[0]}
                  max={limits.scanner.workers[1]}
                  step="1"
                  bind:value={scannerWorkers}
                  aria-invalid={draft.errors.workers ? 'true' : undefined}
                  aria-describedby={draft.errors.workers ? 's-workers-err' : undefined}
                />
                {#if draft.errors.workers}<span id="s-workers-err" class="field-error">{draft.errors.workers}</span>{/if}
              </div>
              <div class="field">
                <label for="s-transport">Transport</label>
                <select id="s-transport" bind:value={scannerTransport}>
                  <option value="tcp">tcp</option>
                  <option value="udp">udp</option>
                </select>
              </div>
            </div>
            <div class="field">
              <label for="s-ports">Ports (comma-separated, up to {limits.scanner.maxPorts})</label>
              <input
                id="s-ports"
                type="text"
                class="mono"
                placeholder="80,443,8080"
                autocomplete="off"
                spellcheck="false"
                bind:value={scannerPorts}
                aria-invalid={draft.errors.ports ? 'true' : undefined}
                aria-describedby={draft.errors.ports ? 's-ports-err' : 's-ports-help'}
              />
              {#if draft.errors.ports}
                <span id="s-ports-err" class="field-error">{draft.errors.ports}</span>
              {:else}
                <span id="s-ports-help" class="muted small">Explicit ports only; ranges and full scans are not allowed.</span>
              {/if}
            </div>
            <div class="field">
              <label for="s-tld">TLD filter (optional)</label>
              <input
                id="s-tld"
                type="text"
                class="mono"
                placeholder="id"
                maxlength={limits.scanner.maxTld}
                autocomplete="off"
                spellcheck="false"
                bind:value={scannerTld}
                aria-invalid={draft.errors.tld ? 'true' : undefined}
                aria-describedby={draft.errors.tld ? 's-tld-err' : undefined}
              />
              {#if draft.errors.tld}<span id="s-tld-err" class="field-error">{draft.errors.tld}</span>{/if}
            </div>
          {:else}
            <fieldset aria-describedby={draft.errors.protocols ? 'g-protocols-err' : undefined}>
              <legend>Protocols (up to {limits.grabber.maxProtocols})</legend>
              <div class="protocols">
                {#each grabberProtocols as protocol (protocol)}
                  <label class="check">
                    <input
                      type="checkbox"
                      checked={grabberProtocolsSelected.includes(protocol)}
                      onchange={(event) => toggleProtocol(protocol, event.currentTarget.checked)}
                    />
                    {protocol}
                  </label>
                {/each}
              </div>
              {#if draft.errors.protocols}<span id="g-protocols-err" class="field-error">{draft.errors.protocols}</span>{/if}
            </fieldset>
            <div class="fields">
              <div class="field">
                <label for="g-days">Days ({limits.grabber.days[0]}–{limits.grabber.days[1]})</label>
                <input
                  id="g-days"
                  type="number"
                  inputmode="numeric"
                  min={limits.grabber.days[0]}
                  max={limits.grabber.days[1]}
                  step="1"
                  bind:value={grabberDays}
                  aria-invalid={draft.errors.days ? 'true' : undefined}
                  aria-describedby={draft.errors.days ? 'g-days-err' : undefined}
                />
                {#if draft.errors.days}<span id="g-days-err" class="field-error">{draft.errors.days}</span>{/if}
              </div>
              <div class="field">
                <label for="g-workers">Workers ({limits.grabber.workers[0]}–{limits.grabber.workers[1]})</label>
                <input
                  id="g-workers"
                  type="number"
                  inputmode="numeric"
                  min={limits.grabber.workers[0]}
                  max={limits.grabber.workers[1]}
                  step="1"
                  bind:value={grabberWorkers}
                  aria-invalid={draft.errors.workers ? 'true' : undefined}
                  aria-describedby={draft.errors.workers ? 'g-workers-err' : undefined}
                />
                {#if draft.errors.workers}<span id="g-workers-err" class="field-error">{draft.errors.workers}</span>{/if}
              </div>
            </div>
            <label class="check"><input type="checkbox" bind:checked={grabberRescan} /> Rescan already-grabbed services</label>
            <div class="field">
              <label for="g-tld">TLD filter (optional)</label>
              <input
                id="g-tld"
                type="text"
                class="mono"
                placeholder="id"
                maxlength={limits.grabber.maxTld}
                autocomplete="off"
                spellcheck="false"
                bind:value={grabberTld}
                aria-invalid={draft.errors.tld ? 'true' : undefined}
                aria-describedby={draft.errors.tld ? 'g-tld-err' : undefined}
              />
              {#if draft.errors.tld}<span id="g-tld-err" class="field-error">{draft.errors.tld}</span>{/if}
            </div>
          {/if}

          {#if confirmLaunch}
            <div class="confirm" role="alertdialog" aria-labelledby="launch-confirm-title" aria-describedby="launch-confirm-body">
              <strong id="launch-confirm-title">Start this {confirmLaunch.type} job?</strong>
              <code id="launch-confirm-body" class="mono">{formatParameters({ ...confirmLaunch.parameters })}</code>
              <div class="actions">
                <button type="button" onclick={launch} disabled={busy} use:focusOnMount>
                  {busy ? 'Starting…' : 'Confirm and start'}
                </button>
                <button type="button" class="secondary" onclick={() => (confirmLaunch = undefined)} disabled={busy}>Back</button>
              </div>
            </div>
          {:else}
            <div class="actions">
              <button type="submit" disabled={busy || !draft.request || !!activeJob}>Review and start…</button>
            </div>
          {/if}
        </form>
      </section>

      <section class="panel" aria-labelledby="jobs-heading">
        <h3 id="jobs-heading">Recent jobs</h3>
        {#if confirmCancel}
          <div class="confirm" role="alertdialog" aria-labelledby="cancel-confirm-title" aria-describedby="cancel-confirm-body">
            <strong id="cancel-confirm-title">Cancel the {confirmCancel.type} job?</strong>
            <span id="cancel-confirm-body" class="muted small mono">{confirmCancel.id}. The job is sent a graceful stop first, then killed if it does not exit.</span>
            <div class="actions">
              <button type="button" class="danger" onclick={cancel} disabled={busy} use:focusOnMount>
                {busy ? 'Cancelling…' : 'Confirm cancel'}
              </button>
              <button type="button" class="secondary" onclick={() => (confirmCancel = undefined)} disabled={busy}>Keep running</button>
            </div>
          </div>
        {/if}
        <div class="table-wrap" aria-busy={!loaded}>
          {#if jobs.length > 0}
            <table>
              <caption class="sr-only">Most recent {JOB_LIMIT} admin jobs</caption>
              <thead>
                <tr>
                  <th scope="col">Type</th>
                  <th scope="col">Status</th>
                  <th scope="col">Parameters</th>
                  <th scope="col">Started</th>
                  <th scope="col">Finished</th>
                  <th scope="col">Exit</th>
                  <th scope="col"><span class="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {#each jobs as job (job.id)}
                  <tr>
                    <td>{job.type}</td>
                    <td><span class="badge" data-status={job.status}>{job.status}</span></td>
                    <td class="params mono">{formatParameters(job.parameters)}</td>
                    <td>{formatDate(job.started_at)}</td>
                    <td>{formatDate(job.finished_at)}</td>
                    <td class="mono">{job.exit_code ?? '—'}</td>
                    <td>
                      {#if isActive(job)}
                        <button
                          type="button"
                          class="secondary small-btn"
                          onclick={() => {
                            confirmLaunch = undefined;
                            actionError = '';
                            actionNotice = '';
                            confirmCancel = job;
                          }}
                          disabled={busy}
                          aria-label={`Cancel ${job.type} job ${job.id}`}
                        >
                          Cancel
                        </button>
                      {/if}
                    </td>
                  </tr>
                {/each}
              </tbody>
            </table>
          {:else}
            <p class="state">{loaded ? 'No jobs have been run yet.' : 'Loading jobs…'}</p>
          {/if}
        </div>
      </section>
    </div>
  {/if}
</section>

<style>
  .admin {
    display: grid;
    gap: 0.75rem;
  }
  .head {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 0.75rem;
  }
  h2 {
    margin: 0 0 0.25rem;
    font-size: 1.05rem;
  }
  h3 {
    margin: 0 0 0.75rem;
    font-size: 1rem;
  }
  p {
    margin: 0;
  }
  .muted {
    color: var(--muted);
  }
  .small {
    font-size: 0.85rem;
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
    min-width: 0;
  }
  .panel form {
    display: grid;
    gap: 0.75rem;
  }
  .token {
    display: flex;
    align-items: flex-end;
    gap: 0.75rem;
    flex-wrap: wrap;
  }
  .token .field {
    flex: 1 1 18rem;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 380px), 1fr));
    gap: 0.75rem;
    align-items: start;
  }
  .fields {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 0.75rem;
  }
  .field {
    display: grid;
    gap: 0.25rem;
  }
  label,
  legend {
    font-size: 0.8rem;
    font-weight: 600;
    color: #334155;
  }
  input[type='text'],
  input[type='password'],
  input[type='number'],
  select {
    width: 100%;
    padding: 0.5rem 0.65rem;
    border: 1px solid var(--border);
    border-radius: 8px;
    background: #fff;
    color: var(--text);
  }
  input[aria-invalid='true'] {
    border-color: var(--danger);
  }
  .field-error {
    color: var(--danger);
    font-size: 0.8rem;
  }
  .check {
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    font-weight: 500;
  }
  fieldset {
    margin: 0;
    padding: 0.6rem 0.75rem 0.7rem;
    border: 1px solid var(--border);
    border-radius: 8px;
    display: grid;
    gap: 0.4rem;
  }
  .protocols {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(100px, 1fr));
    gap: 0.35rem 0.75rem;
  }
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 0.6rem;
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
  button.danger {
    background: var(--danger);
    border-color: var(--danger);
  }
  button.danger:hover:not(:disabled) {
    background: #991b1b;
  }
  button:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .small-btn {
    padding: 0.25rem 0.7rem;
    font-size: 0.8rem;
  }
  .alert,
  .notice {
    padding: 0.6rem 0.8rem;
    border-radius: 8px;
    font-size: 0.9rem;
    overflow-wrap: anywhere;
  }
  .alert {
    border: 1px solid #fecaca;
    background: var(--danger-bg);
    color: var(--danger);
  }
  .notice {
    border: 1px solid #bfdbfe;
    background: #eff6ff;
    color: var(--accent-strong);
  }
  .confirm {
    display: grid;
    gap: 0.5rem;
    padding: 0.75rem 0.9rem;
    border: 1px solid #fde68a;
    border-radius: 8px;
    background: #fffbeb;
    margin-bottom: 0.75rem;
  }
  .panel form .confirm {
    margin-bottom: 0;
  }
  .confirm code {
    overflow-wrap: anywhere;
    font-size: 0.85rem;
  }
  .kpis {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 0.75rem;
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
  .kpi.bad strong {
    color: var(--danger);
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
    padding: 0.5rem 0.65rem;
    text-align: left;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  th {
    background: #f8fafc;
    color: #334155;
    font-size: 0.8rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  .params {
    max-width: 22rem;
    white-space: normal;
    overflow-wrap: anywhere;
    font-size: 0.8rem;
  }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }
  .badge {
    display: inline-block;
    padding: 0.1rem 0.5rem;
    border-radius: 999px;
    background: #f1f5f9;
    color: #334155;
    font-size: 0.8rem;
    font-weight: 600;
  }
  .badge[data-status='running'],
  .badge[data-status='pending'],
  .badge[data-status='queued'],
  .badge[data-status='starting'] {
    background: #dbeafe;
    color: var(--accent-strong);
  }
  .badge[data-status='succeeded'],
  .badge[data-status='completed'] {
    background: #dcfce7;
    color: #166534;
  }
  .badge[data-status='failed'] {
    background: var(--danger-bg);
    color: var(--danger);
  }
  .state {
    padding: 1.5rem 1rem;
    text-align: center;
    color: var(--muted);
  }
  .kpis .state {
    grid-column: 1 / -1;
  }
</style>
