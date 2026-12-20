<script lang="ts">
  import {
    ArcElement,
    BarController,
    BarElement,
    CategoryScale,
    Chart,
    DoughnutController,
    Filler,
    Legend,
    LinearScale,
    LineController,
    LineElement,
    PointElement,
    Tooltip,
    type ChartConfiguration,
  } from 'chart.js';
  import type { CountItem } from './types';

  Chart.register(
    ArcElement,
    BarController,
    BarElement,
    CategoryScale,
    DoughnutController,
    Filler,
    Legend,
    LinearScale,
    LineController,
    LineElement,
    PointElement,
    Tooltip,
  );

  interface Props {
    title: string;
    kind: 'bar' | 'hbar' | 'doughnut' | 'line';
    items: CountItem[];
    loading?: boolean;
  }

  let { title, kind, items, loading = false }: Props = $props();

  const palette = ['#2563eb', '#0891b2', '#7c3aed', '#db2777', '#ea580c', '#ca8a04', '#16a34a', '#64748b'];
  const gridColor = 'rgba(100, 116, 139, 0.18)';
  const textColor = '#475569';

  let canvas = $state<HTMLCanvasElement>();
  let chart: Chart | undefined;

  const summary = $derived(
    items.length === 0
      ? `${title}: no data`
      : `${title}: ${items
          .slice(0, 8)
          .map((item) => `${item.label} ${item.count}`)
          .join(', ')}`,
  );

  function configuration(): ChartConfiguration<'bar' | 'line' | 'doughnut'> {
    const animation = matchMedia('(prefers-reduced-motion: reduce)').matches ? false : undefined;
    const base = { responsive: true, maintainAspectRatio: false, animation } as const;
    const tooltip = { mode: 'index', intersect: false } as const;

    if (kind === 'doughnut') {
      return {
        type: 'doughnut',
        data: { labels: [], datasets: [{ data: [], borderWidth: 2, borderColor: '#ffffff' }] },
        options: {
          ...base,
          cutout: '58%',
          plugins: { legend: { position: 'right', labels: { color: textColor, boxWidth: 12 } } },
        },
      };
    }
    if (kind === 'line') {
      return {
        type: 'line',
        data: {
          labels: [],
          datasets: [
            {
              data: [],
              borderColor: palette[0],
              backgroundColor: 'rgba(37, 99, 235, 0.14)',
              fill: true,
              tension: 0.3,
              pointRadius: 2,
              pointHoverRadius: 5,
            },
          ],
        },
        options: {
          ...base,
          interaction: { mode: 'index', intersect: false },
          plugins: { legend: { display: false }, tooltip },
          scales: {
            x: { ticks: { color: textColor, maxTicksLimit: 8, maxRotation: 0 }, grid: { display: false } },
            y: { beginAtZero: true, ticks: { color: textColor, precision: 0 }, grid: { color: gridColor } },
          },
        },
      };
    }

    const horizontal = kind === 'hbar';
    const category = { ticks: { color: textColor }, grid: { display: false } };
    const value = { beginAtZero: true, ticks: { color: textColor, precision: 0 }, grid: { color: gridColor } };
    return {
      type: 'bar',
      data: { labels: [], datasets: [{ data: [], borderRadius: 4, maxBarThickness: 28 }] },
      options: {
        ...base,
        indexAxis: horizontal ? 'y' : 'x',
        plugins: { legend: { display: false } },
        scales: horizontal ? { x: value, y: category } : { x: category, y: value },
      },
    };
  }

  $effect(() => {
    if (!canvas) return;
    const instance = new Chart(canvas, configuration());
    chart = instance;
    return () => {
      instance.destroy();
      chart = undefined;
    };
  });

  $effect(() => {
    const labels = items.map((item) => item.label);
    const data = items.map((item) => item.count);
    if (!chart) return;

    const dataset = chart.data.datasets[0];
    dataset.data = data;
    if (kind === 'doughnut' || kind === 'bar' || kind === 'hbar') {
      dataset.backgroundColor = data.map((_, i) => palette[i % palette.length]);
    }
    chart.data.labels = labels;
    chart.update();
  });
</script>

<figure class="card">
  <figcaption>{title}</figcaption>
  <div class="plot" role="img" aria-label={summary} aria-busy={loading}>
    <canvas bind:this={canvas} class:hidden={items.length === 0} aria-hidden="true"></canvas>
    {#if loading && items.length === 0}
      <p class="note">Loading…</p>
    {:else if items.length === 0}
      <p class="note">No data for this query</p>
    {/if}
  </div>
</figure>

<style>
  .card {
    margin: 0;
    padding: 1rem 1.1rem 1.1rem;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    box-shadow: var(--shadow);
    min-width: 0;
  }
  figcaption {
    font-weight: 600;
    font-size: 0.95rem;
    margin-bottom: 0.75rem;
  }
  .plot {
    position: relative;
    height: 240px;
  }
  .hidden {
    visibility: hidden;
  }
  .note {
    position: absolute;
    inset: 0;
    display: grid;
    place-items: center;
    margin: 0;
    color: var(--muted);
    font-size: 0.9rem;
  }
</style>
