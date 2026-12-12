'use strict';

const byId = id => document.getElementById(id);
const token = new URLSearchParams(location.hash.slice(1)).get('token');
let nodesById = new Map();
const states = {
  fresh: 'Aggiornato', stale: 'Dato obsoleto', unreachable: 'Irraggiungibile',
  not_configured: 'Da configurare', worker_unavailable: 'Worker non disponibile'
};
const platforms = { linux: 'Linux', windows: 'Windows', android: 'Android' };
const accessModes = { ask: 'Ask · Su approvazione', full: 'Full · Accesso completo' };
const historyUnits = {
  cpu: { scale: 1, unit: '%', max: 100 },
  memory: { scale: 2 ** 30, unit: ' GiB' },
  vram: { scale: 2 ** 30, unit: ' GiB' },
  storage: { scale: 2 ** 30, unit: ' GiB' },
  reserved: { scale: 1, unit: '' },
  rtt: { scale: 0.001, unit: ' ms' }
};
const chart = window.echarts?.init(byId('chart'), null, { renderer: 'canvas' });
let historyRequest = 0;
let historyBusy = false;
let currentBusy = false;

async function request(path) {
  if (!token) throw new Error('Credenziale del monitor assente');
  const response = await fetch(path, { headers: { Authorization: 'Bearer ' + token } });
  if (!response.ok) throw new Error('Servizio monitor non disponibile');
  return response.json();
}

function bytes(value) {
  return value == null ? '—' : new Intl.NumberFormat('it', { maximumFractionDigits: 1 }).format(value / 2 ** 30) + ' GiB';
}

function tableRow(values, state) {
  const row = document.createElement('tr');
  for (const [index, value] of values.entries()) {
    const cell = row.insertCell();
    cell.textContent = value;
    if (index === 1 && state) cell.dataset.state = state;
  }
  return row;
}

function rowFor(item) {
  return tableRow([item.label, states[item.state] || 'Sconosciuto',
    item.cpu == null ? '—' : item.cpu.toLocaleString('it') + '%',
    bytes(item.memory_used), observationTime(item.observed_at)], item.state);
}

function gpuRow(item) {
  const gpu = item.gpu;
  const vram = gpu?.vram_total == null ? '—' : bytes(gpu.vram_used) + ' / ' + bytes(gpu.vram_total);
  return tableRow([item.label, gpu?.observed_devices ?? '—', vram]);
}

function networkRow(item) {
  const capacity = item.storage == null ? '—' : bytes(item.storage.free_bytes) + ' / ' + bytes(item.storage.total_bytes);
  const latency = item.rtt == null ? '—' : Math.round(item.rtt * 1000).toLocaleString('it') + ' ms';
  return tableRow([item.label, capacity, latency]);
}

function workloadRow(item) {
  const jobs = item.jobs;
  const pending = jobs == null ? '—' : (jobs.pending ?? 0) + (jobs.queued ?? 0);
  const count = key => jobs == null ? '—' : jobs[key] ?? 0;
  const slots = item.reserved == null ? '—' : item.reserved + ' / ' + item.max_jobs;
  const cpu = item.reserved_cpu_millis == null ? '—'
    : (item.reserved_cpu_millis / 1000).toLocaleString('it') + ' CPU';
  return tableRow([item.label, pending, count('running'), count('completed'), count('failed'),
    slots, cpu, bytes(item.reserved_memory_bytes)]);
}

function observationTime(timestamp) {
  return timestamp == null ? '—' : new Date(timestamp * 1000).toLocaleTimeString('it-IT');
}

function renderNodeDetails() {
  const node = nodesById.get(byId('detail-node').value) ?? {};
  const workerStates = { true: 'Disponibile', false: 'Non disponibile' };
  const executionStates = { true: 'Abilitata', false: 'Disabilitata' };
  byId('detail-system').textContent = platforms[node.os] ?? '—';
  byId('detail-sample').textContent = states[node.state] ?? '—';
  byId('detail-observed').textContent = observationTime(node.observed_at);
  byId('detail-worker').textContent = workerStates[node.worker_fresh] ?? '—';
  byId('detail-mode').textContent = accessModes[node.access_mode] ?? '—';
  byId('detail-native').textContent = executionStates[node.native_execution] ?? '—';
}

function replaceNodes(select, rows, includeAll) {
  const selection = select.value;
  const first = includeAll ? [new Option('Tutti', '')] : [];
  select.replaceChildren(...first, ...rows.map(row => new Option(row.label, row.id)));
  if (nodesById.has(selection)) select.value = selection;
}

function render(snapshot) {
  const rows = snapshot.nodes;
  const accessible = rows.filter(node => !['unreachable', 'not_configured'].includes(node.state));
  byId('reachable').textContent = rows.length ? accessible.length + ' / ' + rows.length : '—';
  byId('ready').textContent = rows.length ? rows.filter(node => node.state === 'fresh').length : '—';
  const sampled = rows.filter(node => node.jobs != null);
  byId('jobs').textContent = sampled.length
    ? sampled.reduce((sum, node) => sum + (node.jobs?.running ?? 0), 0) : '—';
  byId('reserved').textContent = sampled.length && sampled.every(node => node.reserved != null)
    ? sampled.reduce((sum, node) => sum + node.reserved, 0) : '—';
  byId('nodes').replaceChildren(...rows.map(rowFor));
  byId('gpu-nodes').replaceChildren(...rows.map(gpuRow));
  byId('network-nodes').replaceChildren(...rows.map(networkRow));
  byId('workload-nodes').replaceChildren(...rows.map(workloadRow));
  let freshness = 'Attendo i dati dal Core…';
  if (snapshot.collection_error) freshness = 'Raccolta temporaneamente indisponibile';
  else if (snapshot.updated_at) freshness = 'Ultima lettura ' + new Date(snapshot.updated_at * 1000).toLocaleTimeString('it-IT');
  byId('refresh').textContent = freshness;
  const catalogChanged = rows.length !== nodesById.size || rows.some(row => nodesById.get(row.id)?.label !== row.label);
  nodesById = new Map(rows.map(row => [row.id, row]));
  if (catalogChanged) {
    replaceNodes(byId('node'), rows, true);
    replaceNodes(byId('detail-node'), rows, false);
  }
  renderNodeDetails();
}

async function refreshCurrent() {
  if (currentBusy) return;
  currentBusy = true;
  try { render(await request('/api/snapshot')); }
  catch { byId('refresh').textContent = 'Servizio monitor non disponibile'; }
  finally { currentBusy = false; }
}

async function refreshHistory(forced = false) {
  if (historyBusy && !forced) return;
  historyBusy = true;
  const version = ++historyRequest;
  const metric = byId('metric').value;
  const { scale, unit, max } = historyUnits[metric];
  const span = byId('span').value;
  const node = byId('node').value;
  const status = byId('history-status');
  try {
    const query = new URLSearchParams({ metric, span });
    const data = await request('/api/history?' + query);
    if (version !== historyRequest) return;
    if (!chart) { status.textContent = 'Bundle locale di Apache ECharts mancante.'; return; }
    if (!data.available) {
      chart.clear();
      status.textContent = 'Storico Prometheus non disponibile. Lo stato corrente resta visibile.';
      return;
    }
    const series = data.series.filter(item => !node || item.metric.node_id === node).map(item => {
      const id = item.metric.node_id;
      const points = [];
      let last = null;
      for (const [timestamp, value] of item.values) {
        const number = Number(value);
        if (last !== null && timestamp - last > data.step * 1.5)
          points.push([(last + data.step) * 1000, null]);
        points.push([timestamp * 1000,
          Number.isFinite(number) ? number / scale : null]);
        last = timestamp;
      }
      return { name: nodesById.get(id)?.label || id, type: 'line', showSymbol: false, connectNulls: false,
        data: points };
    });
    status.textContent = series.length ? '' : 'Nessun campione nell’intervallo selezionato.';
    chart.setOption({
      color: ['#60e1d0', '#80a9ff', '#f3bb6f', '#dc91df', '#8cd18a'],
      textStyle: { color: '#b8c8d8' },
      tooltip: { trigger: 'axis', renderMode: 'richText' },
      aria: { enabled: true },
      legend: { show: series.length > 1, textStyle: { color: '#b8c8d8' } },
      grid: { top: 35, bottom: 30, left: 52, right: 24 },
      xAxis: { type: 'time', axisLabel: { color: '#9eb1c5' }, axisLine: { lineStyle: { color: '#405367' } } },
      yAxis: { type: 'value', min: 0, max,
        axisLabel: { color: '#9eb1c5', formatter: '{value}' + unit },
        splitLine: { lineStyle: { color: '#2a3848' } } },
      series
    }, { notMerge: true });
  } catch {
    if (version === historyRequest) status.textContent = 'Storico temporaneamente non disponibile.';
  } finally {
    if (version === historyRequest) historyBusy = false;
  }
}

for (const id of ['metric', 'span', 'node']) byId(id).addEventListener('change', () => refreshHistory(true));
byId('detail-node').addEventListener('change', renderNodeDetails);
window.addEventListener('resize', () => chart?.resize());
byId('fullscreen').addEventListener('click', () => {
  if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
  else document.documentElement.requestFullscreen().catch(() => {});
});
await refreshCurrent();
await refreshHistory();
setInterval(refreshCurrent, 5000);
setInterval(refreshHistory, 15000);
