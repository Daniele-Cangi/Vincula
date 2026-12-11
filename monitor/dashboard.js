'use strict';

const byId = id => document.getElementById(id);
const token = new URLSearchParams(location.hash.slice(1)).get('token');
const labels = new Map();
const states = {
  fresh: 'Aggiornato', stale: 'Dato obsoleto', unreachable: 'Irraggiungibile',
  not_configured: 'Da configurare', worker_unavailable: 'Worker non disponibile'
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

function rowFor(item) {
  const row = document.createElement('tr');
  const date = item.observed_at ? new Date(item.observed_at * 1000).toLocaleTimeString('it-IT') : '—';
  const values = [item.label, states[item.state] || 'Sconosciuto',
    item.cpu == null ? '—' : item.cpu.toLocaleString('it') + '%', bytes(item.memory_used), date];
  for (const [index, value] of values.entries()) {
    const cell = row.insertCell();
    cell.textContent = value;
    if (index === 1) cell.dataset.state = item.state;
  }
  return row;
}

function render(snapshot) {
  const rows = snapshot.nodes;
  const accessible = rows.filter(node => !['unreachable', 'not_configured'].includes(node.state));
  byId('reachable').textContent = rows.length ? accessible.length + ' / ' + rows.length : '—';
  byId('ready').textContent = rows.length ? rows.filter(node => node.state === 'fresh').length : '—';
  const sampled = rows.filter(node => node.state === 'fresh' || node.state === 'worker_unavailable');
  byId('jobs').textContent = sampled.length
    ? sampled.reduce((sum, node) => sum + (node.jobs?.running ?? 0), 0) : '—';
  byId('reserved').textContent = sampled.length
    ? sampled.reduce((sum, node) => sum + (node.reserved ?? 0), 0) : '—';
  byId('nodes').replaceChildren(...rows.map(rowFor));
  byId('refresh').textContent = snapshot.collection_error ? 'Raccolta temporaneamente indisponibile'
    : snapshot.updated_at ? 'Ultima lettura ' + new Date(snapshot.updated_at * 1000).toLocaleTimeString('it-IT')
      : 'Attendo i dati dal Core…';
  const select = byId('node');
  const selection = select.value;
  labels.clear();
  for (const row of rows) labels.set(row.id, row.label);
  select.replaceChildren(new Option('Tutti', ''), ...rows.map(row => new Option(row.label, row.id)));
  select.value = labels.has(selection) ? selection : '';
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
          Number.isFinite(number) ? number / (metric === 'memory' ? 2 ** 30 : 1) : null]);
        last = timestamp;
      }
      return { name: labels.get(id) || id, type: 'line', showSymbol: false, connectNulls: false,
        data: points };
    });
    status.textContent = series.length ? '' : 'Nessun campione nell’intervallo selezionato.';
    chart.setOption({
      color: ['#60e1d0', '#80a9ff', '#f3bb6f', '#dc91df', '#8cd18a'],
      textStyle: { color: '#b8c8d8' },
      tooltip: { trigger: 'axis', renderMode: 'richText' },
      legend: { show: series.length > 1, textStyle: { color: '#b8c8d8' } },
      grid: { top: 35, bottom: 30, left: 52, right: 24 },
      xAxis: { type: 'time', axisLabel: { color: '#9eb1c5' }, axisLine: { lineStyle: { color: '#405367' } } },
      yAxis: { type: 'value', min: 0, max: metric === 'cpu' ? 100 : null,
        axisLabel: { color: '#9eb1c5', formatter: metric === 'cpu' ? '{value}%' : '{value} GiB' },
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
window.addEventListener('resize', () => chart?.resize());
byId('fullscreen').addEventListener('click', () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else document.documentElement.requestFullscreen().catch(() => {});
});
refreshCurrent().then(() => refreshHistory());
setInterval(refreshCurrent, 5000);
setInterval(refreshHistory, 15000);
