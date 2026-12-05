// Ringkasan: ambil /api/overview, gambar semua grafik, perbarui tiap 10 dtk.
Chart.defaults.font.family = 'Inter, system-ui, sans-serif';
Chart.defaults.color = '#8a90a6';
Chart.defaults.borderColor = 'rgba(255,255,255,.05)';
Object.assign(Chart.defaults.plugins.tooltip, {
  backgroundColor: 'rgba(13,16,24,.95)', borderColor: 'rgba(255,255,255,.08)', borderWidth: 1,
  padding: 10, cornerRadius: 12, titleColor: '#eef0f6', bodyColor: '#c9cde0', usePointStyle: true, boxPadding: 4,
});
Chart.defaults.plugins.legend.labels = { ...Chart.defaults.plugins.legend.labels, usePointStyle: true, pointStyle: 'circle', boxWidth: 7, boxHeight: 7, color: '#c9cde0' };

const $ = id => document.getElementById(id);
const fmt = n => n.toLocaleString('id-ID');
const ORDER = ['R', 'BF', 'C', 'W', 'D'];
const charts = {};
const ago = ts => { const s = Date.now() / 1000 - ts;
  return s < 90 ? 'baru saja' : s < 5400 ? Math.round(s / 60) + ' mnt lalu' : s < 129600 ? Math.round(s / 3600) + ' jam lalu' : Math.round(s / 86400) + ' hari lalu'; };

function grad(ctx, a, b) {
  const g = ctx.createLinearGradient(0, 0, 0, ctx.canvas.height);
  g.addColorStop(0, a); g.addColorStop(1, b); return g;
}

function upsert(id, cfg) {
  if (charts[id]) { charts[id].data = cfg.data; charts[id].update('none'); return; }
  charts[id] = new Chart($(id), cfg);
}

function flow(k) {
  const pts = [['Baris log', k.events, 40], ['Alert rule biasa', k.alerts, 320], ['Insiden Waskita', k.incidents, 600]];
  const mx = Math.log10(Math.max(k.events, 1) + 1);
  const h = v => 8 + 84 * Math.log10(v + 1) / (mx || 1);
  let d = '', lab = '';
  for (let i = 0; i < 2; i++) {
    const [, a, x1] = pts[i], [, b, x2] = pts[i + 1], m = (x1 + x2) / 2;
    const t1 = 68 - h(a) / 2, b1 = 68 + h(a) / 2, t2 = 68 - h(b) / 2, b2 = 68 + h(b) / 2;
    d += `<path d="M${x1} ${t1} C${m} ${t1} ${m} ${t2} ${x2} ${t2} L${x2} ${b2} C${m} ${b2} ${m} ${b1} ${x1} ${b1} Z" fill="url(#fg${i})"/>`;
  }
  pts.forEach(([n, v, x], i) => {
    const anchor = i === 0 ? 'start' : i === 2 ? 'end' : 'middle';
    lab += `<text x="${x}" y="14" text-anchor="${anchor}" class="n">${fmt(v)}</text><text x="${x}" y="118" text-anchor="${anchor}">${n}</text>`;
  });
  $('flow').innerHTML = `<defs>
    <linearGradient id="fg0"><stop offset="0" stop-color="#b7a8ff" stop-opacity=".55"/><stop offset="1" stop-color="#8a7dff" stop-opacity=".4"/></linearGradient>
    <linearGradient id="fg1"><stop offset="0" stop-color="#8a7dff" stop-opacity=".4"/><stop offset="1" stop-color="#4fe3c1" stop-opacity=".85"/></linearGradient></defs>${d}${lab}`;
}

function chain(c) {
  const xs = [70, 210, 350], ys = [150, 95, 60], mx = Math.max(1, ...Object.values(c));
  let s = `<path d="M${xs[0]} ${ys[0]} C140 150 150 95 ${xs[1]} ${ys[1]} S300 60 ${xs[2]} ${ys[2]}" fill="none" stroke="url(#cg)" stroke-width="2" stroke-dasharray="2 6" stroke-linecap="round"/>
    <defs><linearGradient id="cg"><stop offset="0" stop-color="#338ced"/><stop offset=".5" stop-color="#e76624"/><stop offset="1" stop-color="#00a888"/></linearGradient></defs>`;
  ['R', 'BF', 'C'].forEach((k, i) => {
    const r = 10 + 22 * Math.sqrt((c[k] || 0) / mx);
    s += `<circle cx="${xs[i]}" cy="${ys[i]}" r="${r + 10}" fill="${CLS[k]}" opacity=".12"/>
      <circle cx="${xs[i]}" cy="${ys[i]}" r="${r}" fill="${CLS[k]}" opacity=".9"/>
      <text x="${xs[i]}" y="${ys[i] + r + 34}" text-anchor="middle" class="cnt">${c[k] || 0}</text>
      <text x="${xs[i]}" y="${ys[i] + r + 52}" text-anchor="middle">${NAME[k]}</text>`;
  });
  $('chain').innerHTML = s;
}

async function load() {
  const r = await fetch('/api/overview'); if (!r.ok) return;
  const d = await r.json(), k = d.kpi;

  $('reduction').textContent = k.reduction.toFixed(1).replace('.', ',') + '%';
  $('crit').textContent = k.critical;
  flow(k);
  $('kpis').innerHTML = [
    ['Baris log', fmt(k.events), 'SSH + nginx'], ['Alert rule biasa', fmt(k.alerts), '1 rule = 1 alert (B0)'],
    ['Dikelompokkan', fmt(k.grouped), 'per IP · 30 mnt (B1)'], ['Insiden', fmt(k.incidents), 'gabungan bukti DS'],
    ['Sumber penyerang', fmt(k.sources), 'IP unik'],
  ].map(([a, b, c]) => `<div><span class="eyebrow">${a}</span><b>${b}</b><span class="mute small">${c}</span></div>`).join('');

  // prioritas: cincin
  const P = ['P1', 'P2', 'P3', 'P4'];
  upsert('prioChart', { type: 'doughnut', data: { labels: P.map(p => `${p} · ${PRIO_NAME[p]}`),
    datasets: [{ data: P.map(p => d.priority[p] || 0), backgroundColor: P.map(p => PRIO[p]), borderWidth: 0, spacing: 3, borderRadius: 8 }] },
    options: { cutout: '80%', plugins: { legend: { display: false } }, maintainAspectRatio: true } });
  $('prioLegend').innerHTML = P.map(p => `<span><i style="background:${PRIO[p]}"></i>${p} ${PRIO_NAME[p]} · <b>${d.priority[p] || 0}</b></span>`).join('');

  // timeline
  const t = d.timeline, n = t.ssh.length;
  const labels = Array.from({ length: n }, (_, i) => new Date((t.start + i * t.step) * 1000)
    .toLocaleString('id-ID', t.step >= 86400 ? { day: '2-digit', month: 'short' } : { day: '2-digit', hour: '2-digit', minute: '2-digit' }));
  $('span').textContent = `per ${t.step >= 3600 ? t.step / 3600 + ' jam' : t.step / 60 + ' menit'}`;
  const ctx = $('evChart').getContext('2d');
  upsert('evChart', { type: 'line', data: { labels, datasets: [
      { label: 'SSH', data: t.ssh, borderColor: '#b7a8ff', backgroundColor: grad(ctx, 'rgba(183,168,255,.35)', 'rgba(183,168,255,0)'), fill: true, stack: 's' },
      { label: 'Web (nginx)', data: t.web, borderColor: '#4fe3c1', backgroundColor: grad(ctx, 'rgba(79,227,193,.35)', 'rgba(79,227,193,0)'), fill: true, stack: 's' }] },
    options: { maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
      elements: { line: { tension: .4, borderWidth: 2 }, point: { radius: 0, hoverRadius: 5 } },
      scales: { x: { grid: { display: false }, ticks: { maxTicksLimit: 8 } }, y: { stacked: true, beginAtZero: true, grid: { color: 'rgba(255,255,255,.04)' }, border: { display: false } } },
      plugins: { legend: { align: 'end' } } } });
  upsert('alChart', { type: 'bar', data: { labels, datasets: [
      { label: 'Alert (B0)', data: t.alerts, backgroundColor: 'rgba(138,144,166,.55)', borderRadius: 4, barPercentage: .7, categoryPercentage: .8 },
      { label: 'Insiden', data: t.incidents, backgroundColor: '#ff8a5b', borderRadius: 4, barPercentage: .7, categoryPercentage: .8 }] },
    options: { maintainAspectRatio: false, interaction: { mode: 'index', intersect: false },
      scales: { x: { display: false }, y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,.04)' }, border: { display: false }, ticks: { maxTicksLimit: 3 } } },
      plugins: { legend: { align: 'end' } } } });

  // jenis serangan: polar area
  const cls = ORDER.filter(c => d.classes[c]);
  upsert('clsChart', { type: 'polarArea', data: { labels: cls.map(c => NAME[c]),
    datasets: [{ data: cls.map(c => d.classes[c]), backgroundColor: cls.map(c => CLS[c] + 'cc'), borderColor: '#07080d', borderWidth: 2 }] },
    options: { maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { r: { grid: { color: 'rgba(255,255,255,.06)' }, angleLines: { display: false }, ticks: { display: false } } } } });
  $('clsLegend').innerHTML = cls.length ? cls.map(c => `<span><i style="background:${CLS[c]}"></i>${NAME[c]} · <b>${d.classes[c]}</b></span>`).join('')
    : '<span class="mute">Belum ada insiden</span>';

  chain(d.chain);

  const mxTop = Math.max(1, ...d.top.map(x => x.alerts));
  $('top').innerHTML = d.top.map(x => `<li><span class="mono">${x.key}</span>
      <span>${x.cls ? `<span class="tag" style="color:${CLS[x.cls]}"><i></i>${NAME[x.cls]}</span>` : '<span class="mute small">tanpa insiden</span>'}
      <b style="margin-left:10px">${x.alerts}</b></span>
      <span class="bar"><i style="width:${100 * x.alerts / mxTop}%;background:${CLS[x.cls] || '#8a90a6'}"></i></span></li>`).join('')
    || '<li class="mute">Belum ada alert</li>';

  $('recent').innerHTML = d.recent.map(i => `<li><a href="/incident/${i.id}">
      <span class="glow" style="color:${PRIO[i.priority]}"></span>
      <span><span class="mono">${i.key}</span> <span class="mute">·</span> ${NAME[i.cls]}${i.stage ? ` <span class="mute small">tahap ${NAME[i.stage]}</span>` : ''}<br>
        <span class="mute small">Bel ${i.bel.toFixed(2)} · ${ago(i.updated)}</span></span>
      <span class="prio" style="color:${PRIO[i.priority]}">${i.priority}<span class="mute small" style="font-weight:400"> ${PRIO_NAME[i.priority]}</span></span></a></li>`).join('')
    || '<li class="empty">Belum ada insiden</li>';

  const ind = Object.entries(d.indicators);
  $('indWrap').style.height = Math.max(120, ind.length * 28 + 20) + 'px';
  upsert('indChart', { type: 'bar', data: { labels: ind.map(x => x[0]),
    datasets: [{ label: 'Alert', data: ind.map(x => x[1]), backgroundColor: 'rgba(183,168,255,.7)', borderRadius: 4, barThickness: 10 }] },
    options: { indexAxis: 'y', maintainAspectRatio: false, plugins: { legend: { display: false } },
      scales: { x: { beginAtZero: true, grid: { color: 'rgba(255,255,255,.04)' }, border: { display: false } },
        y: { grid: { display: false }, ticks: { font: { family: 'JetBrains Mono', size: 11 } } } } } });
}

load(); setInterval(load, 10000);
