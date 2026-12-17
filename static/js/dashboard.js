/*
 * SentinelWP dashboard: charts (vendored Chart.js) and widget customizer.
 * Server data comes from the non-executable JSON block #swp-dashboard-data,
 * so no template values are interpolated into JavaScript.
 */
(function () {
'use strict';

function readData() {
    const el = document.getElementById('swp-dashboard-data');
    if (!el) return {};
    try { return JSON.parse(el.textContent || '{}'); } catch (e) { return {}; }
}
const DATA = readData();
DATA.urls = DATA.urls || {};

const SWP_WIDGET_CATALOG = DATA.widgetCatalog || [];
const SWP_WIDGET_DEFAULTS = DATA.widgetDefaults || [];
const SWP_WIDGET_STORAGE_KEY = 'sentinel_dashboard_widgets_v5';

function loadWidgetPrefs() {
    try {
        const raw = localStorage.getItem(SWP_WIDGET_STORAGE_KEY);
        if (!raw) return SWP_WIDGET_DEFAULTS.slice();
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed) && parsed.length) return parsed;
    } catch (e) {}
    return SWP_WIDGET_DEFAULTS.slice();
}

function saveWidgetPrefs(ids) {
    localStorage.setItem(SWP_WIDGET_STORAGE_KEY, JSON.stringify(ids));
}

function applyDashboardWidgets() {
    const enabled = new Set(loadWidgetPrefs());
    document.querySelectorAll('.swp-widget[data-widget-id]').forEach(function(el) {
        const id = el.getAttribute('data-widget-id');
        if (enabled.has(id)) el.removeAttribute('hidden');
        else el.setAttribute('hidden', 'hidden');
    });
    // Re-render grade chart if newly shown
    if (enabled.has('grade_mix') && typeof window.__swpEnsureGradeChart === 'function') {
        window.__swpEnsureGradeChart();
    }
}

function renderWidgetCustomizer() {
    const host = document.getElementById('swp-widget-customizer-list');
    if (!host) return;
    const enabled = new Set(loadWidgetPrefs());
    host.replaceChildren();
    (SWP_WIDGET_CATALOG || []).forEach(function(w) {
        const label = document.createElement('label');
        label.className = 'swp-wc-item';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = enabled.has(w.id);
        cb.addEventListener('change', function() {
            const current = new Set(loadWidgetPrefs());
            if (cb.checked) current.add(w.id); else current.delete(w.id);
            // keep at least kpi_strip
            if (!current.size) current.add('kpi_strip');
            saveWidgetPrefs(Array.from(current));
            applyDashboardWidgets();
        });
        const body = document.createElement('div');
        const title = document.createElement('div');
        title.className = 'swp-wc-title';
        title.textContent = String(w.title || w.id || '');
        const tag = document.createElement('span');
        tag.className = 'swp-wc-tag' + (w.default ? ' is-default' : '');
        tag.textContent = w.default ? 'DEFAULT' : 'OPTIONAL';
        title.appendChild(tag);
        const desc = document.createElement('div');
        desc.className = 'swp-wc-desc';
        desc.textContent = String(w.description || '');
        body.appendChild(title);
        body.appendChild(desc);
        label.appendChild(cb);
        label.appendChild(body);
        host.appendChild(label);
    });
}

function toggleWidgetCustomizer() {
    const panel = document.getElementById('swp-widget-customizer');
    if (!panel) return;
    if (panel.hasAttribute('hidden')) {
        renderWidgetCustomizer();
        panel.removeAttribute('hidden');
    } else {
        panel.setAttribute('hidden', 'hidden');
    }
}

function resetDashboardWidgets() {
    saveWidgetPrefs(SWP_WIDGET_DEFAULTS.slice());
    renderWidgetCustomizer();
    applyDashboardWidgets();
}

document.addEventListener('click', function (e) {
    const el = e.target.closest('[data-action]');
    if (!el) return;
    const action = el.getAttribute('data-action');
    if (action === 'dashboard-customize') toggleWidgetCustomizer();
    else if (action === 'dashboard-reset-widgets') resetDashboardWidgets();
});

function initCharts() {
    if (typeof Chart === "undefined") return;

    const chartRegistry = [];
    function themePalette() {
        const cs = getComputedStyle(document.documentElement);
        const isLight = (document.documentElement.getAttribute('data-theme') || 'dark') === 'light';
        const tick = (cs.getPropertyValue('--text-muted') || '').trim() || (isLight ? '#64748b' : '#94a3b8');
        const label = (cs.getPropertyValue('--text-secondary') || '').trim() || (isLight ? '#334155' : '#cbd5e1');
        const cardBg = (cs.getPropertyValue('--bg-card') || '').trim() || (isLight ? '#ffffff' : '#1e2235');
        const grid = isLight ? 'rgba(100,116,139,0.14)' : 'rgba(148,163,184,0.08)';
        return {
            isLight, tick, label, cardBg, grid,
            tooltip: {
                backgroundColor: isLight ? 'rgba(255,255,255,0.98)' : 'rgba(15,17,27,0.95)',
                titleColor: isLight ? '#0f172a' : '#e2e8f0',
                bodyColor: isLight ? '#334155' : '#cbd5e1',
                borderColor: isLight ? 'rgba(148,163,184,0.35)' : 'rgba(148,163,184,0.25)',
                borderWidth: 1,
                padding: 10,
                cornerRadius: 8,
                displayColors: true
            }
        };
    }

    function gradientFor(ctx, canvas, from, to, horizontal) {
        const g = horizontal
            ? ctx.createLinearGradient(0, 0, canvas.width || 300, 0)
            : ctx.createLinearGradient(0, 0, 0, canvas.height || 220);
        g.addColorStop(0, from);
        g.addColorStop(1, to);
        return g;
    }

    function applyThemeToCharts() {
        const p = themePalette();
        chartRegistry.forEach(function(entry) {
            const chart = entry.chart;
            if (!chart) return;
            if (entry.kind === 'sites') {
                chart.options.scales.x.ticks.color = p.tick;
                chart.options.scales.x.grid.color = p.grid;
                chart.options.scales.y.ticks.color = p.label;
                chart.options.plugins.tooltip = Object.assign({}, chart.options.plugins.tooltip, p.tooltip);
            } else if (entry.kind === 'grades') {
                chart.options.scales.y.ticks.color = p.tick;
                chart.options.scales.y.grid.color = p.grid;
                chart.options.scales.x.ticks.color = p.label;
                chart.options.plugins.tooltip = Object.assign({}, chart.options.plugins.tooltip, p.tooltip);
            } else if (entry.kind === 'trend') {
                chart.options.scales.y.ticks.color = p.tick;
                chart.options.scales.y.grid.color = p.grid;
                chart.options.scales.x.ticks.color = p.tick;
                chart.options.plugins.tooltip = Object.assign({}, chart.options.plugins.tooltip, p.tooltip);
                chart.data.datasets[0].borderColor = p.isLight ? '#4f46e5' : '#818cf8';
                chart.data.datasets[0].pointBackgroundColor = p.isLight ? '#6366f1' : '#a5b4fc';
            }
            chart.update('none');
        });
    }
    window.addEventListener('sentinel-theme-change', applyThemeToCharts);

    let palette = themePalette();

    const sitesEl = document.getElementById('topSitesBarChart');
    if (sitesEl) {
        const sitesData = DATA.sites || [];
        const rows = sitesData.length ? sitesData : [{ name: 'No scored assets yet', score: 0, asset_id: null }];
        const ctx = sitesEl.getContext('2d');
        const colors = rows.map(function(s) {
            if (s.score >= 70) return gradientFor(ctx, sitesEl, 'rgba(239,68,68,0.35)', 'rgba(239,68,68,0.95)', true);
            if (s.score >= 40) return gradientFor(ctx, sitesEl, 'rgba(249,115,22,0.3)', 'rgba(249,115,22,0.95)', true);
            return gradientFor(ctx, sitesEl, 'rgba(59,130,246,0.25)', 'rgba(59,130,246,0.9)', true);
        });
        const sitesChart = new Chart(ctx, {
            type: 'bar',
            data: {
                labels: rows.map(s => String(s.name || '').replace(/^https?:\/\//, '').substring(0, 28)),
                datasets: [{
                    label: 'Risk Score',
                    data: rows.map(s => s.score),
                    backgroundColor: colors,
                    borderRadius: 5,
                    borderSkipped: false,
                    barThickness: 10
                }]
            },
            options: {
                indexAxis: 'y',
                responsive: true,
                maintainAspectRatio: false,
                animation: { duration: 700, easing: 'easeOutQuart' },
                scales: {
                    x: {
                        max: 100,
                        ticks: { color: palette.tick, font: { size: 9 } },
                        grid: { color: palette.grid, drawBorder: false },
                        border: { display: false }
                    },
                    y: {
                        ticks: { display: false },
                        grid: { display: false },
                        border: { display: false }
                    }
                },
                plugins: {
                    legend: { display: false },
                    tooltip: Object.assign({}, palette.tooltip, {
                        callbacks: {
                            afterLabel(ctx) {
                                const row = rows[ctx.dataIndex];
                                return row && row.grade ? 'Grade ' + row.grade : '';
                            }
                        }
                    })
                },
                onClick(evt, elements) {
                    if (!elements.length) return;
                    const row = rows[elements[0].index];
                    if (row && row.asset_id) window.location = DATA.urls.asset.replace('__ID__', encodeURIComponent(row.asset_id));
                },
                onHover(evt, elements) {
                    evt.native.target.style.cursor = elements.length ? 'pointer' : 'default';
                }
            }
        });
        chartRegistry.push({ kind: 'sites', chart: sitesChart });
    }

    const trendEl = document.getElementById('riskTrendChart');
    if (trendEl) {
        const trend = DATA.trend || [];
        if (trend && trend.length) {
            const labels = trend.map(p => (p.date || '').slice(5));
            const values = trend.map(p => Number(p.risk_score_avg != null ? p.risk_score_avg : (p.risk_score || 0)));
            const ctx = trendEl.getContext('2d');
            const fill = ctx.createLinearGradient(0, 0, 0, 120);
            fill.addColorStop(0, 'rgba(99,102,241,0.28)');
            fill.addColorStop(1, 'rgba(99,102,241,0.02)');
            const trendChart = new Chart(ctx, {
                type: 'line',
                data: {
                    labels,
                    datasets: [{
                        label: 'Avg risk',
                        data: values,
                        borderColor: palette.isLight ? '#4f46e5' : '#818cf8',
                        backgroundColor: fill,
                        borderWidth: 2.5,
                        pointRadius: 3,
                        pointHoverRadius: 5,
                        pointBackgroundColor: palette.isLight ? '#6366f1' : '#a5b4fc',
                        pointBorderColor: palette.isLight ? '#4338ca' : '#312e81',
                        fill: true,
                        tension: 0.35
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    animation: { duration: 900 },
                    scales: {
                        y: {
                            ticks: { color: palette.tick, font: { size: 10 } },
                            grid: { color: palette.grid, drawBorder: false },
                            border: { display: false }
                        },
                        x: {
                            ticks: { color: palette.tick, font: { size: 10 } },
                            grid: { display: false },
                            border: { display: false }
                        }
                    },
                    plugins: { legend: { display: false }, tooltip: Object.assign({}, palette.tooltip) }
                }
            });
            chartRegistry.push({ kind: 'trend', chart: trendChart });
        }
    }

    let gradeChart = null;
    window.__swpEnsureGradeChart = function() {
        const gradeEl = document.getElementById('gradeMixChart');
        if (!gradeEl || gradeChart) return;
        const grades = DATA.grades || {};
        const labels = ['A', 'B', 'C', 'D', 'E', 'F'];
        const data = labels.map(function(g) { return grades[g] || 0; });
        if (!data.some(function(v) { return v > 0; }) && gradeEl.closest('.swp-widget') && gradeEl.closest('.swp-widget').hasAttribute('hidden')) {
            return;
        }
        gradeChart = new Chart(gradeEl.getContext('2d'), {
            type: 'bar',
            data: {
                labels: labels,
                datasets: [{
                    data: data,
                    backgroundColor: ['#10b981', '#3b82f6', '#eab308', '#f97316', '#ef4444', '#dc2626'],
                    borderRadius: 6,
                    maxBarThickness: 28
                }]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    y: { ticks: { precision: 0, color: palette.tick }, grid: { color: palette.grid }, border: { display: false } },
                    x: { ticks: { color: palette.label }, grid: { display: false }, border: { display: false } }
                },
                plugins: { legend: { display: false }, tooltip: Object.assign({}, palette.tooltip) }
            }
        });
        chartRegistry.push({ kind: 'grades', chart: gradeChart });
    };
    // Create if widget already visible
    const gradeWidget = document.querySelector('.swp-widget[data-widget-id="grade_mix"]');
    if (gradeWidget && !gradeWidget.hasAttribute('hidden')) {
        window.__swpEnsureGradeChart();
    }
}

function init() {
    applyDashboardWidgets();
    initCharts();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
})();
