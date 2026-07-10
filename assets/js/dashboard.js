/**
 * DNS Migration Monitor — Dashboard JavaScript
 *
 * Polls api/status.php on a configurable interval, renders the domain table,
 * preserves expand/collapse state across refreshes, and displays a stale-data
 * warning when the last run is too old.
 *
 * Copyright (c) 2026 Brad Boegler. GNU GPLv3.
 */

(function () {
    'use strict';

    // -------------------------------------------------------------------------
    // Configuration
    // -------------------------------------------------------------------------

    const POLL_INTERVAL_MS   = 15000;   // How often to refresh data (15 seconds)
    const STALE_THRESHOLD_MS = 300000;  // 5 minutes — show stale warning
    const LATENCY_WARN_MS    = 200;
    const LATENCY_CRIT_MS    = 500;

    // -------------------------------------------------------------------------
    // State
    // -------------------------------------------------------------------------

    let expandedDomains = new Set();  // Preserved across refreshes
    let pollTimer       = null;
    let lastEtag        = null;
    let runnerActive    = false;

    // -------------------------------------------------------------------------
    // DOM helpers
    // -------------------------------------------------------------------------

    const $ = (sel, ctx = document) => ctx.querySelector(sel);
    const $$ = (sel, ctx = document) => Array.from(ctx.querySelectorAll(sel));

    function el(tag, attrs = {}, children = []) {
        const e = document.createElement(tag);
        Object.entries(attrs).forEach(([k, v]) => {
            if (k === 'class') e.className = v;
            else if (k === 'html') e.innerHTML = v;
            else if (k === 'text') e.textContent = v;
            else e.setAttribute(k, v);
        });
        children.forEach(c => c && e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c));
        return e;
    }

    // -------------------------------------------------------------------------
    // Latency helper
    // -------------------------------------------------------------------------

    function latencyClass(ms) {
        if (ms < 0)              return 'gray';
        if (ms >= LATENCY_CRIT_MS) return 'crit';
        if (ms >= LATENCY_WARN_MS) return 'warn';
        return 'ok';
    }

    function latencyLabel(ms) {
        if (ms < 0) return '—';
        return ms + 'ms';
    }

    // -------------------------------------------------------------------------
    // Status badge
    // -------------------------------------------------------------------------

    function statusBadge(status) {
        const map = {
            'NOERROR': ['badge-ok',   'OK'],
            'SERVFAIL': ['badge-error', 'SERVFAIL'],
            'REFUSED':  ['badge-error', 'REFUSED'],
            'NXDOMAIN': ['badge-error', 'NXDOMAIN'],
            '':         ['badge-gray',  'Timeout'],
        };
        const [cls, label] = map[status] || ['badge-gray', status || '?'];
        return el('span', { class: 'badge-status ' + cls, text: label });
    }

    // -------------------------------------------------------------------------
    // Icon helpers
    // -------------------------------------------------------------------------

    function icon(type) {
        const icons = {
            ok:    { sym: '✓', cls: 'icon-check' },
            warn:  { sym: '⚠',  cls: 'icon-warn'  },
            error: { sym: '✕',  cls: 'icon-error'  },
            gray:  { sym: '—',  cls: 'icon-gray'   },
            na:    { sym: '—',  cls: 'icon-gray'   },
        };
        const { sym, cls } = icons[type] || icons.gray;
        return el('span', { class: cls, text: sym });
    }

    function boolIcon(val, naWhenNull = false) {
        if (val === null || val === undefined) return naWhenNull ? icon('na') : icon('gray');
        return val ? icon('ok') : icon('error');
    }

    // -------------------------------------------------------------------------
    // Alert count badge
    // -------------------------------------------------------------------------

    function alertBadge(count) {
        return el('span', {
            class: 'alert-count' + (count === 0 ? ' zero' : ''),
            text: String(count),
        });
    }

    // -------------------------------------------------------------------------
    // Render summary cards
    // -------------------------------------------------------------------------

    function renderSummary(summary) {
        const container = $('#summary-grid');
        if (!container) return;

        const cards = [
            { label: 'Total Domains',       value: summary.total_domains,      cls: '' },
            { label: 'Fully Matched',        value: summary.matched_domains,    cls: 'ok' },
            { label: 'Mismatched',           value: summary.mismatched_domains, cls: summary.mismatched_domains > 0 ? 'warn' : '' },
            { label: 'Errors',               value: summary.error_domains,      cls: summary.error_domains > 0 ? 'error' : '' },
            { label: 'Total Alerts',         value: summary.total_alerts,       cls: summary.total_alerts > 0 ? 'warn' : '' },
            { label: 'DNS Provider 1 Avg Latency',    value: summary.avg_provider1_latency + 'ms', cls: latencyClass(summary.avg_provider1_latency) },
            { label: 'DNS Provider 2 Avg Latency', value: summary.avg_provider2_latency + 'ms',  cls: latencyClass(summary.avg_provider2_latency)  },
        ];

        container.innerHTML = '';
        cards.forEach(({ label, value, cls }) => {
            const card = el('div', { class: 'card fade-in' }, [
                el('div', { class: 'card-label', text: label }),
                el('div', { class: 'card-value ' + cls, text: String(value) }),
            ]);
            container.appendChild(card);
        });
    }

    // -------------------------------------------------------------------------
    // Render health bars
    // -------------------------------------------------------------------------

    function renderHealthBars(summary) {
        const provider1El   = $('#health-provider1');
        const provider2El    = $('#health-provider2');
        if (!provider1El || !provider2El) return;

        const total = summary.total_domains || 1;
        const matchPct = Math.round((summary.matched_domains / total) * 100);

        const fillClass = matchPct === 100 ? '' : matchPct >= 80 ? 'warn' : 'error';

        provider1El.innerHTML = `
            <div class="health-card-header">
                <span class="health-card-title">DNS Provider 1 (DNS Provider 1)</span>
                <span class="health-card-latency">${summary.avg_provider1_latency}ms avg</span>
            </div>
            <div class="health-bar-track">
                <div class="health-bar-fill ${fillClass}" style="width:${matchPct}%"></div>
            </div>`;

        provider2El.innerHTML = `
            <div class="health-card-header">
                <span class="health-card-title">DNS Provider 2</span>
                <span class="health-card-latency">${summary.avg_provider2_latency}ms avg</span>
            </div>
            <div class="health-bar-track">
                <div class="health-bar-fill ${fillClass}" style="width:${matchPct}%"></div>
            </div>`;
    }

    // -------------------------------------------------------------------------
    // Render SOA overview panel
    // -------------------------------------------------------------------------

    function renderServersPanel(servers) {
        const provider1El = $('#servers-provider1');
        const provider2El  = $('#servers-provider2');
        if (!provider1El || !provider2El) return;

        function buildCard(container, title, list) {
            if (!list || list.length === 0) {
                container.innerHTML = `<div class="soa-card-header"><span class="soa-card-title">${title}</span></div>
                    <span style="color:var(--text-muted);font-size:12px">No server data</span>`;
                return;
            }

            const hasIPv4 = list.some(s => s.ipv4);
            const hasIPv6 = list.some(s => s.ipv6);

            const rows = list.map((s, i) => {
                const rep = i === 0 ? ' <span class="servers-rep-badge">representative</span>' : '';
                const ip4 = s.ipv4 ? `<span class="servers-ip">${s.ipv4}</span>` : '<span class="servers-ip-none">—</span>';
                const ip6 = s.ipv6 ? `<span class="servers-ip">${s.ipv6}</span>` : '<span class="servers-ip-none">—</span>';
                return `<tr>
                    <td class="servers-hostname">${s.hostname}${rep}</td>
                    ${hasIPv4 ? `<td class="servers-ip-cell">${ip4}</td>` : ''}
                    ${hasIPv6 ? `<td class="servers-ip-cell">${ip6}</td>` : ''}
                </tr>`;
            }).join('');

            const ipv4Head = hasIPv4 ? '<th>IPv4</th>' : '';
            const ipv6Head = hasIPv6 ? '<th>IPv6</th>' : '';

            container.innerHTML = `
                <div class="soa-card-header">
                    <span class="soa-card-title">${title}</span>
                    <span class="servers-count-badge">${list.length} server${list.length !== 1 ? 's' : ''}</span>
                </div>
                <div class="servers-table-wrap">
                    <table class="servers-table">
                        <thead><tr><th>Hostname</th>${ipv4Head}${ipv6Head}</tr></thead>
                        <tbody>${rows}</tbody>
                    </table>
                </div>`;
        }

        buildCard(provider1El, 'DNS Provider 1 — Nameservers', servers?.provider1 || []);
        buildCard(provider2El,  'DNS Provider 2 — Nameservers',      servers?.provider2  || []);
    }

    function renderSoaPanel(domains) {
        const provider1El = $('#soa-provider1');
        const provider2El  = $('#soa-provider2');
        if (!provider1El || !provider2El) return;

        // Aggregate SOA data across all domains for each provider
        function aggregate(providerKey) {
            const serials = [];
            let fields = null;

            Object.values(domains).forEach(data => {
                const soa = data.soa?.[providerKey];
                if (!soa) return;
                // Collect all serials from all servers
                Object.values(soa.serials || {}).forEach(s => { if (s) serials.push(s); });
                // Take soa_fields from first domain that has them
                if (!fields && soa.soa_fields && soa.soa_fields.serial) {
                    fields = soa.soa_fields;
                }
            });

            const uniqueSerials = [...new Set(serials)];
            const dominantSerial = uniqueSerials.length === 1
                ? uniqueSerials[0]
                : (uniqueSerials.sort((a, b) =>
                    serials.filter(s => s === b).length - serials.filter(s => s === a).length
                  )[0] ?? '');

            return { fields, dominantSerial, uniqueCount: uniqueSerials.length };
        }

        function formatSeconds(s) {
            if (!s) return '0s';
            if (s < 60)    return s + 's';
            if (s < 3600)  return Math.round(s / 60) + 'm';
            if (s < 86400) return Math.round(s / 3600) + 'h';
            return Math.round(s / 86400) + 'd';
        }

        function renderCard(container, title, info) {
            const { fields, dominantSerial, uniqueCount } = info;
            const isWarn = uniqueCount > 1;
            const serial = dominantSerial || '—';

            container.innerHTML = `
                <div class="soa-card-header">
                    <span class="soa-card-title">${title}</span>
                    <span class="soa-serial-badge${isWarn ? ' warn' : ''}">Serial: ${serial}</span>
                </div>
                ${fields && fields.mname ? `
                <div class="soa-fields">
                    <div class="soa-field">
                        <span class="soa-field-label">Primary NS</span>
                        <span class="soa-field-value">${fields.mname}</span>
                    </div>
                    <div class="soa-field">
                        <span class="soa-field-label">Responsible Party</span>
                        <span class="soa-field-value">${fields.rname}</span>
                    </div>
                    <div class="soa-field">
                        <span class="soa-field-label">Refresh</span>
                        <span class="soa-field-value">${formatSeconds(fields.refresh)}</span>
                    </div>
                    <div class="soa-field">
                        <span class="soa-field-label">Retry</span>
                        <span class="soa-field-value">${formatSeconds(fields.retry)}</span>
                    </div>
                    <div class="soa-field">
                        <span class="soa-field-label">Expire</span>
                        <span class="soa-field-value">${formatSeconds(fields.expire)}</span>
                    </div>
                    <div class="soa-field">
                        <span class="soa-field-label">Min TTL</span>
                        <span class="soa-field-value">${formatSeconds(fields.minimum)}</span>
                    </div>
                </div>` : '<span style="color:var(--text-muted);font-size:12px">No SOA data yet</span>'}
                ${uniqueCount > 1 ? `<div class="soa-unique-count">⚠ ${uniqueCount} unique serials across monitored zones</div>` : ''}
            `;
        }

        renderCard(provider1El, 'DNS Provider 1 — SOA',  aggregate('provider1'));
        renderCard(provider2El,  'DNS Provider 2 — SOA',        aggregate('provider2'));
    }

    // -------------------------------------------------------------------------
    // Build expanded record sub-table
    // -------------------------------------------------------------------------

    function buildRecordSubtable(domainData) {
        const wrap = el('div', { class: 'records-subtable-wrap' });

        // Alert list at the top if there are domain-level alerts
        if (domainData.alerts && domainData.alerts.length > 0) {
            const ul = el('ul', { class: 'alert-list' });
            domainData.alerts.forEach(msg => {
                ul.appendChild(el('li', { text: msg }));
            });
            wrap.appendChild(ul);
        }

        const inner  = el('div', { class: 'records-subtable-inner' });
        const table  = el('table', { class: 'records-subtable' });
        const thead  = el('thead');
        const hRow   = el('tr');

        ['Name', 'Type', 'DNS Provider 1 Answer', 'DNS Provider 2 Answer', 'Match',
         'TTL (old/new)', 'Latency (old/new)', 'AA', 'TC'].forEach(h => {
            hRow.appendChild(el('th', { text: h }));
        });
        thead.appendChild(hRow);
        table.appendChild(thead);

        const tbody = el('tbody');

        (domainData.records || []).forEach(rec => {
            const tr = el('tr');

            // Name
            tr.appendChild(el('td', { text: rec.name || '@' }));

            // Type
            tr.appendChild(el('td', { text: rec.type }));

            // DNS Provider 1 answers
            const provider1AnswerTd = el('td');
            (rec.provider1.answers || []).forEach(a => {
                provider1AnswerTd.appendChild(el('div', { class: 'answer-val', text: a }));
            });
            if (!rec.provider1.answers || rec.provider1.answers.length === 0) {
                provider1AnswerTd.appendChild(el('span', { class: 'icon-gray', text: '—' }));
            }
            tr.appendChild(provider1AnswerTd);

            // DNS Provider 2 answers
            const provider2AnswerTd = el('td');
            (rec.provider2.answers || []).forEach(a => {
                provider2AnswerTd.appendChild(el('div', { class: 'answer-val', text: a }));
            });
            if (!rec.provider2.answers || rec.provider2.answers.length === 0) {
                provider2AnswerTd.appendChild(el('span', { class: 'icon-gray', text: '—' }));
            }
            tr.appendChild(provider2AnswerTd);

            // Match
            tr.appendChild(el('td', {}, [boolIcon(rec.match)]));

            // TTL old/new
            tr.appendChild(el('td', {
                text: (rec.provider1.ttl || '?') + ' / ' + (rec.provider2.ttl || '?')
            }));

            // Latency old/new
            const dmsLat = rec.provider1.latency_ms;
            const pdLat  = rec.provider2.latency_ms;
            const latTd  = el('td');
            latTd.appendChild(el('span', { class: 'latency ' + latencyClass(dmsLat), text: latencyLabel(dmsLat) }));
            latTd.appendChild(document.createTextNode(' / '));
            latTd.appendChild(el('span', { class: 'latency ' + latencyClass(pdLat), text: latencyLabel(pdLat) }));
            tr.appendChild(latTd);

            // AA flag (DNS Provider 1/Provider 2)
            const aaTd = el('td');
            aaTd.appendChild(boolIcon(rec.provider1.aa));
            aaTd.appendChild(document.createTextNode(' / '));
            aaTd.appendChild(boolIcon(rec.provider2.aa));
            tr.appendChild(aaTd);

            // TC flag
            const tcTd = el('td');
            tcTd.appendChild(rec.provider1.tc ? icon('warn') : icon('ok'));
            tcTd.appendChild(document.createTextNode(' / '));
            tcTd.appendChild(rec.provider2.tc ? icon('warn') : icon('ok'));
            tr.appendChild(tcTd);

            tbody.appendChild(tr);
        });

        table.appendChild(tbody);
        inner.appendChild(table);
        wrap.appendChild(inner);
        return wrap;
    }

    // -------------------------------------------------------------------------
    // Render domain table
    // -------------------------------------------------------------------------

    function renderTable(domains) {
        const tbody = $('#domain-tbody');
        if (!tbody) return;

        // Keep the latest domain payload for filter and export re-renders.
        tbody._lastData = domains;

        tbody.innerHTML = '';

        const filterVal = ($('#filter-input')?.value || '').toLowerCase();
        const matchFilter = $('#match-filter')?.value || 'all';

        Object.entries(domains).forEach(([domain, data]) => {
            // Summarize record-level status for this domain
            let allMatch = true;
            let hasError = false;
            let provider1AvgLat = 0, provider2AvgLat = 0, latCount = 0;
            let provider1Primary = 'NOERROR', provider2Primary = 'NOERROR';
            let provider1AllAA = true, provider2AllAA = true;

            (data.records || []).forEach(rec => {
                if (!rec.match) allMatch = false;
                if (['SERVFAIL','REFUSED','NXDOMAIN',''].includes(rec.provider1.status)) hasError = true;
                if (['SERVFAIL','REFUSED','NXDOMAIN',''].includes(rec.provider2.status))  hasError = true;
                if (rec.provider1.latency_ms > 0) { provider1AvgLat += rec.provider1.latency_ms; latCount++; }
                if (rec.provider2.latency_ms  > 0) { provider2AvgLat  += rec.provider2.latency_ms;  }
                if (!rec.provider1.aa) provider1AllAA = false;
                if (!rec.provider2.aa)  provider2AllAA  = false;
            });

            if (latCount > 0) {
                provider1AvgLat = Math.round(provider1AvgLat / latCount);
                provider2AvgLat  = Math.round(provider2AvgLat  / latCount);
            }

            const domainMatch = allMatch && !hasError;

            if (filterVal && !domain.toLowerCase().includes(filterVal)) return;
            if (matchFilter === 'match' && !domainMatch) return;
            if (matchFilter === 'mismatch' && domainMatch) return;

            // SOA check (split per provider)
            const soaProvider1Consistent = data.soa?.provider1?.consistent ?? null;
            const soaProvider2Consistent  = data.soa?.provider2?.consistent  ?? null;
            // DNSSEC
            const dnssecOk = data.dnssec?.dnskey_found && data.dnssec?.rrsig_found;
            // TCP
            const tcpProvider1 = data.tcp?.provider1?.success ?? null;
            const tcpProvider2  = data.tcp?.provider2?.success  ?? null;
            // Public DNS — check all three return NOERROR
            const pubOk = data.public_dns
                ? Object.values(data.public_dns).every(r => r.status === 'NOERROR')
                : null;

            const alertCount = (data.alerts || []).length;

            const isExpanded = expandedDomains.has(domain);

            // --- Domain row ---
            const domainRow = el('tr', { class: 'domain-row' + (isExpanded ? ' expanded' : '') });
            domainRow.dataset.domain = domain;

            // Domain name
            const domainTd = el('td', {}, [
                el('span', { class: 'domain-name', text: domain }),
            ]);
            domainRow.appendChild(domainTd);

            // Record count
            domainRow.appendChild(el('td', { text: String(data.record_count) }));

            // DNS Provider 1 status
            domainRow.appendChild(el('td', {}, [statusBadge(provider1Primary)]));

            // DNS Provider 2 status
            domainRow.appendChild(el('td', {}, [statusBadge(provider2Primary)]));

            // Match
            const matchTd = el('td');
            if (hasError) {
                matchTd.appendChild(icon('error'));
            } else {
                matchTd.appendChild(boolIcon(allMatch));
            }
            domainRow.appendChild(matchTd);

            // SOA consistency (DNS Provider 1 / DNS Provider 2)
            const soaTd = el('td');
            soaTd.appendChild(boolIcon(soaProvider1Consistent, true));
            soaTd.appendChild(document.createTextNode(' / '));
            soaTd.appendChild(boolIcon(soaProvider2Consistent, true));
            domainRow.appendChild(soaTd);

            // DNSSEC
            domainRow.appendChild(el('td', {}, [
                dnssecOk === null ? icon('gray') : (dnssecOk ? icon('ok') : icon('warn')),
            ]));

            // TCP (DNS Provider 1 / Provider 2)
            const tcpTd = el('td');
            tcpTd.appendChild(boolIcon(tcpProvider1, true));
            tcpTd.appendChild(document.createTextNode(' / '));
            tcpTd.appendChild(boolIcon(tcpProvider2, true));
            domainRow.appendChild(tcpTd);

            // AA flag (DNS Provider 1 / Provider 2) — all records must return aa=true
            const aaDomainTd = el('td', { class: 'aa-col' });
            const recordCount = (data.records || []).length;
            if (recordCount === 0) {
                aaDomainTd.appendChild(icon('gray'));
            } else {
                aaDomainTd.appendChild(boolIcon(provider1AllAA));
                aaDomainTd.appendChild(document.createTextNode(' / '));
                aaDomainTd.appendChild(boolIcon(provider2AllAA));
            }
            domainRow.appendChild(aaDomainTd);

            // Public DNS
            domainRow.appendChild(el('td', {}, [
                pubOk === null ? icon('gray') : (pubOk ? icon('ok') : icon('warn')),
            ]));

            // Latency
            const latTd = el('td');
            latTd.appendChild(el('span', { class: 'latency ' + latencyClass(provider1AvgLat), text: latencyLabel(provider1AvgLat) }));
            latTd.appendChild(document.createTextNode(' / '));
            latTd.appendChild(el('span', { class: 'latency ' + latencyClass(provider2AvgLat),  text: latencyLabel(provider2AvgLat) }));
            domainRow.appendChild(latTd);

            // Alerts
            domainRow.appendChild(el('td', {}, [alertBadge(alertCount)]));

            // Expand button
            const expandBtn = el('button', {
                class: 'expand-btn' + (isExpanded ? ' open' : ''),
                text: isExpanded ? '▲ Hide' : '▼ Show',
            });
            domainRow.appendChild(el('td', {}, [expandBtn]));

            // --- Records row ---
            const recordsRow  = el('tr', { class: 'records-row' + (isExpanded ? ' open' : '') });
            recordsRow.dataset.domain = domain;
            const recordsTd   = el('td', { colspan: '13' });
            recordsTd.appendChild(buildRecordSubtable(data));
            recordsRow.appendChild(recordsTd);

            // Toggle expand on row or button click
            function toggleExpand(e) {
                e.stopPropagation();
                const wasOpen = expandedDomains.has(domain);
                if (wasOpen) {
                    expandedDomains.delete(domain);
                    domainRow.classList.remove('expanded');
                    recordsRow.classList.remove('open');
                    expandBtn.classList.remove('open');
                    expandBtn.textContent = '▼ Show';
                } else {
                    expandedDomains.add(domain);
                    domainRow.classList.add('expanded');
                    recordsRow.classList.add('open');
                    expandBtn.classList.add('open');
                    expandBtn.textContent = '▲ Hide';
                }
            }

            domainRow.addEventListener('click', toggleExpand);
            expandBtn.addEventListener('click', toggleExpand);

            tbody.appendChild(domainRow);
            tbody.appendChild(recordsRow);
        });
    }

    // -------------------------------------------------------------------------
    // Update header meta
    // -------------------------------------------------------------------------

    function updateHeaderMeta(data) {
        const el_ts   = $('#last-run-ts');
        const el_next = $('#next-refresh');
        if (el_ts && data.generated_at) {
            const d = new Date(data.generated_at);
            el_ts.textContent = d.toLocaleTimeString();
        }
        if (el_next) {
            let secs = POLL_INTERVAL_MS / 1000;
            clearInterval(el_next._countdownTimer);
            el_next.textContent = secs + 's';
            el_next._countdownTimer = setInterval(() => {
                secs--;
                el_next.textContent = secs + 's';
                if (secs <= 0) clearInterval(el_next._countdownTimer);
            }, 1000);
        }

        // Stale banner (dot is controlled by updateRunnerState)
        if (data.generated_at) {
            const ageMs = Date.now() - new Date(data.generated_at).getTime();
            const isStale = ageMs > STALE_THRESHOLD_MS;

            const banner = $('#stale-banner');
            if (banner) {
                banner.classList.toggle('visible', isStale && !runnerActive);
            }

            const nextEl = $('#next-refresh');
            if (nextEl && runnerActive) {
                nextEl.textContent = 'Updating…';
            }
        }
    }

    // -------------------------------------------------------------------------
    // Runner active state — controls stop button and scanning indicator
    // -------------------------------------------------------------------------

    function updateRunnerState(active) {
        runnerActive = active;
        const runBtn  = $('#run-btn');
        const stopBtn = $('#stop-btn');
        const scanInd = $('#scanning-indicator');
        const dot     = $('.dot');

        if (runBtn) {
            runBtn.disabled = active;
            runBtn.textContent = active ? '⏳ Scan Running' : '▶ Run Now';
        }
        if (stopBtn) stopBtn.style.display = active ? 'inline-block' : 'none';
        if (scanInd) scanInd.style.display = active ? 'inline-flex' : 'none';
        if (dot)     dot.classList.toggle('running', active);
    }

    // -------------------------------------------------------------------------
    // Fetch and render
    // -------------------------------------------------------------------------

    function fetchAndRender() {
        const headers = {};
        if (lastEtag) headers['If-None-Match'] = lastEtag;

        fetch('api/status.php', { headers, cache: 'no-store' })
            .then(res => {
                const active = res.headers.get('X-Runner-Active') === 'true';
                updateRunnerState(active);
                if (res.status === 304) return null;  // Not modified
                if (!res.ok) throw new Error('HTTP ' + res.status);
                lastEtag = res.headers.get('ETag');
                return res.json();
            })
            .then(data => {
                // Even on 304, hide stale banner if runner is actively working
                if (!data) {
                    if (runnerActive) {
                        const banner = $('#stale-banner');
                        if (banner) banner.classList.remove('visible');
                    }
                    return;
                }

                // Hide loading overlay
                const overlay = $('#loading-overlay');
                if (overlay) overlay.style.display = 'none';

                const errOverlay = $('#error-overlay');
                if (errOverlay) errOverlay.style.display = 'none';

                renderSummary(data.summary || {});
                renderHealthBars(data.summary || {});
                renderSoaPanel(data.domains || {});
                renderTable(data.domains || {});
                updateHeaderMeta(data);
            })
            .catch(err => {
                const overlay = $('#error-overlay');
                if (overlay) {
                    overlay.style.display = 'flex';
                    const msg = overlay.querySelector('.error-msg');
                    if (msg) msg.textContent = 'Could not load status: ' + err.message;
                }
            });
    }

    // -------------------------------------------------------------------------
    // Run Now button
    // -------------------------------------------------------------------------

    function setupRunButton() {
        const btn = $('#run-btn');
        if (!btn) return;

        btn.addEventListener('click', () => {
            if (btn.disabled) return;

            btn.disabled = true;
            btn.classList.add('running');
            btn.textContent = '⏳ Running…';

            fetch('api/status.php', { method: 'POST', cache: 'no-store' })
                .then(res => res.json())
                .then(data => {
                    if (data.status === 'already_running') {
                        btn.textContent = '↻ Already running';
                    } else {
                        btn.textContent = '✓ Started';
                        // Poll faster temporarily so the UI updates quickly
                        clearInterval(pollTimer);
                        fetchAndRender();
                        pollTimer = setInterval(fetchAndRender, POLL_INTERVAL_MS);
                    }
                    setTimeout(() => {
                        btn.disabled = false;
                        btn.classList.remove('running');
                        btn.textContent = '▶ Run Now';
                    }, 4000);
                })
                .catch(() => {
                    btn.disabled = false;
                    btn.classList.remove('running');
                    btn.textContent = '▶ Run Now';
                });
        });
    }

    // -------------------------------------------------------------------------
    // Stop button
    // -------------------------------------------------------------------------

    function setupStopButton() {
        const btn = $('#stop-btn');
        if (!btn) return;

        btn.addEventListener('click', () => {
            if (btn.disabled) return;
            btn.disabled = true;
            btn.textContent = '⏳ Stopping…';

            fetch('api/status.php', { method: 'DELETE', cache: 'no-store' })
                .then(res => res.json())
                .then(() => {
                    updateRunnerState(false);
                    // Refresh immediately so the UI reflects the stopped state
                    clearInterval(pollTimer);
                    fetchAndRender();
                    pollTimer = setInterval(fetchAndRender, POLL_INTERVAL_MS);
                })
                .catch(() => {})
                .finally(() => {
                    btn.disabled = false;
                    btn.textContent = '\u25a0 Stop';
                });
        });
    }

    // -------------------------------------------------------------------------
    // Export PDF button
    // -------------------------------------------------------------------------

    function setupExportPdfButton() {
        const btn = $('#export-pdf-btn');
        if (!btn) return;

        const defaultLabel = '⎙ Export PDF';

        btn.addEventListener('click', () => {
            if (btn.disabled) return;

            const filterInput = $('#filter-input');
            const matchFilter = $('#match-filter');
            const tbody = $('#domain-tbody');
            const prevFilter = filterInput ? filterInput.value : '';
            const prevMatchFilter = matchFilter ? matchFilter.value : 'all';

            btn.disabled = true;
            btn.textContent = 'Preparing…';

            // Export should include every domain even if a filter is active.
            if (filterInput) {
                filterInput.value = '';
            }
            if (matchFilter) {
                matchFilter.value = 'all';
            }
            if (tbody && tbody._lastData) {
                renderTable(tbody._lastData);
            }

            const prevTitle = document.title;
            const now = new Date();
            const stamp = [
                now.getFullYear(),
                String(now.getMonth() + 1).padStart(2, '0'),
                String(now.getDate()).padStart(2, '0'),
                String(now.getHours()).padStart(2, '0'),
                String(now.getMinutes()).padStart(2, '0'),
                String(now.getSeconds()).padStart(2, '0'),
            ].join('');
            document.title = 'dns-scan-' + stamp;

            const restore = () => {
                document.title = prevTitle;
                if (filterInput) {
                    filterInput.value = prevFilter;
                }
                if (matchFilter) {
                    matchFilter.value = prevMatchFilter;
                }
                if (tbody && tbody._lastData) {
                    renderTable(tbody._lastData);
                }
                btn.disabled = false;
                btn.textContent = defaultLabel;
            };

            const onAfterPrint = () => {
                window.removeEventListener('afterprint', onAfterPrint);
                restore();
            };

            window.addEventListener('afterprint', onAfterPrint);

            // Let the DOM update before opening the print dialog.
            setTimeout(() => {
                window.print();
                // Some browsers do not reliably fire afterprint.
                setTimeout(() => {
                    if (btn.disabled) {
                        restore();
                    }
                }, 1000);
            }, 100);
        });
    }

    // -------------------------------------------------------------------------
    // Filter input
    // -------------------------------------------------------------------------

    function setupFilter() {
        const input = $('#filter-input');
        const match = $('#match-filter');

        const rerender = () => {
            // Re-render table rows with current filter
            const tbody = $('#domain-tbody');
            if (!tbody) return;
            // We need the last known data — store it on the tbody
            if (tbody._lastData) renderTable(tbody._lastData);
        };

        if (input) {
            input.addEventListener('input', rerender);
        }

        if (match) {
            match.addEventListener('change', rerender);
        }
    }

    // Patch renderTable to stash data on tbody for filter re-renders
    const _origRenderTable = renderTable;

    // -------------------------------------------------------------------------
    // Init
    // -------------------------------------------------------------------------

    document.addEventListener('DOMContentLoaded', () => {
        setupFilter();
        setupRunButton();
        setupStopButton();
        setupExportPdfButton();
        fetchAndRender();
        pollTimer = setInterval(fetchAndRender, POLL_INTERVAL_MS);
    });

})();
