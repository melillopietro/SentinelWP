/*
 * SentinelWP UI behaviour.
 *
 * No inline handlers: templates declare intent with data-* attributes and this
 * file wires them up with addEventListener, so the CSP can forbid inline script.
 *
 *   data-action="toggle-nav | close-nav | toggle-user-menu | toggle-theme |
 *                set-theme | dismiss | show | hide | toggle | open-search |
 *                open-launcher | close-launcher | launcher-mode | clear-table-filters"
 *   data-target="#selector"         element for show / hide / toggle
 *   data-confirm="message"          confirm() before a form submits or a button acts
 *   data-once                        disable the submit button after the first submit
 *   data-toggles="#selector"         checkbox shows/hides the element
 *   data-hide-on-error               <img> hides itself when it fails to load
 */
(function () {
    'use strict';

    function $(sel, root) { return (root || document).querySelector(sel); }
    function $all(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }

    /* ---------------------------------------------------------------- theme */
    function setTheme(theme) {
        if (theme !== 'light' && theme !== 'dark') return;
        document.documentElement.setAttribute('data-theme', theme);
        try { localStorage.setItem('sentinel_theme', theme); } catch (e) {}
        try { window.dispatchEvent(new CustomEvent('sentinel-theme-change', { detail: { theme: theme } })); } catch (e) {}
    }
    function toggleTheme() {
        setTheme((document.documentElement.getAttribute('data-theme') || 'dark') === 'dark' ? 'light' : 'dark');
    }
    window.SentinelUI = { setTheme: setTheme, toggleTheme: toggleTheme };

    /* ------------------------------------------------------ nav + user menu */
    function toggleNav(force) {
        var open = typeof force === 'boolean' ? force : !document.body.classList.contains('nav-open');
        document.body.classList.toggle('nav-open', open);
        var t = $('.nav-toggle');
        if (t) t.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    function setUserMenu(open) {
        var menu = $('#user-menu-dropdown');
        var btn = $('#user-dropdown-btn');
        if (!menu || !btn) return;
        menu.classList.toggle('open', open);
        btn.setAttribute('aria-expanded', open ? 'true' : 'false');
        if (open) { var first = $('.user-menu-item', menu); if (first) first.focus(); }
    }

    /* ------------------------------------------------------- generic show */
    function showEl(el) {
        if (!el) return;
        if (el.classList.contains('modal-backdrop')) { el.classList.add('show'); }
        else { el.hidden = false; el.style.display = ''; if (getComputedStyle(el).display === 'none') el.style.display = 'block'; }
        var focusable = el.querySelector('input:not([type=hidden]), select, textarea, button');
        if (focusable && el.classList.contains('modal-backdrop')) setTimeout(function () { focusable.focus(); }, 30);
    }
    function hideEl(el) {
        if (!el) return;
        if (el.classList.contains('modal-backdrop')) { el.classList.remove('show'); }
        else { el.style.display = 'none'; }
    }
    function isShown(el) {
        if (el.classList.contains('modal-backdrop')) return el.classList.contains('show');
        return !el.hidden && getComputedStyle(el).display !== 'none';
    }
    // Detail rows start hidden through a stylesheet class, so read the
    // computed display rather than the inline style.
    function toggleRow(row) {
        row.style.display = getComputedStyle(row).display === 'none' ? 'table-row' : 'none';
    }

    /* ----------------------------------------------------- scan launcher */
    function launcherMode(mode) {
        ['single', 'batch', 'scheduled'].forEach(function (m) {
            var form = document.getElementById('form-' + m);
            var btn = document.getElementById('tab-btn-' + m);
            if (!form || !btn) return;
            var on = m === mode;
            form.style.display = on ? 'block' : 'none';
            btn.classList.toggle('is-active', on);
            btn.setAttribute('aria-pressed', on ? 'true' : 'false');
        });
    }

    /* ------------------------------------------------ dashboard table filter */
    function filterTable(table) {
        if (!table) return;
        var inputs = $all('thead tr.filter-row input, thead tr.filter-row select', table);
        $all('tbody tr', table).forEach(function (row) {
            var show = inputs.every(function (input) {
                var col = parseInt(input.getAttribute('data-col'), 10);
                var val = input.value.trim().toLowerCase();
                if (!val || isNaN(col)) return true;
                var cell = row.children[col];
                return !cell || cell.textContent.trim().toLowerCase().indexOf(val) !== -1;
            });
            row.style.display = show ? '' : 'none';
        });
    }

    /* ---------------------------------------------------- delegated clicks */
    document.addEventListener('click', function (e) {
        var actionEl = e.target.closest('[data-action]');
        var menu = $('#user-menu-dropdown');
        var btn = $('#user-dropdown-btn');
        if (menu && btn && !btn.contains(e.target) && !menu.contains(e.target)) setUserMenu(false);

        if (!actionEl) {
            var row = e.target.closest('[data-toggle-row]');
            if (row && !e.target.closest('a, button, form, input, select, textarea, label')) {
                var detail = document.getElementById(row.getAttribute('data-toggle-row'));
                if (detail) toggleRow(detail);
            }
            return;
        }
        if (actionEl.hasAttribute('data-confirm') && actionEl.tagName !== 'FORM' &&
            !(actionEl.type === 'submit')) {
            if (!window.confirm(actionEl.getAttribute('data-confirm'))) { e.preventDefault(); return; }
        }
        var action = actionEl.getAttribute('data-action');
        var target = actionEl.getAttribute('data-target');
        var targetEl = target ? $(target) : null;
        switch (action) {
            case 'toggle-nav': toggleNav(); break;
            case 'close-nav': toggleNav(false); break;
            case 'toggle-user-menu':
                e.stopPropagation();
                setUserMenu(!(menu && menu.classList.contains('open')));
                break;
            case 'toggle-theme': toggleTheme(); setUserMenu(false); break;
            case 'set-theme': setTheme(actionEl.getAttribute('data-theme-value')); break;
            case 'dismiss': {
                var box = actionEl.closest('[data-dismissible]') || actionEl.parentElement;
                if (box) box.remove();
                break;
            }
            case 'show': showEl(targetEl); break;
            case 'hide': hideEl(targetEl || actionEl.closest('.modal-backdrop')); break;
            case 'toggle': if (targetEl) { if (isShown(targetEl)) hideEl(targetEl); else showEl(targetEl); } break;
            case 'toggle-row': {
                var d = document.getElementById(actionEl.getAttribute('data-row'));
                if (d) toggleRow(d);
                break;
            }
            case 'open-search': openSearch(); break;
            case 'open-launcher': {
                showEl(document.getElementById('scan-launcher-modal'));
                var m = actionEl.getAttribute('data-mode');
                if (m) launcherMode(m);
                break;
            }
            case 'close-launcher': hideEl(document.getElementById('scan-launcher-modal')); break;
            case 'launcher-mode': launcherMode(actionEl.getAttribute('data-mode')); break;
            case 'clear-table-filters': {
                var table = actionEl.closest('table');
                $all('thead tr.filter-row input, thead tr.filter-row select', table).forEach(function (i) { i.value = ''; });
                filterTable(table);
                break;
            }
        }
    });

    /* Submit buttons with data-confirm, and forms with data-confirm / data-once. */
    document.addEventListener('click', function (e) {
        var b = e.target.closest('button[type=submit][data-confirm], input[type=submit][data-confirm]');
        if (b && !window.confirm(b.getAttribute('data-confirm'))) { e.preventDefault(); e.stopPropagation(); }
    }, true);
    document.addEventListener('submit', function (e) {
        var form = e.target;
        if (form.hasAttribute('data-confirm') && !window.confirm(form.getAttribute('data-confirm'))) {
            e.preventDefault();
            return;
        }
        if (form.hasAttribute('data-once')) {
            if (form.dataset.submitted === '1') { e.preventDefault(); return; }
            form.dataset.submitted = '1';
            var sb = form.querySelector('button[type=submit]');
            if (sb) {
                sb.disabled = true;
                if (form.getAttribute('data-busy-label')) sb.textContent = form.getAttribute('data-busy-label');
            }
        }
    });

    document.addEventListener('change', function (e) {
        var t = e.target;
        if (t.matches('input[type=checkbox][data-toggles]')) {
            var el = $(t.getAttribute('data-toggles'));
            if (el) el.style.display = t.checked ? 'block' : 'none';
        }
        if (t.closest('tr.filter-row')) filterTable(t.closest('table'));
    });
    document.addEventListener('input', function (e) {
        if (e.target.closest('tr.filter-row')) filterTable(e.target.closest('table'));
    });

    /* <img data-hide-on-error>: error does not bubble, so listen in capture. */
    document.addEventListener('error', function (e) {
        var t = e.target;
        if (t && t.tagName === 'IMG' && t.hasAttribute('data-hide-on-error')) t.style.visibility = 'hidden';
    }, true);

    /* ------------------------------------------------------- bulk select */
    function initBulk() {
        var form = $('[data-bulk-form]');
        if (!form) return;
        var all = $('[data-bulk-all]');
        var items = $all('[data-bulk-item]');
        var count = $('[data-bulk-count]', form);
        var actions = $all('[data-bulk-action]', form);
        function sync() {
            var n = items.filter(function (i) { return i.checked; }).length;
            if (count) count.textContent = n + ' selected';
            actions.forEach(function (a) { a.disabled = n === 0; });
            form.classList.toggle('has-selection', n > 0);
            if (all) {
                all.checked = n > 0 && n === items.length;
                all.indeterminate = n > 0 && n < items.length;
            }
        }
        if (all) all.addEventListener('change', function () {
            items.forEach(function (i) { i.checked = all.checked; });
            sync();
        });
        items.forEach(function (i) { i.addEventListener('change', sync); });
        form.addEventListener('submit', function (e) {
            if (!items.some(function (i) { return i.checked; })) e.preventDefault();
        });
        sync();
    }

    /* ----------------------------------------- false-positive justification */
    function initFpJustification() {
        var sel = document.getElementById('fd-new-status');
        var txt = document.getElementById('fd-transition-comment');
        var hint = document.getElementById('fd-comment-hint');
        if (!sel || !txt || !hint) return;
        var minLen = parseInt(sel.getAttribute('data-fp-min'), 10) || 20;
        function sync() {
            var fp = sel.value === 'FALSE_POSITIVE';
            txt.required = fp;
            hint.classList.toggle('is-required', fp);
            if (fp) {
                txt.minLength = minLen;
                txt.placeholder = 'Why is this a false positive?';
                hint.textContent = 'Justification required (at least ' + minLen + ' characters): it is stored on the finding and in the audit trail.';
            } else {
                txt.removeAttribute('minlength');
                txt.placeholder = 'Transition rationale / notes…';
                hint.textContent = 'Optional note, saved in the finding history.';
            }
        }
        sel.addEventListener('change', sync);
        sync();
    }

    /* ---------------------------------------------- integration settings */
    function initIntegrationForms() {
        function sync(form) {
            var typeSel = form.querySelector('[data-ig-type]');
            var authSel = form.querySelector('[data-ig-auth]');
            var type = typeSel ? typeSel.value : null;
            $all('[data-for]', form).forEach(function (el) {
                if (type === null) return;
                var on = el.getAttribute('data-for') === type;
                el.hidden = !on;
                $all('input,select', el).forEach(function (i) { i.disabled = !on; });
            });
            $all('[data-for][hidden] input', form).forEach(function (i) { i.disabled = true; });
            var basic = authSel && authSel.value === 'basic';
            $all('[data-auth="basic"]', form).forEach(function (el) {
                el.hidden = !basic;
                $all('input', el).forEach(function (i) { i.disabled = !basic; });
            });
        }
        $all('[data-ig-form]').forEach(function (form) {
            form.addEventListener('change', function (e) {
                if (e.target.matches('[data-ig-type],[data-ig-auth]')) sync(form);
            });
            sync(form);
        });
    }

    /* ------------------------------------------------- live scan progress */
    function initScanPoll() {
        var host = $('[data-scan-poll]');
        if (!host) return;
        var status = host.getAttribute('data-scan-status');
        if (status !== 'running' && status !== 'pending') return;
        var url = host.getAttribute('data-scan-poll');
        var timer = setInterval(function () {
            fetch(url, { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
                .then(function (res) { return res.json(); })
                .then(function (data) {
                    if (data.progress !== undefined) {
                        var bar = document.getElementById('progress-bar');
                        var pct = document.getElementById('progress-pct');
                        var step = document.getElementById('progress-step');
                        if (bar) bar.style.width = data.progress + '%';
                        if (pct) pct.textContent = data.progress + '%';
                        if (step) step.textContent = data.current_step || 'Scanning...';
                    }
                    if (data.status === 'completed' || data.status === 'failed' || data.status === 'cancelled') {
                        clearInterval(timer);
                        window.location.reload();
                    }
                })
                .catch(function () {});
        }, 1500);
    }

    /* -------------------------------------------------- global search */
    var search = null;
    function buildSearch() {
        var root = document.getElementById('search-palette');
        if (!root) return null;
        var input = $('input', root);
        var results = $('.search-results', root);
        var endpoint = root.getAttribute('data-endpoint');
        var state = { root: root, input: input, results: results, items: [], active: -1, timer: null, seq: 0, lastFocus: null };
        var GROUPS = [['assets', 'Assets'], ['findings', 'Findings'], ['business_units', 'Business units']];

        function message(text) {
            results.textContent = '';
            var p = document.createElement('div');
            p.className = 'search-empty';
            p.textContent = text;
            results.appendChild(p);
            state.items = [];
            state.active = -1;
            input.removeAttribute('aria-activedescendant');
        }
        function setActive(i) {
            state.items.forEach(function (el, idx) { el.setAttribute('aria-selected', idx === i ? 'true' : 'false'); });
            state.active = i;
            if (i >= 0 && state.items[i]) {
                input.setAttribute('aria-activedescendant', state.items[i].id);
                state.items[i].scrollIntoView({ block: 'nearest' });
            }
        }
        function render(data) {
            results.textContent = '';
            state.items = [];
            var n = 0;
            GROUPS.forEach(function (g) {
                var rows = (data && data[g[0]]) || [];
                if (!rows.length) return;
                var head = document.createElement('div');
                head.className = 'search-group';
                head.textContent = g[1];
                head.setAttribute('role', 'presentation');
                results.appendChild(head);
                rows.forEach(function (r) {
                    var a = document.createElement('a');
                    a.className = 'search-item';
                    a.href = r.url;
                    a.id = 'search-opt-' + (n++);
                    a.setAttribute('role', 'option');
                    var body = document.createElement('div');
                    body.className = 'search-item-body';
                    var t = document.createElement('div');
                    t.className = 'search-item-title';
                    t.textContent = r.title || '(untitled)';
                    body.appendChild(t);
                    if (r.subtitle) {
                        var m = document.createElement('div');
                        m.className = 'search-item-meta';
                        m.textContent = r.subtitle;
                        body.appendChild(m);
                    }
                    if (r.severity) {
                        var b = document.createElement('span');
                        b.className = 'badge badge-' + String(r.severity).replace(/[^a-z]/g, '');
                        b.textContent = String(r.severity).toUpperCase();
                        a.appendChild(b);
                    }
                    a.appendChild(body);
                    a.addEventListener('mousemove', function () { setActive(state.items.indexOf(a)); });
                    results.appendChild(a);
                    state.items.push(a);
                });
            });
            if (!state.items.length) message('No matches for “' + input.value.trim() + '”.');
            else setActive(0);
        }
        function run() {
            var q = input.value.trim();
            if (q.length < 2) { message('Type at least 2 characters to search assets, findings and business units.'); return; }
            var seq = ++state.seq;
            fetch(endpoint + '?q=' + encodeURIComponent(q), { credentials: 'same-origin', headers: { 'Accept': 'application/json' } })
                .then(function (res) { if (!res.ok) throw new Error(res.status); return res.json(); })
                .then(function (json) { if (seq === state.seq) render(json.data); })
                .catch(function () { if (seq === state.seq) message('Search is unavailable right now.'); });
        }
        input.addEventListener('input', function () {
            clearTimeout(state.timer);
            state.timer = setTimeout(run, 180);
        });
        input.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown' && state.items.length) { e.preventDefault(); setActive((state.active + 1) % state.items.length); }
            else if (e.key === 'ArrowUp' && state.items.length) { e.preventDefault(); setActive((state.active - 1 + state.items.length) % state.items.length); }
            else if (e.key === 'Enter' && state.active >= 0 && state.items[state.active]) { e.preventDefault(); window.location = state.items[state.active].href; }
        });
        root.addEventListener('mousedown', function (e) { if (e.target === root) closeSearch(); });
        message('Type at least 2 characters to search assets, findings and business units.');
        return state;
    }
    function openSearch() {
        if (!search) search = buildSearch();
        if (!search) return;
        search.lastFocus = document.activeElement;
        search.root.hidden = false;
        document.body.classList.add('search-open');
        search.input.focus();
        search.input.select();
    }
    function closeSearch() {
        if (!search || search.root.hidden) return;
        search.root.hidden = true;
        document.body.classList.remove('search-open');
        if (search.lastFocus && search.lastFocus.focus) search.lastFocus.focus();
    }

    document.addEventListener('keydown', function (e) {
        if ((e.metaKey || e.ctrlKey) && !e.altKey && (e.key === 'k' || e.key === 'K')) {
            if (document.getElementById('search-palette')) {
                e.preventDefault();
                if (search && !search.root.hidden) closeSearch(); else openSearch();
            }
            return;
        }
        if (e.key === 'Escape') {
            if (search && !search.root.hidden) { closeSearch(); return; }
            setUserMenu(false);
            toggleNav(false);
            $all('.modal-backdrop.show').forEach(function (m) { m.classList.remove('show'); });
        }
    });

    /* -------------------------------------------------------------- init */
    function init() {
        initBulk();
        initFpJustification();
        initIntegrationForms();
        initScanPoll();
        $all('img[data-hide-on-error]').forEach(function (img) {
            if (img.complete && img.naturalWidth === 0) img.style.visibility = 'hidden';
        });
        if (/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent || '')) {
            $all('.search-trigger kbd').forEach(function (k) { k.textContent = '\u2318K'; });
        }
        var launcher = document.getElementById('scan-launcher-modal');
        if (launcher) launcherMode('single');
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();
