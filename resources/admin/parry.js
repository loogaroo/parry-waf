/*
 * Parry — admin interface
 * Vanilla JavaScript, no dependency and no build step.
 * Progressive enhancement: every page stays readable and usable without JS.
 * Security: no HTML insertion (no innerHTML); all text goes through textContent.
 */
(function () {
  'use strict';

  var doc = document;
  var body = doc.body;
  doc.documentElement.classList.add('js');

  var MOCK = body.getAttribute('data-mock') === 'true' && window.PARRY_MOCK ? window.PARRY_MOCK : null;
  var API = body.getAttribute('data-api-base') || '/parry/api';
  var POLLING = Number(body.getAttribute('data-polling')) || 30;

  var ACTIONS = {
    blocked: { label: 'Blocked', cls: 'badge--blocked' },
    detected: { label: 'Logged', cls: 'badge--logged' },
    banned: { label: 'IP banned', cls: 'badge--banned' },
    rate: { label: 'Rate limited', cls: 'badge--rate' },
    error: { label: 'Error', cls: 'badge--error' }
  };

  /* ---------- Utilities ---------- */

  function $(sel, root) { return (root || doc).querySelector(sel); }
  function $$(sel, root) { return Array.prototype.slice.call((root || doc).querySelectorAll(sel)); }

  /** Creates an HTML element. attrs.text → textContent; other keys → attributes. */
  function el(tag, attrs, children) {
    var node = doc.createElement(tag);
    attrs = attrs || {};
    Object.keys(attrs).forEach(function (k) {
      if (k === 'text') node.textContent = attrs[k];
      else if (attrs[k] !== null && attrs[k] !== undefined && attrs[k] !== false) node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) node.appendChild(typeof c === 'string' ? doc.createTextNode(c) : c); });
    return node;
  }

  function svgEl(tag, attrs) {
    var node = doc.createElementNS('http://www.w3.org/2000/svg', tag);
    Object.keys(attrs || {}).forEach(function (k) { node.setAttribute(k, attrs[k]); });
    return node;
  }

  function replaceChildren(node, children) {
    while (node.firstChild) node.removeChild(node.firstChild);
    children.forEach(function (c) { node.appendChild(c); });
  }

  /** Announces a message to screen readers (#parry-status region). */
  function announce(msg) {
    var s = doc.getElementById('parry-status');
    if (!s) return;
    s.textContent = '';
    window.setTimeout(function () { s.textContent = msg; }, 30);
  }

  function readJson(id) {
    var n = doc.getElementById(id);
    if (!n) return null;
    try { return JSON.parse(n.textContent); } catch (e) { return null; }
  }

  function csrfToken(form) {
    var input = form && form.querySelector('input[name="_token"]');
    return input ? input.value : '';
  }

  function getJson(path) {
    return fetch(API + path, { headers: { Accept: 'application/json' }, credentials: 'same-origin' })
      .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); });
  }

  function postForm(url, form) {
    return fetch(url, {
      method: 'POST',
      body: new FormData(form),
      headers: { Accept: 'application/json', 'X-CSRF-TOKEN': csrfToken(form) },
      credentials: 'same-origin'
    }).then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); });
  }

  /* ---------- Mobile navigation ---------- */

  var toggle = $('.nav-toggle');
  var nav = doc.getElementById('parry-nav');
  if (toggle && nav) {
    toggle.addEventListener('click', function () {
      var open = toggle.getAttribute('aria-expanded') === 'true';
      toggle.setAttribute('aria-expanded', open ? 'false' : 'true');
      nav.classList.toggle('is-open', !open);
    });
  }

  /* ---------- Dashboard ---------- */

  function renderChart(container, stats) {
    var bars = stats.bars || [];
    var max = Math.max.apply(null, bars.map(function (b) { return b.det; }).concat([1]));
    var svg = svgEl('svg', {
      'class': 'chart__svg',
      viewBox: '0 0 ' + (bars.length * 10) + ' 180',
      preserveAspectRatio: 'none',
      role: 'img',
      'aria-label': 'Detections ' + stats.unit + ': ' + stats.detTotal + ' in total, ' + stats.blkTotal + ' blocked'
    });
    bars.forEach(function (b, i) {
      var h = Math.max(2, Math.round(b.det / max * 170));
      var hb = Math.round(b.blk / max * 170);
      var ht = Math.max(1, h - hb);
      var x = i * 10 + 1.5;
      svg.appendChild(svgEl('rect', { 'class': 'bar bar--logged', x: x, y: 180 - hb - ht, width: 7, height: ht }));
      svg.appendChild(svgEl('rect', { 'class': 'bar bar--blk', x: x, y: 180 - hb, width: 7, height: hb }));
    });
    var labels = el('div', { 'class': 'chart__labels', 'aria-hidden': 'true' },
      bars.map(function (b) { return el('span', { text: b.label || '' }); }));
    replaceChildren(container, [svg, labels]);
  }

  function renderCategories(list, items) {
    replaceChildren(list, items.map(function (c) {
      var bar = svgEl('svg', { 'class': 'bars-list__bar', viewBox: '0 0 100 6', preserveAspectRatio: 'none', 'aria-hidden': 'true' });
      bar.appendChild(svgEl('rect', { 'class': 'track', width: 100, height: 6 }));
      bar.appendChild(svgEl('rect', { 'class': 'fill', width: c.pct, height: 6 }));
      return el('li', {}, [
        el('div', { 'class': 'bars-list__row' }, [el('a', { href: c.url, text: c.name }), el('span', { 'class': 'num', text: c.value })]),
        bar
      ]);
    }));
  }

  function renderTopIps(list, items) {
    replaceChildren(list, items.map(function (i) {
      return el('li', {}, [
        el('a', { 'class': 'mono', href: i.url, text: i.ip }),
        el('span', { 'class': 'rank__end' }, [
          i.banned ? el('span', { 'class': 'badge badge--banned badge--sm', text: 'Banned' }) : null,
          el('span', { 'class': 'num', text: i.value })
        ])
      ]);
    }));
  }

  function renderTopRules(list, items) {
    replaceChildren(list, items.map(function (r) {
      return el('li', {}, [
        el('span', {}, [el('a', { 'class': 'mono num', href: r.url, text: r.id }), el('span', { 'class': 'rank__sub', text: r.name })]),
        el('span', { 'class': 'num', text: r.value })
      ]);
    }));
  }

  function renderStats(stats) {
    $$('[data-kpi]').forEach(function (node) {
      var key = node.getAttribute('data-kpi');
      if (stats[key] !== undefined) node.textContent = stats[key];
    });
    var chart = $('[data-chart]');
    if (chart) renderChart(chart, stats);
    var cats = $('[data-list="categories"]');
    if (cats) renderCategories(cats, stats.categories || []);
    var ips = $('[data-list="topIps"]');
    if (ips) renderTopIps(ips, stats.topIps || []);
    var rules = $('[data-list="topRules"]');
    if (rules) renderTopRules(rules, stats.topRules || []);
  }

  function loadStats(period) {
    if (MOCK) return Promise.resolve(MOCK.stats[period]);
    return getJson('/stats?period=' + encodeURIComponent(period));
  }

  function initDashboard() {
    var current = '24h';
    var pills = $$('[data-period]');
    var fromUrl = new URLSearchParams(window.location.search).get('period');

    function setPeriod(period, push) {
      current = period;
      pills.forEach(function (p) {
        if (p.getAttribute('data-period') === period) p.setAttribute('aria-current', 'true');
        else p.removeAttribute('aria-current');
      });
      return loadStats(period).then(function (stats) {
        if (!stats) return;
        renderStats(stats);
        if (push) {
          var url = new URL(window.location.href);
          url.searchParams.set('period', period);
          window.history.replaceState(null, '', url);
        }
        announce('Statistics updated: ' + stats.label);
      }).catch(function () {
        announce('Could not load statistics. Try again in a moment.');
      });
    }

    pills.forEach(function (p) {
      p.addEventListener('click', function (e) {
        e.preventDefault();
        setPeriod(p.getAttribute('data-period'), true);
      });
    });

    if (fromUrl && fromUrl !== '24h' && pills.some(function (p) { return p.getAttribute('data-period') === fromUrl; })) {
      setPeriod(fromUrl, false);
    }

    var auto = doc.getElementById('auto-refresh');
    var timer = null;
    if (auto) {
      auto.addEventListener('change', function () {
        if (timer) { window.clearInterval(timer); timer = null; }
        if (auto.checked) {
          timer = window.setInterval(function () {
            if (!doc.hidden) setPeriod(current, false);
          }, POLLING * 1000);
          announce('Auto-refresh enabled');
        } else {
          announce('Auto-refresh disabled');
        }
      });
    }
  }

  /* ---------- Dialogs ---------- */

  function setUrl(url) { window.history.replaceState(null, '', url); }

  /** Closes on a click on the backdrop (not a text selection that ends on it). */
  function closeOnBackdrop(dialog) {
    var onBackdrop = false;
    dialog.addEventListener('mousedown', function (e) { onBackdrop = e.target === dialog; });
    dialog.addEventListener('click', function (e) { if (onBackdrop && e.target === dialog) dialog.close(); });
  }

  /* ---------- Incidents ---------- */

  function initIncidents() {
    var incidents = readJson('parry-incidents') || [];
    var detail = $('[data-detail]');
    var selected = 0;
    if (!detail) return;

    function d(key) { return detail.querySelector('[data-d="' + key + '"]'); }

    var origins = {};

    /** Network owner and location, looked up when the incident is opened. */
    function renderOrigin(ip) {
      var list = d('origin');
      var note = d('origin-note');
      replaceChildren(list, []);
      if (ip === '—' || ip === '') { note.textContent = 'No address recorded.'; return; }
      note.textContent = 'Looking up the address…';

      origins[ip] = origins[ip] || getJson('/ip?ip=' + encodeURIComponent(ip));
      origins[ip].then(function (origin) {
        if (d('ip').textContent !== ip) return; // another incident was opened meanwhile
        var nodes = [];
        origin.rows.forEach(function (row) {
          nodes.push(el('dt', { text: row.label }), el('dd', { text: row.value }));
        });
        replaceChildren(list, nodes);
        note.textContent = origin.note;
      }, function () {
        delete origins[ip];
        if (d('ip').textContent === ip) note.textContent = 'The lookup failed.';
      });
    }

    function open() {
      // Rendered open by the server ("?id="): reopened as a real modal.
      detail.removeAttribute('open');
      detail.showModal();
      detail.scrollTop = 0;
      renderOrigin(incidents[selected].ip);
    }

    detail.addEventListener('close', function () {
      $$('[data-row].is-selected').forEach(function (row) { row.classList.remove('is-selected'); });
      var url = new URL(window.location.href);
      url.searchParams.delete('id');
      setUrl(url);
    });

    closeOnBackdrop(detail);

    function renderDetail(inc) {
      var a = ACTIONS[inc.kind] || ACTIONS.detected;
      var badge = d('badge');
      badge.className = 'badge ' + a.cls;
      badge.textContent = a.label;
      d('id').textContent = inc.id;
      d('date').textContent = inc.date || inc.time;
      d('ip').textContent = inc.ip;
      d('method').textContent = inc.method;
      d('uri').textContent = inc.uri;
      d('route').textContent = inc.route;
      d('ua').textContent = inc.ua;
      d('user').textContent = inc.user;
      d('score').textContent = inc.score;

      replaceChildren(d('matches'), inc.matches.length === 0 ? [
        el('p', { 'class': 'muted small', text: inc.summary || 'No rule (incident unrelated to inspection).' })
      ] : inc.matches.map(function (m) {
        return el('div', { 'class': 'match' }, [
          el('div', { 'class': 'match__head' }, [
            el('span', {}, [el('span', { 'class': 'mono num', text: m.rule }), ' · ' + m.cat]),
            el('span', { 'class': 'num', text: m.score })
          ]),
          el('p', { 'class': 'match__target' }, ['Target: ', el('span', { 'class': 'mono', text: m.target })]),
          el('code', { 'class': 'code-block', text: m.excerpt })
        ]);
      }));

      var banned = inc.kind === 'banned';
      d('ban-form').setAttribute('action', detail.getAttribute(banned ? 'data-unban-url' : 'data-ban-url'));
      d('ban-ip').value = inc.ip;
      d('ban-reason').value = 'From incident ' + inc.id;
      d('ban-label').textContent = banned ? 'Unban IP' : 'Ban IP for 24h';
    }

    $$('[data-incident]').forEach(function (btn) {
      btn.addEventListener('click', function (e) {
        e.preventDefault();
        selected = Number(btn.getAttribute('data-incident'));
        $$('[data-row]').forEach(function (row) {
          row.classList.toggle('is-selected', Number(row.getAttribute('data-row')) === selected);
        });
        renderDetail(incidents[selected]);
        setUrl(btn.href);
        open();
      });
    });

    var initial = $('[data-row].is-selected');
    if (initial) {
      selected = Number(initial.getAttribute('data-row'));
      open();
    }

    var copy = $('[data-copy-incident]');
    if (copy) {
      copy.addEventListener('click', function () {
        var text = JSON.stringify(incidents[selected], null, 2);
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            copy.textContent = 'JSON copied';
            announce('Incident JSON copied');
            window.setTimeout(function () { copy.textContent = 'Copy JSON'; }, 2000);
          }, function () { announce('Copying is not available in this browser'); });
        }
      });
    }
  }

  /* ---------- Rule explanations ---------- */

  function initRules() {
    var rules = readJson('parry-rules') || [];
    var dialog = $('[data-rule-dialog]');
    if (!dialog) return;

    function open() {
      // Rendered open by the server ("?rule="): reopened as a real modal.
      dialog.removeAttribute('open');
      dialog.showModal();
      dialog.scrollTop = 0;
    }

    dialog.addEventListener('close', function () {
      var url = new URL(window.location.href);
      url.searchParams.delete('rule');
      setUrl(url);
    });
    closeOnBackdrop(dialog);

    $$('[data-rule]').forEach(function (link) {
      link.addEventListener('click', function (e) {
        e.preventDefault();
        var rule = rules[Number(link.getAttribute('data-rule'))];
        $$('[data-r]', dialog).forEach(function (node) { node.textContent = rule[node.getAttribute('data-r')]; });
        $('[data-r-section="example"]', dialog).hidden = rule.example === '';
        $('[data-r-link="incidents"]', dialog).setAttribute('href', rule.incidents);
        setUrl(link.href);
        open();
      });
    });

    if (dialog.hasAttribute('open')) open();
  }

  /* ---------- IPs and bans ---------- */

  /* Single IPv4 or IPv6 address (ranges are configured in the config/parry.php blocklist). */
  var IP_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|[0-9a-f:]*:[0-9a-f:.]*)$/i;

  function initIp() {
    var status = $('[data-ip-status]');

    function setCount(delta) {
      ['active', 'active-inline'].forEach(function (k) {
        var n = $('[data-count="' + k + '"]');
        if (n) n.textContent = String(Math.max(0, Number(n.textContent) + delta));
      });
      var shown = $('[data-count="shown"]');
      if (shown) shown.textContent = String($$('[data-ban-row]').length);
    }

    $$('form[data-mock-unban]').forEach(function (form) {
      form.addEventListener('submit', function (e) {
        var ip = form.querySelector('input[name="ip"]').value;
        var row = form.closest('tr');
        e.preventDefault();
        var done = function () {
          if (row) row.parentNode.removeChild(row);
          setCount(-1);
          var msg = ip + ' unbanned. Its detection counters have been reset.';
          if (status) status.textContent = msg;
          announce(msg);
        };
        if (MOCK) { done(); return; }
        postForm(form.getAttribute('action'), form).then(done, function () {
          announce('Unbanning ' + ip + ' failed.');
        });
      });
    });

    $$('[data-ban-form]').forEach(function (banForm) {
      var input = banForm.querySelector('input[name="ip"]');
      var error = doc.getElementById(input.getAttribute('aria-describedby'));
      banForm.addEventListener('submit', function (e) {
        var value = input.value.trim();
        if (!IP_RE.test(value)) {
          e.preventDefault();
          input.setAttribute('aria-invalid', 'true');
          if (error) error.textContent = 'Enter a valid IPv4 or IPv6 address. CIDR ranges are configured in the blocklist (config/parry.php).';
          input.focus();
          return;
        }
        input.removeAttribute('aria-invalid');
        if (error) error.textContent = '';
        if (MOCK) {
          e.preventDefault();
          var msg = 'Mockup: action "' + banForm.getAttribute('action') + '" for ' + value + '.';
          if (status) status.textContent = msg;
          announce(msg);
          banForm.reset();
        }
      });
    });
  }

  /* ---------- Payload tester ---------- */

  function initTester() {
    var presets = readJson('parry-presets') || [];
    var form = $('[data-tester-form]');
    var result = $('[data-result]');
    if (!form || !result) return;
    var payload = form.querySelector('[data-payload]');
    var target = form.querySelector('[data-target]');
    var chips = $$('[data-preset]');

    function r(key) { return result.querySelector('[data-r="' + key + '"]'); }

    function renderResult(res) {
      var verdict = r('verdict');
      var details = r('details');
      var kinds = { blocked: ['verdict--blocked', 'Would be blocked'], allowed: ['verdict--allowed', 'Allowed'], info: ['verdict--info', 'Analysis unavailable'] };
      var k = kinds[res.verdict] || kinds.info;
      verdict.className = 'verdict ' + k[0];
      r('title').textContent = res.title || k[1];
      r('score').textContent = res.score;
      details.hidden = !res.steps;
      if (!res.steps) return;
      replaceChildren(r('steps'), res.steps.map(function (s) {
        return el('li', {}, [el('span', { 'class': 'small muted', text: s.label }), el('code', { 'class': 'code-block', text: s.value })]);
      }));
      var matches = res.matches || [];
      replaceChildren(r('matches'), matches.length ? matches.map(function (m) {
        return el('div', { 'class': 'match' }, [
          el('div', { 'class': 'match__head' }, [
            el('span', {}, [el('span', { 'class': 'mono num', text: m.rule }), ' · ' + m.name]),
            el('span', { 'class': 'num', text: m.score })
          ]),
          el('code', { 'class': 'mono small break', text: m.fragment })
        ]);
      }) : [el('p', { 'class': 'muted', text: 'No rule triggered at paranoia level ' + (res.paranoia || 1) + '.' })]);
    }

    function selectPreset(i) {
      chips.forEach(function (c) { c.setAttribute('aria-pressed', Number(c.getAttribute('data-preset')) === i ? 'true' : 'false'); });
      payload.value = presets[i].payload;
      target.value = presets[i].target;
      renderResult(presets[i]);
    }

    chips.forEach(function (c) {
      c.addEventListener('click', function () { selectPreset(Number(c.getAttribute('data-preset'))); });
    });

    payload.addEventListener('input', function () {
      chips.forEach(function (c) { c.setAttribute('aria-pressed', 'false'); });
    });

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      if (MOCK) {
        var match = presets.filter(function (p) { return p.payload === payload.value; })[0];
        renderResult(match || {
          verdict: 'info', score: '—',
          title: 'Mockup: only the examples are analyzed'
        });
        announce('Analysis complete');
        return;
      }
      postForm(form.getAttribute('action'), form).then(function (res) {
        renderResult(res);
        announce('Analysis complete');
      }, function () {
        renderResult({ verdict: 'info', score: '—', title: 'Error during analysis' });
      });
    });
  }

  /* ---------- Simple forms in mockup mode ---------- */

  if (MOCK) {
    $$('form[data-mock-submit]').forEach(function (form) {
      form.addEventListener('submit', function (e) {
        e.preventDefault();
        var ip = form.querySelector('input[name="ip"]');
        announce('Mockup: action "' + form.getAttribute('action') + '" for ' + (ip ? ip.value : '') + '.');
      });
    });
  }

  /* ---------- Startup ---------- */

  var page = body.getAttribute('data-page');
  if (page === 'dashboard') initDashboard();
  if (page === 'incidents' || page === 'logs') initIncidents();
  if (page === 'config') initRules();
  if (page === 'ip') initIp();
  if (page === 'tester') initTester();
})();
