"""The stage-2 operations dashboard page.

Served by the service at `GET /dashboard`. One self-contained document: no remote script,
stylesheet, font or image, so it renders with run-time networking disabled. The page reads
the fleet from the service's own `/summary` and `/exposures` endpoints using the token the
operator types; `GET /dashboard` itself needs no token.
"""

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure \u2014 operations dashboard</title>
<link rel="icon" href="data:,">
<style>
:root{--ink:#1c1f23;--muted:#5b6570;--line:#d9dee4;--bg:#f5f7f9;--card:#fff;--accent:#14538f;--bad:#a3231b;--warn:#8a5a00;--ok:#1d6b3f}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
header{padding:22px 24px 10px}
h1{margin:0;font-size:20px;font-weight:600}
header p{margin:4px 0 0;color:var(--muted);font-size:13px}
main{padding:0 24px 36px;max-width:1180px}
.toolbar{display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end;padding:12px;background:var(--card);border:1px solid var(--line);border-radius:8px}
.field{display:flex;flex-direction:column;gap:4px}
.field label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
input,select,button{font:inherit}
input[type=text]{min-width:320px;padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:#fff;color:var(--ink)}
select{padding:8px 10px;border:1px solid var(--line);border-radius:6px;background:#fff;color:var(--ink)}
button{padding:8px 16px;border:1px solid var(--accent);border-radius:6px;background:var(--accent);color:#fff;cursor:pointer}
button.secondary{background:#fff;color:var(--accent)}
button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #7fb0e0;outline-offset:1px}
.error{margin:14px 0 0;padding:10px 12px;border:1px solid #e3b3ae;background:#fdf0ee;color:var(--bad);border-radius:6px}
.loading{margin:14px 0 0;color:var(--muted)}
.fleet[hidden],.error[hidden],.loading[hidden],.empty[hidden]{display:none}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:16px 0 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card .name{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.card .value{margin-top:6px;font-size:24px;font-variant-numeric:tabular-nums}
.tablewrap{margin-top:16px;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
table{width:100%;border-collapse:collapse}
caption{text-align:left;padding:12px 14px;font-weight:600;font-size:14px;border-bottom:1px solid var(--line)}
th,td{text-align:left;padding:9px 14px;border-bottom:1px solid var(--line);font-size:14px}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);background:#fbfcfd}
tbody tr:last-child td{border-bottom:0}
td.num{font-variant-numeric:tabular-nums}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;border:1px solid}
.badge-exploited{color:var(--bad);border-color:#e3b3ae;background:#fdf0ee}
.badge-overdue{color:var(--warn);border-color:#e6d2a8;background:#fdf7e8}
.badge-open{color:var(--ok);border-color:#b8d8c4;background:#eff8f2}
.empty{display:block;padding:12px 14px;color:var(--muted);font-weight:400;font-size:14px}
</style>
</head>
<body>
<header>
  <h1>Exposure operations</h1>
  <p>Open exposures across the fleet. Enter the operations token to read the fleet.</p>
</header>
<main>
  <div class="toolbar">
    <div class="field">
      <label for="dashboard-token-input">Operations token</label>
      <input id="dashboard-token-input" type="text" data-testid="dashboard-token" autocomplete="off" spellcheck="false" placeholder="ops token">
    </div>
    <div class="field">
      <label for="dashboard-ecosystem">Ecosystem</label>
      <select id="dashboard-ecosystem" data-testid="exposures-ecosystem">
        <option value="">Every ecosystem</option>
        <option value="plain">plain</option>
        <option value="wren">wren</option>
        <option value="heron">heron</option>
        <option value="crane">crane</option>
      </select>
    </div>
    <button type="button" data-testid="dashboard-open">Open</button>
    <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
  </div>
  <p class="error" data-testid="dashboard-error" role="alert" hidden></p>
  <p class="loading" data-testid="dashboard-loading" role="status" hidden>Reading the fleet\u2026</p>
  <section class="fleet" data-testid="fleet" hidden>
    <div class="summary">
      <div class="card"><div class="name">Day</div><div class="value" data-testid="summary-day">0</div></div>
      <div class="card"><div class="name">Open exposures</div><div class="value" data-testid="summary-open-exposures">0</div></div>
      <div class="card"><div class="name">Overdue</div><div class="value" data-testid="summary-overdue">0</div></div>
      <div class="card"><div class="name">Exploited, open</div><div class="value" data-testid="summary-exploited-open">0</div></div>
      <div class="card"><div class="name">Risk</div><div class="value" data-testid="summary-risk">0</div></div>
    </div>
    <div class="tablewrap">
      <table>
        <caption>Open exposures
          <span class="empty" data-testid="exposures-empty" hidden>No open exposures.</span>
        </caption>
        <thead><tr><th>Package</th><th>Version</th><th>Fix by</th><th>State</th></tr></thead>
        <tbody data-testid="exposures"></tbody>
      </table>
    </div>
  </section>
</main>
<script>
(function () {
  'use strict';
  var byTestId = function (name) {
    return document.querySelector("[data-testid='" + name + "']");
  };
  var els = {
    token: byTestId('dashboard-token'),
    open: byTestId('dashboard-open'),
    refresh: byTestId('dashboard-refresh'),
    ecosystem: byTestId('exposures-ecosystem'),
    error: byTestId('dashboard-error'),
    loading: byTestId('dashboard-loading'),
    fleet: byTestId('fleet'),
    rows: byTestId('exposures'),
    empty: byTestId('exposures-empty'),
    day: byTestId('summary-day'),
    openExposures: byTestId('summary-open-exposures'),
    overdue: byTestId('summary-overdue'),
    exploited: byTestId('summary-exploited-open'),
    risk: byTestId('summary-risk')
  };
  var sequence = 0;

  function decimal(value) {
    var number = Number(value);
    if (Number.isFinite(number)) { return String(Math.trunc(number)); }
    return value === null || value === undefined ? '' : String(value);
  }

  function clearRows() {
    while (els.rows.firstChild) { els.rows.removeChild(els.rows.firstChild); }
  }

  function messageFor(status, body) {
    if (body && body.error && typeof body.error.message === 'string' && body.error.message) {
      return 'The service refused the request: ' + body.error.message;
    }
    if (status === 401) { return 'That token is not the operations token.'; }
    if (status === 403) { return 'That token may not read the fleet.'; }
    return 'The service answered ' + status + '.';
  }

  function showError(message) {
    sequence += 1;
    clearRows();
    els.empty.hidden = true;
    els.loading.hidden = true;
    els.fleet.hidden = true;
    els.error.textContent = message;
    els.error.hidden = false;
  }

  function stateOf(exposure) {
    if (exposure.exploited === true || exposure.state === 'exploited') { return 'exploited'; }
    if (exposure.overdue === true || exposure.state === 'overdue') { return 'overdue'; }
    return 'open';
  }

  function addCell(row, testId, text, numeric) {
    var cell = document.createElement('td');
    cell.setAttribute('data-testid', testId);
    cell.textContent = text;
    if (numeric) { cell.className = 'num'; }
    row.appendChild(cell);
    return cell;
  }

  function render(summary, payload) {
    els.day.textContent = decimal(summary.day);
    els.openExposures.textContent = decimal(summary.open_exposures);
    els.overdue.textContent = decimal(summary.overdue);
    els.exploited.textContent = decimal(summary.exploited_open);
    els.risk.textContent = decimal(summary.risk);

    var listed = payload && Array.isArray(payload.exposures) ? payload.exposures : [];
    var shown = listed.slice(0, 50);
    clearRows();
    var fragment = document.createDocumentFragment();
    for (var index = 0; index < shown.length; index += 1) {
      var exposure = shown[index] || {};
      var key = String(exposure.deployment_id) + '/' + String(exposure.advisory_id);
      var row = document.createElement('tr');
      row.setAttribute('data-testid', 'exposure-' + key);
      addCell(row, 'exposure-' + key + '-package',
              String(exposure.ecosystem || 'plain') + ' ' + String(exposure.package), false);
      addCell(row, 'exposure-' + key + '-version',
              exposure.version === null || exposure.version === undefined ? '' : String(exposure.version), false);
      addCell(row, 'exposure-' + key + '-due', decimal(exposure.fix_by), true);
      var state = stateOf(exposure);
      var stateCell = document.createElement('td');
      var badge = document.createElement('span');
      badge.className = 'badge badge-' + state;
      badge.setAttribute('data-testid', 'exposure-' + key + '-state');
      badge.textContent = state;
      stateCell.appendChild(badge);
      row.appendChild(stateCell);
      fragment.appendChild(row);
    }
    els.rows.appendChild(fragment);
    els.empty.hidden = shown.length !== 0;
    els.error.textContent = '';
    els.error.hidden = true;
    els.fleet.hidden = false;
  }

  function load() {
    var token = els.token.value.trim();
    if (!token) {
      showError('Enter the operations token.');
      return;
    }
    var mine = (sequence += 1);
    els.loading.hidden = false;
    els.error.hidden = true;
    var query = 'limit=50';
    var ecosystem = els.ecosystem.value;
    if (ecosystem) { query += '&ecosystem=' + encodeURIComponent(ecosystem); }
    var options = {
      headers: { 'Authorization': 'Bearer ' + token, 'Accept': 'application/json' },
      cache: 'no-store'
    };
    var readJson = function (response) {
      return response.json().catch(function () { return null; });
    };
    fetch('/summary', options)
      .then(function (response) {
        return readJson(response).then(function (body) {
          return { status: response.status, ok: response.ok, body: body };
        });
      })
      .then(function (summary) {
        if (mine !== sequence) { return null; }
        if (!summary.ok) {
          showError(messageFor(summary.status, summary.body));
          return null;
        }
        return fetch('/exposures?' + query, options).then(function (response) {
          return readJson(response).then(function (body) {
            return { status: response.status, ok: response.ok, body: body, summary: summary.body };
          });
        });
      })
      .then(function (exposures) {
        if (exposures === null || mine !== sequence) { return; }
        if (!exposures.ok) {
          showError(messageFor(exposures.status, exposures.body));
          return;
        }
        render(exposures.summary || {}, exposures.body || {});
      })
      .catch(function () {
        if (mine === sequence) {
          showError('Could not reach the service. Check that it is running and try again.');
        }
      })
      .then(function () {
        if (mine === sequence) { els.loading.hidden = true; }
      });
  }

  els.open.addEventListener('click', load);
  els.refresh.addEventListener('click', load);
  els.ecosystem.addEventListener('change', function () {
    if (!els.fleet.hidden) { load(); }
  });
  els.token.addEventListener('keydown', function (event) {
    if (event.key === 'Enter') { load(); }
  });
}());
</script>
</body>
</html>
"""


def page() -> bytes:
    """The dashboard document, as the route serves it."""
    return PAGE.encode("utf-8")