(() => {
  const root = document.documentElement;
  const key = 'adhammer-report-theme';
  try {
    const theme = localStorage.getItem(key);
    if (theme === 'light' || theme === 'dark') root.dataset.theme = theme;
  } catch {}
  root.classList.add('enhanced');
  document.addEventListener('DOMContentLoaded', () => {
    const toggle = document.querySelector('[data-theme-toggle]');
    const system = matchMedia('(prefers-color-scheme: dark)');
    const dark = () => root.dataset.theme ? root.dataset.theme === 'dark' : system.matches;
    function update() {
      toggle.setAttribute('aria-pressed', String(dark()));
      toggle.title = dark() ? 'Switch to light theme' : 'Switch to dark theme';
    }
    toggle.addEventListener('click', () => {
      root.dataset.theme = dark() ? 'light' : 'dark';
      try { localStorage.setItem(key, root.dataset.theme); } catch {}
      update();
    });
    system.addEventListener('change', update);
    update();
  });
})();

document.addEventListener('DOMContentLoaded', () => {
  const one = selector => document.querySelector(selector);
  const all = selector => Array.from(document.querySelectorAll(selector));
  const edges = all('.edge');
  const choices = all('.choice');

  function choose(id) {
    for (const edge of edges) {
      const active = edge.dataset.edge === id;
      edge.classList.toggle('selected', active);
      edge.setAttribute('aria-pressed', String(active));
    }
    for (const item of choices) item.classList.toggle('current', item.dataset.choice === id);
  }

  for (const edge of edges) {
    edge.setAttribute('role', 'button');
    edge.setAttribute('tabindex', '0');
    edge.addEventListener('click', () => choose(edge.dataset.edge));
    edge.addEventListener('keydown', event => {
      if (event.key === ' ' || event.key === 'Enter') {
        event.preventDefault();
        choose(edge.dataset.edge);
      }
    });
  }
  for (const button of all('.back')) {
    button.addEventListener('click', () => {
      choose('0');
      const first = edges.find(edge => edge.dataset.edge === '0' && edge.getClientRects().length);
      first?.focus({preventScroll: true});
    });
  }
  choose('0');

  function searchText(row) {
    const nodes = document.createTreeWalker(row, NodeFilter.SHOW_TEXT);
    const parts = [row.dataset.index, row.dataset.state];
    while (nodes.nextNode()) {
      if (!nodes.currentNode.parentElement.closest('.next')) parts.push(nodes.currentNode.data);
    }
    return parts.join(' ').toLowerCase();
  }

  const jobs = all('.job').map(row => ({
    row,
    box: row.querySelector('input'),
    text: searchText(row)
  }));
  const search = one('#query');
  const severity = one('#level');
  const status = one('#status');
  const pending = one('#unfinished');
  const lists = all('.objects .fold').map(more => {
    const first = more.previousElementSibling;
    const items = Array.from(more.parentElement.querySelectorAll('li'), li => li.textContent);
    const lower = items.map(s => s.toLowerCase());
    const preview = document.createElement('div');
    preview.className = 'matches';
    first.before(preview);
    function update() {
      const query = search.value.trim().toLowerCase();
      const matches = query && !more.open ? items.filter((s, i) => lower[i].includes(query)) : [];
      const show = matches.length > 0 && matches.length < items.length;
      first.hidden = show;
      preview.hidden = !show;
      if (show) {
        const label = matches.length === 1 ? '1 match' : matches.length + ' matches';
        const limit = first.childElementCount;
        preview.textContent = label + (matches.length > limit ? ' · first ' + limit : '')
          + '\n' + matches.slice(0, limit).join('\n');
      }
    }
    more.addEventListener('toggle', update);
    return update;
  });

  function filter() {
    const query = search.value.trim().toLowerCase();
    let visible = 0, done = 0;
    for (const {row, box, text} of jobs) {
      if (box.checked) done++;
      const show = (!pending.checked || !box.checked)
        && (!severity.value || row.dataset.level === severity.value)
        && (!status.value || row.dataset.state === status.value)
        && (!query || text.includes(query));
      row.hidden = !show;
      if (show) visible++;
    }
    one('#done').textContent = done + ' of ' + jobs.length + ' done';
    const active = query || pending.checked || severity.value || status.value;
    one('#reset').hidden = !active;
    one('#shown').textContent = !visible ? 'No matching fixes' : active ? visible + ' shown' : '';
    for (const update of lists) update();
  }

  function reset() {
    search.value = severity.value = status.value = '';
    pending.checked = false;
    filter();
  }

  if (jobs.length) {
    const key = one('.jobs').dataset.storageKey;
    const temporary = () => one('#storage').textContent = 'Ticks last until this page closes.';
    try {
      const saved = localStorage.getItem(key) || '';
      jobs.forEach(({box}, i) => box.checked = saved[i] === '1');
    } catch { temporary(); }
    one('.jobs').addEventListener('change', event => {
      try {
        localStorage.setItem(key, jobs.map(({box}) => box.checked ? '1' : '0').join(''));
      } catch { temporary(); }
      filter();
      if (pending.checked && event.target.checked) pending.focus({preventScroll: true});
    });
    for (const field of [search, severity, status, pending]) field.addEventListener('input', filter);
    one('#reset').addEventListener('click', () => { reset(); search.focus(); });
    filter();
  }

  function jump(hash) {
    const item = document.getElementById(hash.slice(1));
    if (!item) return;
    const row = item.closest('.job');
    let target = item;
    if (row) {
      if (row.hidden) reset();
      row.querySelector('details').open = true;
      target = row.querySelector('summary');
    } else if (item.matches('details')) {
      item.open = true;
      target = item.querySelector('summary');
    }
    if (item.matches('.inspection') || row) {
      for (const door of all('.gate')) door.classList.toggle('picked', door.hash === hash);
    }
    target.focus({preventScroll: true});
    target.scrollIntoView({block: item.matches('.inspection') ? 'nearest' : 'start'});
  }

  document.addEventListener('click', event => {
    const link = event.target.closest('a[href^="#"]');
    if (!link || event.ctrlKey || event.shiftKey || event.metaKey || event.altKey) return;
    if (link.hash === location.hash) {
      event.preventDefault();
      jump(link.hash);
    }
  });
  window.addEventListener('hashchange', () => jump(location.hash));
  for (const button of all('.print')) {
    button.addEventListener('click', () => {
      document.body.classList.toggle('work-only', button.id === 'work');
      window.print();
    });
  }
  window.addEventListener('afterprint', () => document.body.classList.remove('work-only'));
  if (location.hash) jump(location.hash);
});
