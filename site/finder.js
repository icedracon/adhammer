function highlight(element, text, query) {
  const lower = text.toLowerCase()
  let start = 0
  for (let i = lower.indexOf(query); i !== -1; i = lower.indexOf(query, start)) {
    const mark = document.createElement('mark')
    mark.textContent = text.slice(i, i + query.length)
    element.append(text.slice(start, i), mark)
    start = i + query.length
  }
  element.append(text.slice(start))
}

export function finder() {
  const intro = document.querySelector('#checks > .split')
  if (!intro || document.getElementById('finder')) return

  const checks = Array.from(document.querySelectorAll('.catalogue details.check[id]'), target => {
    const summary = target.querySelector('summary')
    const id = summary.querySelector('code').textContent.trim()
    const title = summary.querySelector('span').textContent.trim()
    const findings = Array.from(target.querySelectorAll('code[id^="check-"]'), code => code.textContent.trim())
    const name = findings.length ? title + ' · ' + findings.join(', ') : title
    return { target, summary, id, name, key: id.toLowerCase() }
  })
  if (!checks.length) return

  const panel = document.createElement('details')
  panel.id = 'finder'
  panel.innerHTML = `
    <summary>
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true">
        <circle cx="10" cy="10" r="7"/><path d="m15 15 6 6" stroke-linecap="round"/>
      </svg>
      Find a check by ID or name
    </summary>
    <search aria-label="Find a check">
      <div class="finder-label">
        <label for="finder-query">Check ID or name</label>
        <span role="status" aria-atomic="true"></span>
      </div>
      <input id="finder-query" type="search" autocomplete="off" autocapitalize="off"
        spellcheck="false" enterkeyhint="search" aria-controls="finder-results">
      <ul id="finder-results" role="list" aria-label="Matching checks"></ul>
    </search>`
  const toggle = panel.querySelector('summary')
  const input = panel.querySelector('input')
  const status = panel.querySelector('[role=status]')
  const results = panel.querySelector('ul')

  function saveSearch(checkFocus) {
    history.replaceState({ ...history.state, checkQuery: input.value, checkFocus }, '')
  }
  function restoreSearch() {
    const { checkQuery: query, checkFocus } = history.state || {}
    if (typeof query !== 'string') return
    input.value = query
    render()
    const check = checks.find(row => row.target.id === checkFocus)
    if (checkFocus === input.id) panel.open = true
    else if (check && location.hash === '#' + checkFocus) check.target.open = true
    else return
    requestAnimationFrame(() => {
      if (history.state?.checkFocus === checkFocus) (check?.summary || input).focus()
    })
  }

  function render() {
    const query = input.value.trim().replace(/\s+/g, ' ').toLowerCase()
    results.replaceChildren()
    results.scrollTop = 0
    if (!query) {
      status.textContent = ''
      return
    }
    const matches = checks.filter(check => check.key.includes(query) || check.name.toLowerCase().includes(query))
    matches.sort((a, b) => Number(b.key.startsWith(query)) - Number(a.key.startsWith(query)))
    for (const check of matches) {
      const row = document.createElement('li')
      const link = document.createElement('a')
      const code = document.createElement('code')
      const title = document.createElement('span')
      highlight(code, check.id, query)
      highlight(title, check.name, query)
      link.href = '#' + check.target.id
      link.append(code, ' ', title)
      link.addEventListener('click', event => {
        if (event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
        saveSearch(input.id)
        check.target.open = true
        requestAnimationFrame(() => {
          if (location.hash !== link.hash) return
          saveSearch(check.target.id)
          check.summary.focus({ preventScroll: true })
        })
      })
      row.append(link)
      results.append(row)
    }
    status.textContent = matches.length === 0 ? 'No matches' :
      matches.length === 1 ? '1 match' : matches.length + ' matches'
  }

  panel.addEventListener('toggle', () => {
    if (panel.open) input.focus()
  })
  input.addEventListener('input', render)
  panel.addEventListener('keydown', event => {
    if (event.isComposing || event.altKey || event.metaKey || event.ctrlKey || event.shiftKey) return
    if (event.key === 'Escape' && panel.open) {
      event.preventDefault()
      if (input.value) {
        input.value = ''
        render()
        input.focus()
      } else {
        panel.open = false
        toggle.focus()
      }
      return
    }
    if (event.target === toggle) return
    const first = results.querySelector('a')
    if (!first) return
    if (event.key === 'Enter' && event.target === input) {
      event.preventDefault()
      first.click()
    } else if (event.key === 'ArrowDown') {
      event.preventDefault()
      if (event.target === input) first.focus()
      else event.target.parentElement.nextElementSibling?.querySelector('a').focus()
    } else if (event.key === 'ArrowUp' && event.target !== input) {
      event.preventDefault()
      const previous = event.target.parentElement.previousElementSibling
      if (previous) previous.querySelector('a').focus()
      else input.focus()
    }
  })
  intro.after(panel)
  addEventListener('popstate', restoreSearch)
  restoreSearch()
}
