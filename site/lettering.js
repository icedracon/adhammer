const accents = {
  hero: ['Domain Admins', 'rise'],
  trace: ['Helpdesk', 'join'],
  evidence: ['IT-Ops', 'light'],
  result: ['Domain Admins', 'seal'],
  findings: ['rescan', 'fall'],
  checks: ['check', 'light'],
  'cat-1': ['Paths', 'rise'],
  'cat-2': ['non-expiring', 'join'],
  'cat-3': ['Kerberos', 'light'],
  'cat-4': ['Unconstrained', 'space'],
  'cat-5': ['key', 'key'],
  'cat-6': ['join', 'join'],
  'cat-7': ['timestamps', 'fall'],
  'cat-8': ['filtering', 'light'],
  report: ['proof', 'seal'],
  run: ['read-only', 'join'],
  faq: ['first', 'rise'],
  end: ['closed', 'seal']
}

function word(text, beat, index) {
  // A nested span would also run the existing .mask span entrance.
  const wrapper = document.createElement('bdi')
  wrapper.className = 'gather-word'
  wrapper.style.setProperty('--word-index', index)
  wrapper.setAttribute('aria-hidden', 'true')
  if (!beat) {
    wrapper.textContent = text
    return wrapper
  }
  wrapper.dataset.beat = beat
  const letters = [...text]
  letters.forEach((letter, i) => {
    const glyph = document.createElement('i')
    glyph.className = 'glyph'
    glyph.textContent = letter
    glyph.dataset.letter = letter
    glyph.style.setProperty('--word-index', i)
    glyph.style.setProperty('--side', letters.length === 1 ? 0 : i / (letters.length - 1) - .5)
    wrapper.append(glyph)
  })
  return wrapper
}

function prepare(title, phrase, beat) {
  if (title.querySelector('.gather-word')) return true
  const walker = document.createTreeWalker(title, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      return node.matches?.('canvas, [aria-hidden="true"]') ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT
    }
  })
  const nodes = []
  let label = ''
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (node.nodeName === 'BR') label += ' '
    if (node.nodeType !== Node.TEXT_NODE) continue
    label += node.data
    if (node.data.trim()) nodes.push(node)
  }
  if (!nodes.length) return false
  const keys = phrase.split(' ')
  if (title.matches('h1,h2')&&!title.hasAttribute('aria-label')) title.setAttribute('aria-label',label.trim().replace(/\s+/g, ' '))
  let index = 0
  for (const node of nodes) {
    const fragment = document.createDocumentFragment()
    for (const token of node.data.match(/\s+|\S+/g)) {
      if (!token.trim()) {
        fragment.append(token)
        continue
      }
      const key = token.replace(/[.,?!]$/, '')
      if (keys.includes(key)) {
        fragment.append(word(token, beat, index++))
      } else {
        fragment.append(word(token, null, index++))
      }
    }
    if(!title.matches('h1,h2'))for(const item of fragment.children)item.removeAttribute('aria-hidden')
    node.replaceWith(fragment)
  }
  return true
}

const settled=new WeakSet()
export function ink(id){
  const section=document.getElementById(id)
  const verdict=id==='fix'?section.querySelector('.verdict'):null
  if(verdict&&!verdict.querySelector('bdi')&&!section.classList.contains('original')){
    const part=word('closed','seal',0)
    part.removeAttribute('aria-hidden')
    part.dataset.cinema=id
    verdict.replaceChildren('is ',part,'.')
  }
  const glyphs=[...section.querySelectorAll('[data-cinema] .glyph')]
  const pairs=section.querySelectorAll('.sync mark')
  const fromRight=id==='cat-1'||id==='end'||id==='report'||id==='hero'
  const waves=glyphs.map((element,i)=>{
    const position=i/Math.max(1,glyphs.length-1)
    const order=id==='fix'||id==='cat-6'?Math.abs(2*position-1):fromRight?1-position:position
    element.style.setProperty('--drift',id==='cat-3'?Math.round(24*Math.sin(position*6.28)):i%2?14:-14)
    return {element,order,value:-1}
  })
  const repeated=settled.has(glyphs[0])
  if(repeated)return ()=>{}
  let last=-1
  return progress=>{
    if(last===progress||last===1)return
    last=progress
    if(progress===1&&glyphs.length)settled.add(glyphs[0])
    for (const g of waves){
      const p=Math.min(1,Math.max(0,(progress-.60*g.order)/.4))
      if(p===g.value)continue
      g.value=p
      const v=p*p*(3-2*p)
      g.element.style.setProperty('--ink',repeated?1:v.toFixed(3))
      g.element.style.setProperty('--flare',Math.sin(Math.PI*p).toFixed(3))
    }
    for(const mark of pairs)mark.style.setProperty('--spark',Math.sin(Math.PI*progress).toFixed(3))
  }
}

export function lettering(still) {
  const scene = document.getElementById('scene')
  const headings = new Map()
  for (const [id, accent] of Object.entries(accents)) {
    const title = document.getElementById(id)?.querySelector(id==='end'?'.finale strong':'h1, h2')
    if (title && title.id !== 'fix-title' && prepare(title, ...accent)) headings.set(id, title)
  }

  const reduce = matchMedia('(prefers-reduced-motion: reduce)')
  const played = new Set()
  let current
  function gather(id, instant) {
    const next = instant || reduce.matches || still() ? null : headings.get(id)
    if (current === next) return
    current?.classList.remove('gathering')
    current = next
    if (!next || played.has(id) && !scene.contains(next)) return
    played.add(id)
    current.classList.add('gathering')
  }
  addEventListener('ad:chapter', ({detail}) => gather(detail.id, detail.instant))

  for(const id of ['hero',...Object.keys(accents).filter(k=>document.getElementById(k)?.matches('.sheet'))]) {
    const title=headings.get(id)
    for (const word of title?.querySelectorAll('[data-beat]')||[])word.dataset.cinema=id
  }
  const stages = {start: 'hero', call: 'trace', read: 'evidence', arrival: 'result'}
  let previous
  function opening() {
    const state = Object.keys(stages).find(name => scene.classList.contains(name))
    if (state === previous) return
    previous = state
    gather(stages[state])
  }
  if (scene) {
    new MutationObserver(opening).observe(scene, {attributes: true, attributeFilter: ['class']})
    opening()
  }
  const stop = () => gather(null, true)
  reduce.addEventListener('change', stop)
  addEventListener('ad:motion', stop)
}
