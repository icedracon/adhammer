import { eyes } from '/eye-track.js'

const root = document.documentElement
const scene = document.querySelector('.scene')
const shadow = document.querySelector('.shadow')
const paths = document.querySelector('#paths')
const still = document.querySelector('.spirit img')
const films = [...document.querySelectorAll('video')]
const home = document.querySelector('.home')
const pause = document.querySelector('#pause')
const reduced = matchMedia('(prefers-reduced-motion: reduce)')
const canvas = document.querySelector('canvas')
const ctx = canvas.getContext('2d')
const names = ['wrap', 'unwrap']
const tau = Math.PI * 2
let active = 0, frameId = 0, lastFrame = -1, time = 0
let paused = navigator.connection?.saveData === true, failed = false, signal = -Infinity
let width, height, scale, left, top, route, destination, baseRadius
let audio, passage, crossing
let eye = [554,149]
try { paused ||= localStorage.getItem('motion') === 'paused' } catch {}
const moving = () => !paused && !reduced.matches && !document.hidden

function smooth(a, b, t) {
  const u = Math.min(1, Math.max(0, (t - a) / (b - a)))
  return u * u * (3 - 2 * u)
}

function layout() {
  const box = canvas.getBoundingClientRect()
  const gate = scene.getBoundingClientRect()
  const button = home.getBoundingClientRect()
  const title = document.querySelector('h1').getBoundingClientRect()
  const ratio = Math.min(2, devicePixelRatio, Math.sqrt(2600000 / (box.width * box.height)))
  width = box.width
  height = box.height
  canvas.width = Math.round(width * ratio)
  canvas.height = Math.round(height * ratio)
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0)
  scale = gate.width / 1100
  left = gate.left - box.left
  top = gate.top - box.top
  baseRadius = Math.max(.68, scale)
  const x = left + 550 * scale, y = top + 400 * scale
  const ex = button.left - box.left, ey = button.top + button.height / 2 - box.top
  const bend = Math.max(8, Math.min(ex, title.left - box.left) - 45 * scale)
  const mid = title.top - box.top - 15
  const curve = document.createElementNS('http://www.w3.org/2000/svg', 'path')
  curve.setAttribute('d', 'M' + [x,y] + 'C' + [x,y+65*scale,bend,mid-55*scale,bend,(mid+ey)/2] +
    'Q' + [bend,ey,ex,ey])
  destination = {x: ex, y: ey, length: Math.ceil(curve.getTotalLength())}
  route = Array.from({length: destination.length + 1}, (_, i) => curve.getPointAtLength(i))
  paint(time)
}

const glow = document.createElement('canvas')
glow.width = glow.height = 96
const g = glow.getContext('2d')
const gradient = g.createRadialGradient(48,48,0,48,48,48)
for (const [at, color] of [[0,'#ffffff'],[.08,'#bff5ff'],[.21,'#4abbffae'],[.5,'#186dff45'],[1,'#124bd600']]) {
  gradient.addColorStop(at, color)
}
g.fillStyle = gradient
g.fillRect(0,0,96,96)
function glint(x, y, radius, opacity) {
  ctx.globalAlpha = opacity
  ctx.drawImage(glow, x-radius, y-radius, 2*radius, 2*radius)
}

const stars = Array.from({length: 138}, () => ({
  x: Math.random(), y: Math.random(), seed: Math.random() * tau, size: 1 + Math.random() ** 4 * 5
}))

function lightPath(progress, fade) {
  if (!progress || !fade) return
  const reach = destination.length * progress
  const count = Math.ceil(reach / 5)
  ctx.beginPath()
  for (let i = 0; i <= count; i++) {
    const p = route[Math.round(reach*i/count)]
    ctx.lineTo(p.x,p.y)
  }
  ctx.strokeStyle = '#73ceff'
  ctx.globalAlpha = fade * .36
  ctx.lineWidth = 1.3
  ctx.stroke()
  for (let i = 0; i < 46 && i*2.2*baseRadius <= reach; i++) {
    const p = route[Math.round(reach-i*2.2*baseRadius)]
    glint(p.x,p.y,i ? 5*baseRadius : 22*baseRadius, fade * (1-i/46) ** 2)
  }
  if (progress > .95) glint(destination.x,destination.y,54*baseRadius,fade*.66)
}

function paint(t) {
  ctx.clearRect(0,0,width,height)
  if (reduced.matches || failed) return
  ctx.globalCompositeOperation = 'lighter'
  for (const s of stars) {
    const drift = t*tau/370
    const x = width*s.x + Math.sin(s.seed+drift)*15
    const y = height*s.y*.86 + Math.cos(s.seed+drift)*17
    glint(x,y,s.size,.52+.32*Math.sin(s.seed+drift*3))
  }

  const snap = smooth(47,65,t) * (1-smooth(265,320,t))
  const charge = smooth(64,137,t) * (1-smooth(200,285,t))
  const value = String(1 - .76*snap)
  if (paths.style.opacity !== value) paths.style.opacity = value
  ctx.save()
  ctx.translate(left,top)
  ctx.scale(scale,scale)
  for (const side of [-1,1]) {
    const x = 550 + 169*side
    glint(x,294,22,1-snap)
    glint(x,294,82,snap*(1-smooth(65,82,t)))
    if (t > 53 && t < 91) {
      const age = (t-53)/38
      for (let i=0; i<24; i++) {
        const r = (1-(1-age)**2)*(18+i*2)
        glint(x+Math.cos(i*2.4)*r,294+Math.sin(i*2.4)*r+23*age*age,5,1-age)
      }
    }
    const sweep = smooth(61,138,t)
    const angle = Math.PI * sweep
    const intensity = smooth(59,70,t) * (1-smooth(138,153,t))
    if (intensity) {
      for (let i = 0; i < 42; i++) {
        const a = angle - i*.015
        glint(550+side*126*Math.sin(a),257-126*Math.cos(a),i ? 9 : 39,(1-i/42)*intensity)
      }
    }
  }
  glint(550,397,100,charge*.6)
  glint(550,397,26,charge)
  ctx.restore()
  const elapsed = performance.now() - signal
  if (elapsed < 1750 && (t < 135 || t > 240)) {
    lightPath(smooth(0,650,elapsed), 1-smooth(1000,1750,elapsed))
  } else {
    lightPath(smooth(135,179,t), 1-smooth(199,240,t))
  }
  ctx.globalAlpha = 1
}

function sample() {
  if (!moving()) return
  const video = films[active]
  const frame = Math.min(184, Math.floor(video.currentTime * 24))
  if (video.readyState >= 2 && !video.paused && lastFrame !== frame) {
    if (!video.classList.contains('playing')) {
      films[1-active].classList.remove('playing')
      video.classList.add('playing')
      still.hidden = true
    }
    if (frame >= 63 && !films[1-active].src) prepare(1-active)
    lastFrame = frame
    time = active * 185 + frame
    // The 1280px source maps to 960 units of the 1100-unit scene.
    const track = eyes[names[active]]
    const i = Math.floor(frame/4)
    const pos = track[i]
    if (pos) {
      const next = track[i+1] || pos
      const [x,y] = pos.map((v,k) => v+(next[k]-v)*(frame/4-i))
      eye = [x*.75-65,y*.75-10]
      shadow.style.transform = 'translate('+[(x*.75-65)/2.2+'%',(y*.75-10)/2.2+'%']+')'
    }
    if (!crossing) audio?.score(names[active],frame)
    paint(time)
  }
  frameId = requestAnimationFrame(sample)
}

function prepare(index) {
  const film = films[index]
  film.preload = 'auto'
  film.src = '/media/'+names[index]+'.mp4'
}

function fallback() {
  failed = true
  films.forEach(f => { f.pause(); f.classList.remove('playing') })
  cancelAnimationFrame(frameId)
  still.hidden = false
  time = 0
  shadow.style.transform = ''
  paths.style.opacity = ''
  ctx.clearRect(0,0,width,height)
  pause.hidden = true
}

function sync() {
  cancelAnimationFrame(frameId)
  root.classList.toggle('paused',paused || reduced.matches)
  window.dispatchEvent(new Event('ad:motion'))
  pause.hidden = reduced.matches || failed
  pause.title = paused ? 'Resume motion' : 'Pause motion'
  pause.setAttribute('aria-label',pause.title)
  if (reduced.matches) {
    ctx.clearRect(0,0,width,height)
    paths.style.opacity = ''
    lastFrame = -1
  }
  if (!moving() || failed) {
    films.forEach(f => f.pause())
    return
  }
  if (!films[active].src) prepare(active)
  const video = films[active]
  video.play().catch(error => {
    if (video === films[active] && moving() && error.name !== 'AbortError') fallback()
  })
  frameId = requestAnimationFrame(sample)
}

films.forEach((video,index) => {
  video.muted = true
  video.addEventListener('error',fallback)
  video.addEventListener('ended',() => {
    if (index !== active) return
    active = 1-active
    lastFrame = -1
    sync()
  })
})
function traceHome() {
  if (moving() && !failed) signal = performance.now()
}
home.addEventListener('pointerenter',traceHome)
home.addEventListener('focus',traceHome)
pause.addEventListener('click',() => {
  paused = !paused
  try { localStorage.setItem('motion',paused?'paused':'running') } catch {}
  sync()
})
reduced.addEventListener('change', sync)
document.addEventListener('visibilitychange', sync)
function resetPassage() {
  if (!crossing) return
  clearTimeout(crossing.timer)
  crossing.clean?.()
  crossing = null
  root.classList.remove('departing')
}
window.addEventListener('pageshow', event => {
  if (!event.persisted) return
  resetPassage()
  try { paused = localStorage.getItem('motion') === 'paused' || navigator.connection?.saveData === true } catch {}
  sync()
})
home.addEventListener('click', event => {
  if (event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return
  if (crossing) { event.preventDefault(); return }
  const source = films.find(v => v.classList.contains('playing')) || still
  try {
    sessionStorage.removeItem('adhammer.portal')
    sessionStorage.setItem('adhammer.arrival','seen')
  } catch { return }
  if (!moving() || !passage || failed || (source===still && !still.naturalWidth)) return
  event.preventDefault()
  const trip = crossing = {}
  const go = () => {
    if (crossing!==trip || trip.sent) return
    trip.sent = true
    clearTimeout(trip.timer)
    location.assign(home.href)
    trip.timer = setTimeout(resetPassage, 4000)
  }
  trip.timer = setTimeout(go,2100)
  root.classList.add('departing')
  try {
    trip.clean = passage({source,scene,eye:()=>eye,go})
  } catch {
    go()
  }
})
import('/portal.js').then(module => { passage = module.passage }).catch(() => {})
layout()
const resize = new ResizeObserver(layout)
for (const element of [canvas, scene, home, document.querySelector('h1')]) resize.observe(element)
sync()
import('/sound.js').then(module => { audio = module }).catch(() => {
  document.querySelector('#sound').hidden = true
})
