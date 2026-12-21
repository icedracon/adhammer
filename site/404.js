import { passage, prepareMist } from '/portal.js'

const root = document.documentElement
const scene = document.querySelector('.scene')
const orbit = document.querySelector('.orbit')
const paths = document.querySelector('#paths')
const home = document.querySelector('.home')
const pause = document.querySelector('#pause')
const reduced = matchMedia('(prefers-reduced-motion: reduce)')
const canvas = document.querySelector('canvas')
const ctx = canvas.getContext('2d')
const tau = Math.PI * 2
let paused = navigator.connection?.saveData === true, signal = -Infinity
let frameId, last = 0, time = 0, crossing = false
let width, height, scale, left, top, route, destination, baseRadius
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
  if (reduced.matches) return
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
  orbit.style.transform = 'rotate('+t*360/370+'deg)'
  glint(550,257,62+16*Math.sin(t*tau/74),.78)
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

function sample(now) {
  if (!moving() || crossing) return
  if (last) time = (time + Math.min(100, now-last)*.024)%370
  last = now
  paint(time)
  frameId = requestAnimationFrame(sample)
}

function sync() {
  cancelAnimationFrame(frameId)
  last = 0
  root.classList.toggle('paused',paused || reduced.matches)
  window.dispatchEvent(new Event('ad:motion'))
  pause.hidden = reduced.matches
  pause.title = paused ? 'Resume motion' : 'Pause motion'
  pause.setAttribute('aria-label',pause.title)
  if (reduced.matches) {
    ctx.clearRect(0,0,width,height)
    paths.style.opacity = ''
  } else if (moving()) frameId = requestAnimationFrame(sample)
}

const controls = new AbortController()
function listen(target,type,fn) {
  target.addEventListener(type,fn,{signal:controls.signal})
}
function traceHome() {
  if (moving()) signal = performance.now()
}
listen(home,'pointerenter',traceHome)
listen(home,'focus',traceHome)
listen(pause,'click',() => {
  paused = !paused
  try { localStorage.setItem('motion',paused?'paused':'running') } catch {}
  sync()
})
listen(reduced,'change',sync)
listen(document,'visibilitychange',sync)
listen(window,'pageshow',event => { if (event.persisted) sync() })
listen(window,'popstate',() => {
  if (location.pathname==='/') location.reload()
})
listen(home,'click',event => {
  if (event.defaultPrevented || event.button || event.ctrlKey || event.metaKey || event.altKey || event.shiftKey) return
  try { sessionStorage.setItem('adhammer.arrival','seen') } catch {}
  if (!moving() || !Element.prototype.animate) return
  event.preventDefault()
  if (crossing) return
  crossing = true
  cancelAnimationFrame(frameId)
  root.classList.add('departing')
  passage(scene, () => {
    controls.abort()
    resize.disconnect()
    canvas.width = canvas.height = 1
  }).catch(() => location.replace('/'))
})
layout()
const resize = new ResizeObserver(layout)
for (const element of [canvas, scene, home, document.querySelector('h1')]) resize.observe(element)
sync()
if (moving()) {
  if (window.requestIdleCallback) requestIdleCallback(prepareMist,{timeout:1200})
  else setTimeout(prepareMist,250)
}
