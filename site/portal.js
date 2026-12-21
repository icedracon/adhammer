import {vapour} from './arrival.js'
import {portalSound} from './sound.js'

const ease = (from, to, value) => {
  const t = Math.max(0, Math.min(1, (value-from)/(to-from)))
  return t*t*(3-2*t)
}

// Read only the dragon's luminance. Each speck starts on a strand of the current pose.
function strands(source, box, x, y) {
  const sample = document.createElement('canvas')
  sample.width = 256
  sample.height = 144
  const c = sample.getContext('2d')
  c.drawImage(source,0,0,256,144)
  const pixels = c.getImageData(0,0,256,144).data
  const dots = []
  for (let i = 0; i < pixels.length; i += 4) {
    if (pixels[i+1] < 30 || Math.random() > .19) continue
    const dx = box.left - x + (i/4%256)*box.width/256
    const dy = box.top - y + Math.floor(i/1024)*box.height/144
    dots.push([Math.atan2(dy,dx),Math.hypot(dx,dy),pixels[i+1]/255,Math.random()])
  }
  return dots
}

export function passage({source,scene,eye,go}) {
  const film = source.parentElement
  const box = scene.getBoundingClientRect()
  const x = innerWidth/2, y = box.top + box.height*.514
  const scale = box.width/1100, r = 126*scale
  const far = Math.hypot(x, Math.max(y,innerHeight-y))
  const dots = strands(source,film.getBoundingClientRect(),x,y)
  const overlay = document.createElement('canvas')
  overlay.id = 'passage'
  overlay.setAttribute('aria-hidden','true')
  const ratio = Math.min(devicePixelRatio, 1.5, 1720/Math.max(innerWidth,innerHeight))
  const w = overlay.width = Math.round(innerWidth*ratio)
  const h = overlay.height = Math.round(innerHeight*ratio)
  const ctx = overlay.getContext('2d')
  document.body.append(overlay)
  const mist = vapour()
  const shade = scene.querySelector('.shadow')
  const gate = scene.querySelector('.gate')
  const rim = scene.querySelector('.rim')
  const spark = ctx.createRadialGradient(0,0,0,0,0,1)
  spark.addColorStop(0,'#f6ffff')
  spark.addColorStop(.06,'#9cefff')
  spark.addColorStop(.28,'#428dff91')
  spark.addColorStop(1,'#094fd900')
  let raf, start, quiet = false
  function draw(now) {
    if (!start) start=now
    const t = (now-start)/1000
    if (!quiet && t>=1.32) {
      quiet=true
      portalSound('covered')
    }
    const dive = ease(.04,.92,t)
    const intake = ease(.15,.65,t)*(1-ease(.69,1.19,t))
    const rush = ease(.68,1.48,t)
    const gateScale = 1 + (far/r)*rush*rush
    const [ex,ey] = eye()
    const depth = 1-.985*dive
    const arc = Math.sin(dive*Math.PI)
    // Keep the eye on a curved dive, with the footage running through the turn.
    const dx = (ex-550)*scale, dy = (ey-257)*scale
    const heading = (-.42*arc+.52*dive)
    const tx = dx*(1-dive)-arc*r*.24, ty = dy*(1-dive)+arc*r*.24
    film.style.transformOrigin = (ex+65)/9.6+'% '+(ey+10)/5.4+'%'
    film.style.transform = 'translate('+(tx-dx)+'px,'+(ty-dy)+'px) rotate('+heading+'rad) scale('+depth+')'
    film.style.opacity = 1-ease(.72,.93,t)
    shade.style.opacity = 1-ease(0,.28,t)
    const zoom = 'scale('+gateScale+')'
    gate.style.transform = rim.style.transform = zoom
    ctx.clearRect(0,0,w,h)
    ctx.save()
    ctx.scale(ratio,ratio)
    ctx.translate(x,y)
    ctx.globalCompositeOperation = 'lighter'
    ctx.strokeStyle = '#bceeff'
    ctx.lineCap = 'round'
    const radius = r*gateScale
    for (const [angle,d,brightness,jitter] of dots) {
      const p = ease(.08+jitter*.31,.76+jitter*.28,t)
      if (p===0 || p===1) continue
      const a = angle - p*(1.55+jitter*.96)
      const distance = d*(1-p)
      const tail = 1+13*p*(1-p)
      ctx.globalAlpha = (.3+brightness*.65)*Math.sin(Math.PI*p)*Math.min(1,.3+scale)
      ctx.lineWidth = (.55+brightness*1.55)*Math.min(1,.42+scale)
      ctx.beginPath()
      ctx.moveTo(Math.cos(a)*distance,Math.sin(a)*distance)
      ctx.lineTo(Math.cos(a+.036)*(distance+tail),Math.sin(a+.036)*(distance+tail))
      ctx.stroke()
    }
    const flare = ease(.42,.82,t)*(1-ease(.86,1.2,t))
    for (let i=1; i<6; i++) {
      const z = (i/6+t*.78)%1
      ctx.globalAlpha = Math.sin(Math.PI*z)*flare*.45
      ctx.lineWidth = .6+z
      ctx.beginPath()
      ctx.arc(0,0,radius*z*z,-t*5+i,-t*5+i+5.1)
      ctx.stroke()
    }
    for (let i=0; i<5; i++) {
      const a = i*Math.PI*.4 - 3*t
      ctx.globalAlpha = intake*(1-i*.13)
      ctx.lineWidth = Math.max(.7,scale*2.3)
      ctx.beginPath()
      ctx.arc(0,0,radius*(1-.044*i),a,a+.92)
      ctx.stroke()
    }
    ctx.scale(radius*(.3+intake),radius*(.3+intake))
    ctx.globalAlpha = intake*.78
    ctx.fillStyle = spark
    ctx.fillRect(-1,-1,2,2)
    ctx.restore()
    if (t>.76) {
      const cover = Math.min(1,(t-.76)/.73)
      mist(ctx,w,h,w/2,y*ratio,cover,false)
      if (cover<.49) {
        ctx.save()
        ctx.translate(w/2,y*ratio)
        const size = radius * ratio * 1.1
        ctx.scale(size,size)
        ctx.globalCompositeOperation = 'lighter'
        ctx.globalAlpha = flare*(1-ease(.19,.49,cover))
        ctx.fillStyle = spark
        ctx.fillRect(-1,-1,2,2)
        ctx.restore()
      }
      if (cover===1) {
        // Carry a small copy of just the opaque fog across the document load.
        const thumb = document.createElement('canvas')
        thumb.width = 320
        thumb.height = Math.round(320*h/w)
        thumb.getContext('2d').drawImage(overlay,0,0,thumb.width,thumb.height)
        sessionStorage.setItem('adhammer.portal',JSON.stringify({
          at: Date.now(), y: y/innerHeight, fog: thumb.toDataURL('image/jpeg',.83)
        }))
        raf = requestAnimationFrame(go)
        return
      }
    }
    raf = requestAnimationFrame(tick)
  }
  function tick(now) {
    try { draw(now) } catch { go() }
  }
  portalSound('dive')
  raf = requestAnimationFrame(tick)
  return () => {
    cancelAnimationFrame(raf)
    portalSound('')
    overlay.remove()
    for (const item of [gate,rim,film,shade]) {
      item.style.opacity = ''
      if (item!==shade) item.style.transform = ''
    }
    film.style.transformOrigin = ''
  }
}
