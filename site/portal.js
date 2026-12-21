import {makeCloud} from './arrival.js'
import {portalSound} from './sound.js'

const root = document.documentElement
let layers

// Paint the site's ice fog once. Its motion stays on separate layers during layout and video decoding.
export function prepareMist() {
  if (layers) return
  const field = makeCloud()
  const noise = (x,y) => field[((y&511)<<9)+(x&511)]
  layers = [0,1,2].map(layer => {
    const sheet = document.createElement('canvas')
    const size = sheet.width = sheet.height = layer ? 512 : 768
    const ctx = sheet.getContext('2d')
    const pixels = ctx.createImageData(size,size)
    const data = pixels.data
    let offset = 0
    for (let y=0; y<size; y++) {
      for (let x=0; x<size; x++) {
        const dx = x/size-.5, dy = y/size-.5
        const u = dx*650+137*layer, v = dy*650+246
        const flow = noise(u*.61,v*.61)
        const fold = noise(u+52*flow,v-69*flow)
        const wisp = noise(u*1.6-48*fold,v*1.6+57*fold)
        const light = Math.max(0,Math.min(1,.49+flow*.45+fold*.48+wisp*.45))
        const ridge = light*light
        const edge = (.47-Math.hypot(dx,dy)+.042*fold)*13
        data[offset++] = 11+147*ridge
        data[offset++] = 24+162*ridge+17*light
        data[offset++] = 43+160*ridge+28*light
        data[offset++] = 255*Math.min(1,Math.max(0,edge))*(layer ? light**1.5 : 1)
      }
    }
    ctx.putImageData(pixels,0,0)
    return sheet
  })
}

function cloudCover(gate,x,y,radius) {
  prepareMist()
  const edge = Math.hypot(innerWidth/2,Math.max(y,innerHeight-y))
  const size = Math.min(720,Math.max(400,Math.round(edge)))
  const veil = document.createElement('div')
  veil.id = 'passage'
  veil.setAttribute('aria-hidden','true')
  veil.style.cssText = 'position:fixed;inset:0;overflow:hidden;pointer-events:none;z-index:1000;contain:strict;isolation:isolate'
  const clouds = document.createElement('div')
  clouds.style.cssText = 'position:absolute;will-change:transform,opacity;width:'+size+'px;height:'+size+'px;left:'+(x-size/2)+'px;top:'+(y-size/2)+'px'
  const current = document.createElement('div')
  current.style.cssText = 'position:absolute;inset:0;will-change:transform;transform-origin:'+x+'px '+y+'px'
  current.append(clouds)
  veil.append(current)
  root.append(veil)
  const planes = layers.map((sheet,i) => {
    const plane = document.createElement('div')
    plane.style.cssText = 'position:absolute;inset:0'
    sheet.style.cssText = 'width:100%;height:100%;display:block;will-change:transform'
    plane.append(sheet)
    clouds.append(plane)
    const direction = i===1 ? -1 : 1
    sheet.animate([
      {transform:'rotate('+(i*91)+'deg) scale(1)'},
      {transform:'rotate('+(i*91+direction*360)+'deg) scale(1)'}
    ],{duration:[34000,14600,23200][i],iterations:Infinity})
    return plane
  })
  // Keep travelling through the mist while the new scene is laid out.
  current.animate([
    {transform:'scale(1)'},
    {transform:'scale(1.32)',offset:.26},
    {transform:'scale(1.72)'}
  ],{delay:710,duration:3400,easing:'cubic-bezier(.16,.7,.38,1)',fill:'forwards'})
  // The cloud's opaque radius and the zero travel together until they leave the viewport.
  const start = 2.1*radius/size
  const end = 2.95*edge/size
  const timing = {duration:1060,easing:'cubic-bezier(.44,0,.65,1)',fill:'forwards'}
  const growth = [[0,1],[.19,1.04],[.4,1.44],[.72,end*.55/start],[1,end/start]]
  gate.animate(growth.map(([offset,k],i)=>({
    offset,transform:'scale('+Math.min(k,1.85)+')',opacity:i<3?1:0
  })),timing)
  const halo = document.createElement('div')
  halo.style.cssText = 'position:absolute;border-radius:50%;inset:2.4%;border:2px solid #eeffff;box-shadow:0 0 26px #61ceff,inset 0 0 45px #72dcff'
  clouds.append(halo)
  halo.animate([{opacity:0},{opacity:1,offset:.46},{opacity:.9,offset:.8},{opacity:0}],timing)
  const covered = clouds.animate(growth.map(([offset,k],i)=>({
    offset,transform:'scale('+(i===0 ? .001 : start*k)+')',opacity:[0,.62,1,1,1][i]
  })),timing).finished
  async function reveal() {
    const dragon = document.querySelector('#companion')
    if (dragon && root.classList.contains('has-life')) {
      dragon.animate([
        {transform:'translate(-9%, -3%) scale(.51)',opacity:.24},
        {transform:'translate(0,0) scale(1)',opacity:1}
      ],{duration:1170,easing:'cubic-bezier(.18,.7,.24,1)'})
    }
    await Promise.all(planes.map((plane,i) => plane.animate([
      {transform:'translate(0,0) scale(1)',opacity:1},
      {transform:['scale(1.38)','translate(-28%,14%) scale(1.28)','translate(28%,-12%) scale(1.4)'][i],opacity:0}
    ],{duration:[690,1110,1230][i],easing:'cubic-bezier(.35,0,.4,1)',fill:'forwards'}).finished))
    veil.dispatchEvent(new Event('clear'))
    veil.remove()
  }
  return {covered,reveal}
}

async function prepareHome() {
  const response = await fetch('/',{mode:'same-origin',redirect:'error'})
  if (!response.ok) throw Error('Home unavailable')
  const html = await response.text()
  // Make relative media resolve at the site root even for deeply nested missing URLs.
  const page = new DOMParser().parseFromString(html.replace('<head>','<head><base href="/">'),'text/html')
  if (!page.querySelector('#hero') || !page.querySelector('#audit-data') ||
      !page.querySelector('script[type="module"][src="atlas.js"]')) throw Error('Unexpected home document')
  const listen = document.createElement('video')
  listen.muted=true
  listen.playsInline=true
  listen.preload='auto'
  listen.src='/media/listen.mp4'
  const css = []
  for (const link of page.head.querySelectorAll('link[rel="stylesheet"]')) {
    const href = new URL(link.getAttribute('href'),location.origin)
    if (href.origin!==location.origin || href.pathname==='/sound.css') continue
    const sheet = document.createElement('link')
    sheet.rel = 'stylesheet'
    sheet.media = 'not all'
    sheet.href = href
    css.push(new Promise((resolve,reject) => {
      sheet.onload = () => resolve(sheet)
      sheet.onerror = reject
    }))
    document.head.append(sheet)
  }
  const entry = document.createElement('link')
  entry.rel = 'modulepreload'
  entry.href = '/atlas.js'
  document.head.append(entry)
  return {page,listen,styles:await Promise.all(css)}
}

const nextPaint = () => new Promise(resolve => requestAnimationFrame(() => setTimeout(resolve,0)))

async function mountHome({page,listen,styles},dispose) {
  const missing = location.pathname
  history.pushState(null,'','/')
  // Only this hand-off is a same-document hop. Let Back restore the original HTTP 404.
  window.addEventListener('popstate',() => {
    if (location.pathname===missing) location.reload()
  })
  dispose()
  root.classList.remove('departing')
  root.classList.add('returning','in-mist')
  document.head.querySelector('link[href="/404.css"]').remove()
  document.head.querySelector('meta[name="robots"]').remove()
  for (const meta of page.head.querySelectorAll('meta[name="viewport"],meta[name="theme-color"]')) {
    document.head.querySelector('meta[name="'+meta.name+'"]').content = meta.content
  }
  document.title = page.title
  for (const node of page.head.querySelectorAll('meta[name="description"],meta[name="google-site-verification"],meta[property],meta[name^="twitter:"],link[rel="canonical"],style,script[type="application/ld+json"]')) {
    document.head.append(document.importNode(node,true))
  }
  for (const sheet of styles) sheet.media='all'
  const body = page.body
  // Keep the live AudioContext, its gesture handlers, and the original mute control.
  body.querySelector('#sound').replaceWith(document.querySelector('#sound'))
  listen.id = 'portal-film'
  listen.hidden = true
  document.body.replaceChildren(...body.childNodes,listen)
  await nextPaint()
  window.scrollTo({top:0,behavior:'instant'})
  await import('/atlas.js')
  if (!root.classList.contains('has-life')) {
    await new Promise(resolve => {
      const observer = new MutationObserver(() => { if (root.classList.contains('has-life')) done() })
      const timer = setTimeout(done,1450)
      function done() {
        clearTimeout(timer)
        observer.disconnect()
        resolve()
      }
      observer.observe(root,{attributes:true,attributeFilter:['class']})
    })
  }
}

export async function passage(scene,dispose) {
  const box = scene.getBoundingClientRect()
  const x = innerWidth/2, y = box.top + box.height*.514
  const radius = box.width*126/1100
  const guard = setTimeout(() => location.replace('/'),8500)
  portalSound('dive')
  const pending = prepareHome()
  const {covered,reveal} = cloudCover(scene.querySelector('.gate'),x,y,radius)
  try {
    const [home] = await Promise.all([pending,covered])
    await mountHome(home,dispose)
  } finally {
    clearTimeout(guard)
  }
  root.classList.remove('in-mist')
  await nextPaint()
  portalSound('open')
  await reveal()
  portalSound('')
  layers = null
  const title = document.querySelector('#question')
  if (document.activeElement===document.body && !scrollY) {
    title.tabIndex = -1
    title.focus({preventScroll:true})
  }
}
