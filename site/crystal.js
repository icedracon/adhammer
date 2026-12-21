import {story} from './sound.js'
import {slot,drawRoutes} from './ward.js'

const shape=`<svg class="prism" viewBox="0 0 520 352" preserveAspectRatio="none" aria-hidden="true">
<defs>
 <linearGradient id="mantle" x2=".3" y2="1"><stop stop-color="#163b5b" stop-opacity=".98"/><stop offset=".48" stop-color="#061529" stop-opacity=".99"/><stop offset="1" stop-color="#091b32" stop-opacity=".97"/></linearGradient>
 <linearGradient id="prismatic" x2=".93" y2=".4"><stop stop-color="#83c8fa"/><stop offset=".27" stop-color="#274468"/><stop offset=".56" stop-color="#deffff"/><stop offset=".84" stop-color="#3e82af"/><stop offset="1" stop-color="#87defd"/></linearGradient>
 <linearGradient id="ice-blue" x2="0" y2="1"><stop stop-color="#a3e7ff" stop-opacity=".58"/><stop offset=".6" stop-color="#4892e7" stop-opacity=".04"/><stop offset="1" stop-color="#78bcfe" stop-opacity=".44"/></linearGradient>
 <g id="ridges">
 <path fill="url(#ice-blue)" d="M2 138L55 38 260 2 90 47 30 131 23 247 2 138M23 247L88 311 260 350 101 328Z"/>
 <path d="M2 138L30 131 55 38 90 47 30 131 23 247 45 221 88 311 101 328 113 304 260 350M55 38L155 30 260 2M30 131L45 221 18 189M23 247L88 311 113 304"/>
 <path opacity=".32" d="M54 68L190 27 84 36 20 167 71 58M74 305L26 229 92 320 210 335"/>
 </g>
</defs>
<path d="M2 138L55 38 260 2 465 38 518 138 497 247 419 328 260 350 101 328 23 247Z" fill="url(#mantle)" stroke="url(#prismatic)" stroke-width="1.6"/>
<g fill="none" stroke="url(#prismatic)" stroke-opacity=".53" stroke-width=".98"><use href="#ridges"/><use href="#ridges" transform="translate(520 0) scale(-1 1)"/>
<path d="M30 131L90 47 260 8 430 47 490 131 475 221 432 311 260 343 88 311 45 221Z" stroke-opacity=".22"/>
<path class="shimmer" d="M260 2L465 38 518 138 497 247 419 328 260 350 101 328 23 247 2 138 55 38Z" pathLength="1" stroke="#e5ffff" stroke-width="2.4" stroke-opacity=".95"/></g>
</svg>`
const gem=`<svg viewBox="0 0 30 36" width="24" height="30" fill="#102d47" stroke="currentColor" stroke-width="1.25" aria-hidden="true"><path d="M15 1 28 13 23 26 15 35 7 26 2 13Z"/><path fill="#8cc9eb" d="M15 1 9 16 15 35 21 16Z"/><path fill="#4878a2" d="M2 13 9 16 7 26ZM28 13 21 16 23 26Z"/><path fill="none" d="M2 13 15 18 28 13M15 1V35"/></svg>`
const notes={
 Alice:['Alice belongs to Helpdesk, which could add people to IT-Ops.','Helpdesk lost that permission. Alice’s route is closed.'],
 Helpdesk:['Helpdesk could change who belonged to IT-Ops.','Helpdesk can no longer add people to IT-Ops.'],
 'IT-Ops':['IT-Ops belongs to Domain Admins.','IT-Ops still belongs to Domain Admins.'],
 Controllers:['The file server had a path through DC01 to the controllers.','The rescan no longer shows the path through DC01.'],
 DC01:['The file server had a path to DC01 through delegation.','The rescan no longer shows this delegation path.']
}
const userIcon='<circle cx="12" cy="7" r="4"/><path d="M4 21a8 7 0 0 1 16 0"/>'
const icons={
 Alice:userIcon,Helpdesk:userIcon+'<path d="M18 3q7 4 0 8M20 14Q23 15 23 20"/>',
 'IT-Ops':'<path d="M2 7 12 2 22 7 12 12Z M2 12 12 17 22 12M2 17 12 22 22 17"/>',
 'Domain Admins':'<path d="m2 6 5 4 5-7 5 7 5-4-3 11H5zM6 21h12"/>',
 Controllers:'<circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/><path d="M12 8V12H5V16M12 12H19V16"/>'
}
function badge(name){
 const content=icons[name]||'<rect x="3" y="3" width="18" height="8" rx="2"/><rect x="3" y="13" width="18" height="8" rx="2"/><path d="M6 7H9M6 17H9"/>'
 return '<svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round" stroke-width="1.65">'+content+'</svg>'
}
const motion=matchMedia('(prefers-reduced-motion:reduce)')
const still=()=>motion.matches||document.documentElement.classList.contains('paused')
function button(label,className){
 const el=document.createElement('button')
 el.className=className;el.type='button';el.setAttribute('aria-label',label)
 el.setAttribute('aria-controls','path-crystal')
 return el
}
function origin(element){
 const r=element.getBoundingClientRect()
 return {x:r.x+r.width/2,y:r.y+Math.min(r.height/2,22)}
}
export function mountCrystal(paths,choose){
 const hero=document.getElementById('hero'),map=document.getElementById('map21')
 const fix=document.getElementById('fix'),routes=document.getElementById('routes')
 const intro=hero.querySelector('.intro')
 const summary=hero.querySelector('.case-control')
 const titles=[...new Set(paths.flatMap(p=>p.chain))]
 const triggers=document.createElement('div')
 triggers.id='node-controls';triggers.setAttribute('role','group');triggers.setAttribute('aria-label','Inspect a sample path')
 const thread=document.createElementNS('http://www.w3.org/2000/svg','svg')
 thread.id='refraction'
 thread.setAttribute('aria-hidden','true')
 thread.innerHTML='<path class="refract-haze"/><path class="refract-line"/><path class="refract-spark" pathLength="1"/>'
 hero.append(thread)
 const frozen=document.createElement('canvas')
 frozen.id='inspect-graph';frozen.setAttribute('aria-hidden','true')
 const prompt=button('Inspect the sample paths','crystal-open')
 prompt.innerHTML=gem+'<span>Inspect</span>'
 summary.before(prompt)
 const beacon=button('Open the dragon’s crystal','heart-hit')
 const panel=document.createElement('section')
 panel.id='path-crystal';panel.setAttribute('aria-label','Sample path story');panel.hidden=true
 panel.innerHTML=shape+`
 <div class="crystal-gem">${gem}</div>
 <button class="crystal-close" type="button" aria-label="Close path story"><svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M5 5L19 19M5 19L19 5"/></svg></button>
 <div class="crystal-body">
  <div class="crystal-label">Sample path</div>
  <h3></h3>
  <ol class="sequence"></ol>
  <div class="story-note" aria-live="polite" aria-atomic="true"><strong></strong><p></p></div>
  <div class="crystal-footer">
   <div class="story-toggle" role="group" aria-label="Path history"><button type="button">Before</button><button type="button">Rescan</button></div>
   <button class="story-next" type="button" aria-label="Next related path"><span></span><svg aria-hidden="true" width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M1 10H18M11 3L18 10 11 17"/></svg></button>
  </div>
 </div>`
 hero.append(frozen,triggers,beacon)
 intro.after(panel)
 const closeButton=panel.querySelector('.crystal-close'),sequence=panel.querySelector('ol')
 const next=panel.querySelector('.story-next'),modes=[...panel.querySelectorAll('.story-toggle button')]
 let current=null,timer,auto=false,w=0,h=0,tween,scan=0,travel=0
 const buttons=titles.map((title,i)=>{
  const b=button('Explore '+title,'path-hit')
  b.dataset.node=title
  b.addEventListener('click',()=>open(title,b))
  triggers.append(b)
  return b
 })
 function align(){
  if(current?.area!==hero)return
  const end=panel.offsetLeft+panel.offsetWidth*.993,y=panel.offsetTop+panel.offsetHeight*.398
  thread.setAttribute('viewBox','0 0 '+w+' '+h)
  const lift=w<=670
  thread.dataset.side=lift?'top':'left'
  thread.dataset.pin=lift?[w*.5,panel.offsetTop+panel.offsetHeight*.991].join(','):[end,y].join(',')
 }
 function geometry(){
  w=hero.clientWidth;h=hero.clientHeight
  const compact=w<=670
  const large=hero.hasAttribute('data-inspecting')||hero.hasAttribute('data-arc-mode')
  const y=map.offsetTop
  const x=map.offsetLeft,gap=map.offsetWidth/4
  const prior=buttons.indexOf(document.activeElement)
  buttons.forEach((b,i)=>{
   const [cx,cy]=large?slot(i,w,h,compact):[x+gap*(i+.5),y]
   b.hidden=!large&&i>3
   Object.assign(b.style,{left:cx+'px',top:cy+'px',width:Math.min(large?(compact?w/4:w*.123):gap,136)+'px'})
  })
  if(prior>3&&!large)buttons[3].focus({preventScroll:true})
  if(hero.hasAttribute('data-inspecting')){align();renderMap()}
 }
 function renderMap(){
  const d=Math.min(2,devicePixelRatio||1,2200/w)
  if(frozen.width!==Math.round(w*d))frozen.width=Math.round(w*d)
  if(frozen.height!==Math.round(h*.3*d))frozen.height=Math.round(h*.3*d)
  const c=frozen.getContext('2d')
  c.setTransform(d,0,0,d,0,-h*.64*d)
  c.clearRect(0,h*.64,w,h*.31)
  drawRoutes(c,w,h,87+76*scan,paths,w<=670,0,0,current.index,travel)
 }
 function trace(after){
  cancelAnimationFrame(tween)
  const from=scan,start=performance.now()
  function paint(now){
   if(current?.area!==hero)return
   const progress=still()?1:Math.min(1,(now-start)/780)
   scan=from+(Number(after)-from)*progress
   travel=still()?1:Math.min(1,(now-start)/1470)
   renderMap()
   if(travel<1)tween=requestAnimationFrame(paint)
  }
  paint(start)
 }
 function mode(after){
  const {index,area}=current,p=paths[index]
  const key=p.from==='File server'?p.to:p.from
  if(current.after!==after)story(after?p.stays?'open':'closed':'before')
  current.after=after
  panel.dataset.phase=after?p.stays?'open':'closed':'before'
  thread.classList.toggle('warm',p.stays&&after)
  for(const [i,b] of modes.entries())b.setAttribute('aria-pressed',String(i===Number(after)))
  panel.querySelector('strong').textContent=after?p.stays?'Still open':'Path closed':'Before the fix'
  panel.querySelector('.story-note p').textContent=notes[key][Number(after)]
  if(area===hero)trace(after)
 }
 function stop(){clearTimeout(timer);auto=false}
 function sequenceOf(index){
  const {node,related}=current,p=paths[index]
  current.index=index
  panel.querySelector('h3').textContent=node
  const pos=related.indexOf(index)
  next.hidden=related.length<2;next.querySelector('span').textContent=(pos+1)+' / '+related.length
  next.setAttribute('aria-label','Next related path, showing '+(pos+1)+' of '+related.length)
  sequence.replaceChildren()
  sequence.setAttribute('aria-label',p.chain.join(' to '))
  p.chain.forEach((name,i)=>{
   const li=document.createElement('li')
   li.classList.toggle('chosen',node===name)
   li.style.setProperty('--i',i)
   li.innerHTML='<i>'+badge(name)+'</i><span></span>'
   li.querySelector('span').textContent=name
   if(i<p.chain.length-1){
    const edge=document.createElement('b')
    edge.className=name==='Helpdesk'||name==='File server'?'breakable':name==='IT-Ops'?'remains':''
    edge.setAttribute('aria-hidden','true');li.append(edge)
   }
   sequence.append(li)
  })
  stop()
  current.after=undefined
  mode(still())
  if(!still()){
   auto=true
   timer=setTimeout(()=>{auto=false;mode(true)},2700)
  }
 }
 function close(focus=false){
  if(!current)return
  stop()
  panel.getAnimations().forEach(a=>a.cancel())
  const {trigger,area}=current
  current=null
  cancelAnimationFrame(tween)
  area.removeAttribute('data-inspecting')
  panel.hidden=true
  intro.inert=false
  prompt.setAttribute('aria-label','Inspect the sample paths')
  for(const b of buttons)b.removeAttribute('aria-pressed')
  for(const el of [trigger,beacon,prompt])el.setAttribute('aria-expanded','false')
  story('stop')
  window.dispatchEvent(new Event('ad:look-end'))
  geometry()
  if(focus){
   const back=trigger.isConnected&&trigger.getClientRects().length?trigger:area===fix?routes.querySelector('.pick'):prompt
   back.focus({preventScroll:true})
  }
 }
 function animateFrom(x,y){
  if(still())return
  window.dispatchEvent(new CustomEvent('ad:look',{detail:{x,y}}))
  const b=panel.getBoundingClientRect()
  const dx=x-b.x-b.width/2,dy=y-b.y-b.height/2
  panel.getAnimations().forEach(a=>a.cancel())
  const middle='translate('+dx*.32+'px,'+(dy*.41-36)+'px)'
  panel.animate([
   {opacity:.02,transform:'translate('+dx+'px,'+dy+'px) scale(.035,.09)'},
   {opacity:.76,transform:middle+' scale(.24,.57)',offset:.36},
   {opacity:1,transform:'scale(1.014,1.012)',offset:.79},
   {opacity:1,transform:'scale(1)'}
  ],{duration:625,easing:'cubic-bezier(.22,.67,.22,1)'})
 }
 function open(node,trigger,area=hero,path,mark){
  const target=origin(mark||trigger.querySelector('.dot')||trigger)
  const prior=current?.area===area
  if(current&&!prior)close()
  const related=paths.map((p,i)=>p.chain.includes(node)?i:-1).filter(i=>i>=0)
  const index=path??related.find(i=>paths[i].from===node)??related.find(i=>paths[i].stays)??related[0]
  if(current)current.trigger.setAttribute('aria-expanded','false')
  current={area,node,index,trigger,related}
  area.setAttribute('data-inspecting','')
  intro.inert=area===hero
  if(!prior){if(area===hero)intro.after(panel);else routes.after(panel)}
  panel.hidden=false
  if(area===hero)for(const b of buttons)b.setAttribute('aria-pressed',String(b.dataset.node===node))
  trigger.setAttribute('aria-expanded','true')
  if(area===hero)prompt.setAttribute('aria-label','Close path story and show introduction')
  sequenceOf(index)
  geometry()
  if(area===fix){
   const bottom=panel.getBoundingClientRect().bottom
   if(bottom>innerHeight-24)scrollBy({top:bottom-innerHeight+24,behavior:still()?'instant':'smooth'})
  }
  if(!prior)animateFrom(target.x,target.y)
  else if(!still()){
   window.dispatchEvent(new CustomEvent('ad:look',{detail:target}))
   panel.querySelector('.crystal-gem').animate([{transform:'scale(.65)'},{transform:'scale(1.22)'},{transform:'scale(1)'}],{duration:430})
  }
  if(trigger.matches(':focus-visible'))closeButton.focus({preventScroll:true})

 }
 function inspectNode(){open('Domain Admins',beacon)}
 prompt.onclick=()=>current?.area===hero?close(true):open('Alice',prompt)
 beacon.onclick=inspectNode
 closeButton.onclick=()=>close(true)
 modes.forEach((button,i)=>button.onclick=()=>{stop();mode(!!i)})
 next.onclick=()=>{
  const {related,index,area,trigger}=current
  const n=related[(related.indexOf(index)+1)%related.length]
  if(area===fix)choose(n)
  sequenceOf(n)
  if(!still())window.dispatchEvent(new CustomEvent('ad:look',{detail:origin(area===fix?routes.querySelectorAll('.pick .dot')[n]:buttons[titles.indexOf(paths[n].from)])}))
 }
 document.addEventListener('keydown',e=>{if(current&&e.key==='Escape'){e.preventDefault();close(true)}})
 document.addEventListener('click',e=>{
  if(!current||panel.contains(e.target)||e.target.closest('#node-controls,.crystal-open,.heart-hit,#routes,#pause,#sound'))return
  close()
 },true)
 addEventListener('ad:motion',()=>{
  if(still()&&current){
   panel.getAnimations().forEach(a=>a.cancel())
   if(auto){stop();mode(true)}
  }
 })
 addEventListener('hashchange',()=>close())
 new MutationObserver(geometry).observe(hero,{attributeFilter:['data-arc-mode']})
 new ResizeObserver(geometry).observe(hero)
 new IntersectionObserver(entries=>{
  for(const entry of entries)if(entry.target===current?.area&&!entry.isIntersecting)close()
 }).observe(hero)
 new IntersectionObserver(([entry])=>{if(current?.area===fix&&!entry.isIntersecting)close()}).observe(fix)
 new MutationObserver(()=>{if(document.documentElement.classList.contains('entering'))close()}).observe(document.documentElement,{attributeFilter:['class']})
 geometry()
 return (index,trigger,node,mark)=>open(node||paths[index].from,trigger,fix,index,mark)
}
