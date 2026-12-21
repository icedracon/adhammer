import {mountCrystal} from './crystal.js'
import {entrance} from './arrival.js'
import {cinema} from './atlas-film.js'
const $=s=>document.querySelector(s)
const $$=s=>[...document.querySelectorAll(s)]
const {paths,acts,groups}=JSON.parse($('#audit-data').textContent)
const root=document.documentElement,reduce=matchMedia('(prefers-reduced-motion: reduce)')
const still=()=>reduce.matches||root.classList.contains('paused')
const pause=$('#pause')
function motion(){
 pause.hidden=reduce.matches
 if(still())for(const el of $$('.etch'))el.getAnimations().forEach(a=>a.cancel())
 pause.title=root.classList.contains('paused')?'Resume motion':'Pause motion'
 pause.setAttribute('aria-label',pause.title)
 window.dispatchEvent(new Event('ad:motion'))
}
pause.onclick=()=>{
 root.classList.toggle('paused')
 try{localStorage.setItem('motion',root.classList.contains('paused')?'paused':'running')}catch{}
 motion()
}
reduce.addEventListener('change',motion)
motion()
const player=cinema(still)
entrance(player,still)
const route=$('#routes')
let after=false,selected=0
const inspectPath=mountCrystal(paths,choose)
function draw(){
 const small=matchMedia('(max-width:670px)').matches
 const width=small?350:1140,h=small?345:353
 const x=small?87:186,r=small?258:907
 const y=[32,95,158,243,306]
 const dest=[95,95,95,243,306]
 const last=small?7:11,first=small?5:8
 const ink=(u,v,r)=>'<circle class="ring" cx="'+u+'" cy="'+v+'" r="'+r+'"/><circle class="dot" cx="'+u+'" cy="'+v+'" r="'+r*.47+'"/>'
 const pieces=paths.map((p,i)=>{
  const q=y[i],end=dest[i],id='pathway'+i,offset=small?26:155
  const d='M'+x+' '+q+' C'+(x+offset)+' '+q+' '+(r-offset*1.65)+' '+end+' '+r+' '+end
  const val=p.chain.join(' → ')
  const note=p.chain.slice(1,-1).map((label,j)=>{
   const t=p.chain.length===4?[.26,.61][j]:.47
   const k=1-t,px=x*k*k*k+3*(x+offset)*k*k*t+3*(r-offset*1.65)*k*t*t+r*t*t*t
   const py=q+(end-q)*(3*t*t-2*t*t*t)
   return '<g class="step-marker" transform="translate('+px+','+py+')"><path d="M-5 -5L4 0L-5 5Z"/><text text-anchor="middle" y="-12">'+label+'</text></g>'
  }).join('')
  return '<g class="pick" data-route="'+i+'" tabindex="0" role="button" aria-label="'+val+'"><rect x="0" width="'+(small?168:520)+'" y="'+(q-26)+'" height="52" fill="transparent"/><path class="track" d="'+d+'"/><path class="beam" d="'+d+'" pathLength="1"/><path class="flow" style="--delay:-'+i*.61+'s" pathLength="1" d="'+d+'"/><path class="hit" id="'+id+'" d="'+d+'" stroke="transparent" stroke-width="24" fill="none"/>'+ink(x,q,first)+note+'<text x="3" y="'+(q+5)+'">'+p.from+'</text><text class="tag" x="'+(x+(small?16:50))+'" y="'+(q+(i===2?24:-10))+'"></text></g>'
 })
 route.innerHTML='<svg role="group" aria-label="Five sample paths" viewBox="0 0 '+width+' '+h+'" xmlns="http://www.w3.org/2000/svg">'+pieces.join('')+[0,3,4].map(i=>{
  const yy=dest[i],txt=paths[i].to
  const lines=small&&i===0?'<tspan x="'+(r+13)+'" dy="-8">Domain</tspan><tspan x="'+(r+13)+'" dy="16">Admins</tspan>':txt
  return '<g class="target" role="button" tabindex="0" aria-label="Inspect routes to '+txt+'" data-dest="'+i+'">'+ink(r,yy,last)+'<text x="'+(r+(small?13:32))+'" y="'+(yy+5)+'">'+lines+'</text></g>'
 }).join('')+'</svg>'
 $$('.pick').forEach((g,i)=>{
   activate(g,e=>{
    const mark=e.target.closest('.step-marker')
    choose(i)
    inspectPath(i,g,mark?.querySelector('text').textContent,mark)
   })
 })
 $$('.target').forEach(g=>activate(g,()=>{
   const t=paths[Number(g.dataset.dest)].to
   const n=paths.findIndex(p=>p.to===t&&p.stays)
   const i=n>=0?n:Number(g.dataset.dest)
   choose(i)
   inspectPath(i,g,t)
 }))
 choose(selected)
}
function activate(g,fn){
 g.setAttribute('aria-controls','path-crystal')
 g.onclick=fn
 g.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();fn(e)}}
}
function choose(i){
 selected=i
 $$('.pick').forEach((g,j)=>{
  const gone=after&&!paths[j].stays
  g.classList.toggle('selected',j===i)
  g.classList.toggle('lost',gone)
  g.classList.toggle('stays',after&&!gone)
  g.setAttribute('aria-pressed',String(j===i))
  g.setAttribute('aria-label',paths[j].chain.join(' → ')+(gone?', no longer reported':', reported'))
  g.querySelector('.tag').textContent=after?gone?'Closed':'Still open':''
 })
 $$('.target').forEach(g=>g.classList.toggle('lost',after&&g.dataset.dest!=='0'))
 $('#route-read').textContent=paths[i].chain.join(' → ')+(after&&!paths[i].stays?' · No longer reported':'')
}
draw()
matchMedia('(max-width:670px)').addEventListener('change',draw)
$$('.switch button').forEach(b=>b.onclick=()=>{
 after=b.dataset.scan==='after'
 $$('.switch button').forEach(e=>e.setAttribute('aria-pressed',String(b===e)))
 route.dataset.mode=b.dataset.scan
 $('#route-description').textContent=after?'Only IT-Ops still has a reported path. Alice’s route is closed.':'Select a path to see who’s connected.'
 choose(after?2:0)
})
function art(box,n){
 const el=$(box+' .etch')
 el.style.setProperty('--x',n%3*50+'%')
 el.style.setProperty('--y',[0,45.6,93][Math.floor(n/3)]+'%')
 el.className='etch etch-'+n+' swap'
 el.getAnimations().forEach(a=>a.cancel())
 if(!still())el.animate([{opacity:.1,transform:'translateY(6px) scale(.95)'},{opacity:1,transform:'none'}],{duration:340,easing:'ease-out'})
}
const tech=$$('.tech button'),spokes=$('#spokes')
let active=0
function connect(){
 if(!spokes.clientWidth)return
 const rect=spokes.getBoundingClientRect(),origin=$('.focus-art .etch-box').getBoundingClientRect()
 const a=origin.right-rect.left-2,b=origin.top+origin.height*.5-rect.top
 spokes.innerHTML=tech.map((btn,i)=>{
  const z=btn.getBoundingClientRect(),x=z.left-rect.left,y=z.top-rect.top+.5*z.height
  const d='M'+a+' '+b+' C'+(a+(x-a)*.48)+' '+b+' '+(a+(x-a)*.52)+' '+y+' '+x+' '+y
  return '<path pathLength="1" d="'+d+'" class="'+(i===active?'picked':'')+'"/>'
 }).join('')
}
new ResizeObserver(connect).observe($('.wheel'))
document.fonts.ready.then(connect)
function chooseTech(idx){
 active=idx
 const data=acts[idx]
 tech.forEach((btn,i)=>btn.setAttribute('aria-pressed',String(i===idx)))
 $('#tech-num').textContent='MITRE ATT&CK · '+data.id+(data.remains?'':' · First audit only')
 $('#tech-label').textContent=data.name
 $('#tech-note').textContent=data.note
 $('#tech-link').firstChild.nodeValue=data.refs.length===1?'View related check ':'View '+data.refs.length+' related checks '
 $('#tech-link').href='#checks'
 art('.focus-art',data.art)
 filter(null)
 connect()
}
tech.forEach((btn,i)=>btn.onclick=()=>chooseTech(i))
const checks=$$('.cell')
const index=new Map(checks.map(c=>[c.dataset.id,c]))
const short={
 'P-DcsyncPath':'Who has a path to admin rights?',
 'P-KerberoastAdmin':'A service account with an admin flag',
 'P-KerberoastableUser':'User accounts running services',
 'A-Rc4Kerberos':'Older encryption for service sign-ins',
 'S-Inactive':'An account with an old sign-in date',
 'A-PrivPwdNeverExpires':'A password that never expires',
 'P-SensitiveGroups':'Who belongs to sensitive groups?',
 'S-UnsupportedOs':'An older operating system',
 'A-KrbtgtAge':'An aging key for sign-in tickets',
 'A-ProtectedUsers':'An empty protection group',
 'P-AdminDelegatable':'A missing limit on delegated access',
 'A-MachineAccountQuota':'Who can add computers?',
 'P-AsrepRoast':'A missing sign-in check',
 'P-UnconstrainedDelegation':'A server with broad trust'
}
function inspect(c){
 const {id,row,level}=c.dataset
 const old=$('.cell[aria-current]')
 old?.removeAttribute('aria-current')
 c.setAttribute('aria-current','true')
 $('#level').textContent=groups[row]+' · '+(level||'No finding listed')
 $('#check-name').textContent=short[id]||c.title
 $('#more').href=c.getAttribute('href')
 $('#more').firstChild.nodeValue='View check '
 if(old?.dataset.row!==row)art('.inspect',Number(row))
}
function filter(t){
 $('#filter-line').hidden=!t
 $('#filter-line span').textContent=t?t.name+' · '+t.refs.length+' linked in the first audit':''
 const ids=new Set(t?.refs.map(r=>r.id))
 for(const cell of checks){
  const hit=ids.has(cell.dataset.id)
  cell.classList.toggle('muted',!!t&&!hit)
  cell.classList.toggle('highlight',hit)
 }
 if(t)inspect(index.get(t.refs[0].id))
}
$('#filter-line button').onclick=()=>{filter(null);$('.cell[aria-current]')?.focus({preventScroll:true})}
$('#tech-link').onclick=()=>filter(acts[active])
for(const c of checks){
 c.onclick=e=>{if(e.ctrlKey||e.metaKey||e.shiftKey)return;e.preventDefault();if(c.classList.contains('muted'))filter(null);inspect(c)}
 c.onkeydown=e=>{
   if(e.key===' '){e.preventDefault();c.click();return}
   if(!e.key.startsWith('Arrow'))return
   e.preventDefault()
   const r=c.parentElement.closest('.matrix-row')
   const row=e.key==='ArrowDown'?r.nextElementSibling:e.key==='ArrowUp'?r.previousElementSibling:null
   const next=e.key==='ArrowLeft'?c.previousElementSibling:e.key==='ArrowRight'?c.nextElementSibling:row?.querySelectorAll('.cell')[Math.min([...c.parentElement.children].indexOf(c),row.querySelectorAll('.cell').length-1)]
   if(next){next.focus();next.click()}
 }
}
chooseTech(0)
inspect(index.get('P-DcsyncPath'))
const see=new IntersectionObserver(list=>{
 for(const entry of list){
  const el=entry.target
  el.classList.toggle('inview',entry.isIntersecting)
  if(entry.isIntersecting)el.classList.add('seen')
 }
},{threshold:.16})
$$('.sheet').forEach(el=>see.observe(el))
function deepLink(){
 const tag=location.hash.slice(1)
 if(index.has(tag.replace(/^check-/,''))||/^(cat-[1-8]|faq|findings|trace|result|evidence)$/.test(tag))location.replace('guide.html#'+tag)
}
deepLink()
addEventListener('hashchange',deepLink)
