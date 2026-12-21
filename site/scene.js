import {background,dragon,cameraAt} from './dragon.js'
const $ = id => document.getElementById(id)
const mix = (a,b,f) => a+(b-a)*f
const clamp = n => Math.max(0,Math.min(1,n))
function smooth(a,b,t) {
  let x=clamp((t-a)/(b-a))
  return x*x*(3-2*x)
}
const reduce=matchMedia('(prefers-reduced-motion: reduce)')
const query=new URLSearchParams(location.search), debug=query.has('debug')
const act=query.get('act')
if(!location.hash&&['flight','away','lie','wrap'].includes(act))location.replace(act==='wrap'?'#cat-3':'#fix')
const view=document.documentElement.classList.contains('pose')?Number(query.get('pose')):0
import {finder} from './finder.js'
import {overture} from './overture.js'
import {ember} from './ember.js'
import {proof} from './proof.js'
import {reference} from './reference.js'
import {ambient} from './ambient.js'
const root=document.documentElement, scene=$('scene')
const still=()=>reduce.matches||!!view||root.classList.contains('paused')
const readMotion=()=> {
  try {return localStorage.getItem('motion')==='paused'}catch{return false}
}
function pause(on){
  root.classList.toggle('paused',on)
  const label=on?'Resume motion':'Pause motion'
  $('pause').setAttribute('aria-label',label)
  $('pause').title=label
}
pause(readMotion())
const lower=ambient(scene,()=>still()||navigator.connection?.saveData===true)
const life=background()
$('status').hidden=!debug
const stages=[$('hero'),$('trace'),$('evidence'),$('result')]
const goals=[0,2.5,4,6.2]
const token=key=>parseFloat(getComputedStyle(root).getPropertyValue('--'+key))/1000
const callAt=2.18-token('call'),middleAt=2.18-token('edge')
const arrivalAt=goals[3]-token('line'),traceAt=arrivalAt-token('final')
const masks=new Float32Array(16)
const labels=[...$('tags').children], dots=[...$('nodes').children]
const lights=[...$('lights').children]
const photos=['rest','trace','proof','result']
const hashes=['','#trace','#evidence','#result']
const current=()=>view?0:Math.max(0,hashes.indexOf(location.hash))
let historyFocus=null, breathAt=-10, glanceAt=-10, intakeAt=-10, wakePull=-10
let introPlayed=false, source, movingGlow
let target=current(), t=goals[target], last=performance.now(), active=last, clock=0
let focusNext=false, keepFocus=false, layout, glScene, poster=0
let count=0, fps=0, sample=last, pos=[], angle=0, headX=0, headY=0, lid=0, sleep=0
let pointer=null, watch=null, trail=[], gaze=[0,0], awakeAt=last, hovering=-1, keyboard=false

let raf=0,visible=true,forward=false,initialized=false
const schedule=()=>{if(!raf&&visible&&!document.hidden)raf=requestAnimationFrame(frame)}
function extra(){
  const bottom=document.querySelector('.summary').getBoundingClientRect().bottom+scrollY
  const space=target===3?Math.max(0,Math.ceil(bottom-scene.offsetHeight+16)):0
  scene.style.setProperty('--extra',space+'px')
}
new ResizeObserver(extra).observe(document.querySelector('.summary'))
function input() {
  const now=performance.now()
  if(now-active>=20000) awakeAt=now
  active=now
}
function show(i,focus) {
  stages.forEach((s,j)=>s.inert=i!==j)
  $('back').inert=i===0||i===3
  scene.dataset.stage=i
  $('sample-note').inert=i===1||i===3
  $('breathe').hidden=!!i||(!glScene&&!lower.ready)||still()
  extra()
  if(!focus)return
  if(keyboard&&!keepFocus&&scrollY<2&&(!document.activeElement||document.activeElement===document.body||scene.contains(document.activeElement)))
    [$('follow'),$('inspect'),$('next'),$('see-fix')][i].focus({preventScroll:true})
  $('announce').textContent=['Who can reach Domain Admins?','Alice belongs to Helpdesk. '+$('action').textContent,$('why').textContent+' '+$('inference').textContent,$('result').querySelector('.step').textContent+'. '+$('answer').textContent][i]
}
function seek(i,historyMode=true) {
  input()
  if(view||i<0||i>3||historyMode&&historyFocus!==null)return
  if(!raf)last=performance.now()
  const previous=target
  keepFocus=false
  if(i===previous&&historyMode)return
  if(historyMode&&i<previous&&history.state?.from===i){
    historyFocus=i
    history.back()
    // Stop the transition now. The native popstate will restore focus.
    historyMode=false
  }
  intakeAt=i===2&&previous===1&&historyMode&&glScene&&t>=callAt&&!still()?clock:-10
  wakePull=-10
  target=i
  breathAt=-10
  $('breathe').hidden=true
  forward=historyMode&&i>previous&&!still()
  scene.classList.remove('start','call','read','arrival','tracing')
  if(i!==3){
    $('path').open=false
    scene.classList.remove('reading')
    glanceAt=-10
  }
  if(historyMode)history.pushState({from:previous},'',location.pathname+location.search+hashes[i])
  focusNext=historyMode
  if(!forward){
    t=goals[i]
    lastPath=''
    show(i,focusNext)
    focusNext=false
    if(historyMode)scrollTo(0,0)
  }else{
    stages.forEach(s=>s.inert=true)
  }
  schedule()
}
function restore(){
  const i=current()
  const focus=historyFocus===i
  historyFocus=null
  if(!hashes.includes(location.hash)&&location.hash!=='#scene'){return}
  if(i!==target)seek(i,false)
  if(focus)requestAnimationFrame(()=>{
    if(target===i&&t===goals[i])show(i,true)
  })
}
onpopstate=restore
onhashchange=restore
$('pause').onclick=()=>{
  pause(!root.classList.contains('paused'))
  try{localStorage.setItem('motion',still()?'paused':'running')}catch{}
  reset()
}
$('follow').onclick=()=>seek(1)
let respondAt=0
$('breathe').onclick=()=>{
  if(target||t||still()||performance.now()<respondAt)return
  respondAt=performance.now()+2660
  input()
  lower.greet()
  wakePull=-10
  breathAt=clock
  ignite()
}
let chase
function ignite(){
  if(still()||target||t)return
  chase?.cancel()
  chase=$('pulse').animate([{strokeDashoffset:'.11',opacity:0},{opacity:1,offset:.12},{opacity:1,offset:.84},{strokeDashoffset:'-1',opacity:0}],
    {duration:1250,easing:'cubic-bezier(.25,.48,.5,.95)'})
}
$('follow').addEventListener('pointerenter',ignite)
$('follow').addEventListener('focus',ignite)
$('inspect').onclick=()=>seek(2)
$('next').onclick=()=>seek(3)
$('again').onclick=()=>seek(2)
$('path').addEventListener('toggle',()=>{
  const opened=$('path').open&&target===3
  scene.classList.toggle('reading',opened)
  if(!opened)return
  $('announce').textContent='Helpdesk can add members to IT-Ops. This permission is the link to remove.'
  if(!still())glanceAt=clock
})
$('back').onclick=()=>seek(target-1)
addEventListener('keydown',e=>{
  keyboard=true
  if(e.key==='Tab')keepFocus=true
  input()
  if(e.altKey||e.metaKey||e.ctrlKey)return
  if(scrollY>1 || e.target.closest('.sheet')||e.defaultPrevented)return
  const dir=({ArrowRight:1,ArrowLeft:-1,Escape:-1})[e.key]
  if(dir&&scene.contains(e.target)&&!e.repeat){e.preventDefault();seek(target+dir)}
})
addEventListener('wheel',()=>{keyboard=false},{passive:true})
addEventListener('pointerdown',()=>{keyboard=false;keepFocus=true;input()})
addEventListener('pointermove',e=>{
  if(still()||e.pointerType==='touch')return
  if(pointer&&Math.hypot(e.pageX-pointer[0],e.pageY-pointer[1])<4)return
  input()
  if(!visible){pointer=[e.pageX,e.pageY,performance.now()];return}
  pointer=[e.pageX,e.pageY,performance.now()]
  trail.push(pointer)
},{passive:true})
document.documentElement.addEventListener('pointerleave',()=>{pointer=null;trail=[];watch=null})
function measure(){
  const {width:w,height:h}=$('scene').getBoundingClientRect()
  const sky=$('sky').getBoundingClientRect(), mobile=!!getComputedStyle(document.documentElement).getPropertyValue('--mobile')
  const u=parseFloat(getComputedStyle($('question')).fontSize)/(mobile?48:89)
  const boxes=labels.map(l=>[l.offsetWidth,l.offsetHeight])
  function rect(id) {
    const {left,right,top,bottom}= $(id).getBoundingClientRect()
    return {left,right,top:top+scrollY,bottom:bottom+scrollY}
  }
  const note=rect('meaning'),why=rect('why')
  $('entry').style.setProperty('--note',(note.bottom-note.top)+'px')
  const text=new Range()
  const clearance=Math.max(6,15*u)
  const lane=Math.max(...['caption','tbody tr:first-child td:nth-child(2)','#inference td'].map(selector=>{
    text.selectNodeContents(document.querySelector(selector))
    return text.getBoundingClientRect().right
  }))+clearance
  const entry=rect('entry')
  layout={safe:(why.top-sky.top-scrollY)/sky.height*1024,w,h,u,mobile,boxes,skyY:sky.top+scrollY,sy:sky.height/1024,sx:w/1536,entry,lane,permission:rect('permission'),reason:rect('action'),slot:rect('slot'),why,panel:entry.left,table:document.querySelector('.panel').offsetTop,relation:$('relation').offsetWidth}
  lastPath=''
  lastReduced=''
  extra()
  glScene?.resize(still())
  schedule()
}
let lastPath='',lastReduced=''
new ResizeObserver(measure).observe($('scene'))
document.fonts.ready.then(measure)
measure()
show(target,false)
if(!target&&!location.hash&&performance.getEntriesByType('navigation')[0]?.type!=='back_forward')scene.classList.add('start')
finder()
reference(still)
overture(still)
proof(still)
ember(still)
addEventListener('scroll',()=>{
  if(scrollY>2){keyboard=false;keepFocus=true}
  input()
  trail.length=0
  pointer=watch=null
},{passive:true})
new IntersectionObserver(([entry])=>{
  visible=entry.intersectionRatio>0
  if(visible){
    last=performance.now()
    schedule()
    if(!initialized&&!still())requestAnimationFrame(()=>{if(visible&&!initialized&&!still())init()})
  }
},{threshold:.001}).observe(scene)

const rest=[
  [91,879],[145,914],[214,884],[263,868],
  [425,794],[461,837],[631,855],
  [791,878],[843,807],[896,736],
  [981,605],[1238,634],[1308,483],
  [1371,343],[1210,295],[1150,276]
]
const trace=[
  [-12,934],[45,868],[98,842],[137,826],
  [211,795],[281,785],[353,795],
  [441,804],[514,770],[572,738],
  [768,729],[862,592],[1058,584],
  [1279,443],[1116,304],[1267,253]
]
const mobileRest=rest.map(p=>[...p])
mobileRest.splice(12,4,[1220,505],[1280,366],[1150,357],[1064,341])
const mobileTrace=trace.map(p=>[...p])
mobileTrace.splice(0,4,[30,930],[87,861],[132,827],[208,812])
mobileTrace.splice(13,3,[1224,463],[1112,329],[1065,327])
const result=[
  [526,873],[620,885],[675,857],[737,832],
  [812,788],[857,828],[922,793],
  [961,771],[981,737],[1015,696],
  [1089,588],[1246,610],[1310,465],
  [1371,332],[1224,302],[1155,277]
]
function sampleCurve(p,j,t) {
  const k=1-t
  return p[j].map((x,i)=>x*k*k*k+3*p[j+1][i]*k*k*t+3*p[j+2][i]*k*t*t+p[j+3][i]*t*t*t)
}
const distance=new Float32Array(65)
function arc(path,j,n,f) {
  if(f<=0)return path[j]
  if(f>=1)return path[j+n*3]
  let x=path[j][0],y=path[j][1]
  for(let i=1;i<=n*32;i++){
    const a=j+3*((i-1)>>5),u=((i-1)%32+1)/32,v=1-u
    const p=path[a],q=path[a+1],r=path[a+2],s=path[a+3]
    const dx=p[0]*v*v*v+3*q[0]*v*v*u+3*r[0]*v*u*u+s[0]*u*u*u
    const dy=p[1]*v*v*v+3*q[1]*v*v*u+3*r[1]*v*u*u+s[1]*u*u*u
    distance[i]=distance[i-1]+Math.hypot(dx-x,dy-y)
    x=dx;y=dy
  }
  const d=distance[n*32]*f
  let k=0
  while(distance[k+1]<d)k++
  return sampleCurve(path,j+3*(k>>5),(k%32+(d-distance[k])/(distance[k+1]-distance[k]||1))/32)
}
function pathData(p,j,n=1) {
  return 'M'+p[j]+'C'+p.slice(j+1,j+3*n+1).join(' ')
}
function line(ids,d) { for(let id of ids)$(id).setAttribute('d',d) }
function opacity(el,a){el.style.opacity=a}
function draw(id,f){
  $(id).style.strokeDasharray=clamp(f)+' 1'
  $(id).style.visibility=f<=0?'hidden':'visible'
}
function edge(id,d,f,alpha){
  const group=$(id)
  opacity(group,alpha)
  if(alpha<=0)return
  const dash=clamp(f)+' 1'
  for(const path of group.children){
    path.setAttribute('d',d)
    path.style.strokeDasharray=dash
    path.style.visibility=f<=0?'hidden':'visible'
  }
}
function project(cam,camera,returning) {
  const a=layout.mobile?mobileRest:rest,b=layout.mobile?mobileTrace:trace
  return a.map((p,i)=>p.map((v,j)=>mix((mix(v,b[i][j],cam)-camera[j])*camera[2]+(j?512:768),(layout.mobile?a:result)[i][j],returning)))
}
function placeTags(cam,vanish,travel,hold) {
  const {u,mobile,boxes,w}=layout
  for(let i=0;i<4;i++){
    const [x,y]=pos[i], [width,height]=boxes[i], outer=i===0||i===3
    const lit=travel>=i&&(!outer||hold<.55)||t<.12
    const dot=dots[i],label=labels[i]
    const r=mobile?mix(4.3,6,cam):Math.max(5,u*mix(8,11,cam))
    const alpha=i===0?1-vanish:1
    opacity(dot,alpha)
    opacity(label,alpha*(outer?1-hold*.2:1))
    dot.setAttribute('cx',x)
    dot.setAttribute('cy',y)
    dot.setAttribute('r',r)
    dot.classList.toggle('on',lit)
    dot.setAttribute('fill',hold>.5?'#b8afa3':'#999')
    opacity(lights[i],lit?alpha*(travel<i?1-smooth(0,.12,t):1):0)
    if(lit){
      lights[i].setAttribute('cx',x)
      lights[i].setAttribute('cy',y)
      lights[i].setAttribute('r',r*3.55)
    }
    const scale=mobile?1:mix(1,1.07,cam),gap=mobile?7:Math.max(9,14*u)
    let above=i===0?1:i===1?cam:0
    if(mobile)above=i===2?0:1
    let dx=mix(r+gap+width*scale/2,0,above)
    let dy=mix(0,-r-gap-height*scale/2,above)-Math.sin(above*Math.PI)*(r+height*.75)
    if(i===3&&mobile){dy=-(r+gap+height/2);dx=width*.38}
    if(i===2&&mobile)dx=r+gap+width*scale/2
    if(mobile&&i===1)dx=-width*mix(.6,.22,cam)
    if(!mobile){
      if(i===0){dx-=9*u*(1-cam);dy+=5*u*(1-cam)}
      if(i===3){dy-=7*u*(1-cam)}
    }
    let cx=Math.min(w-width*scale/2-9,Math.max(width*scale/2+9,x+dx))
    const fade=1/Math.max(.001,alpha)
    masks.set([cx/w,(y+dy-layout.skyY)/(1024*layout.sy),alpha?w*fade/(width*.56+height):0,alpha?1024*layout.sy*fade/(height*1.65):0],4*i)
    label.style.transform='translate3d('+(cx-width/2)+'px,'+(y+dy-height/2)+'px,0) scale('+scale+')'
    label.style.pointerEvents=alpha>.5?'auto':'none'
    label.style.visibility=alpha===0?'hidden':'visible'
  }
}
function leader(mid,progress,flight) {
  const {entry,permission,reason,mobile,lane,u}=layout
  const [x,y]=mid
  let d,amount
  if(progress<.48) {
    const top=mobile?reason.top-12:(permission.top+permission.bottom)*.5
    d='M'+mid+'V'+top+'H'+(mobile?reason.left:permission.right+15*u)
    amount=smooth(1.9,2.42,t)*(1-smooth(0,.035,progress))
  }else{
    const X=Math.max(x,lane)
    d='M'+mid+'Q'+X+' '+mix(y,layout.table,.5)+' '+X+' '+layout.table+'V'+entry.top
    amount=smooth(.69,.97,progress)*(1-smooth(0,.18,flight))
  }
  line(['pointer'],d)
  draw('pointer',amount)
  if(forward&&target===2&&!still()&&progress>.69&&progress<1){
    const path=$('pointer'),tip=path.getPointAtLength(path.getTotalLength()*amount)
    const glow=$('spark')
    glow.setAttribute('cx',tip.x)
    glow.setAttribute('cy',tip.y)
    glow.setAttribute('r',Math.max(13,u*26))
    opacity(glow,smooth(.69,.74,progress)*(1-smooth(.93,1,progress)))
  }
}
function pose(now,dt,cam,recede,flight) {
  const {sx,sy,skyY,mobile}=layout
  const follow=now-awakeAt>120?1-Math.exp(-dt*6):0
  while(trail.length && now-trail[0][2]>=120)watch=trail.shift()
  const baseX=mix(mobile?797:959,mobile?774:972,cam),baseY=mix(mobile?328:284,mobile?250:142,cam)
  const idle=still()?0:smooth(20000,21900,now-active)
  lid+=((idle>0?1:0)-lid)*(1-Math.exp(-dt*(idle?3:24)))
  if(now-awakeAt>400)sleep+=(idle-sleep)*(1-Math.exp(-dt*3.3))
  const bg=life.update(clock,t===goals[2]&&!still(),t===goals[3]&&!still(),now-active,mobile)
  if($('path').open&&!still()){
    const a=clock-glanceAt
    const emphasis=smooth(0,.44,a)*(1-smooth(.8,1.6,a))
    bg.lookDown=mix(bg.lookDown,.94,emphasis)
  }
  const eyeX=mix(baseX,bg.x,recede),eyeY=mix(baseY,bg.y,recede)
  const direction=p=>p?[Math.tanh((p[0]/sx-eyeX)/350),Math.tanh(((p[1]-skyY)/sy-eyeY)/285)]:[0,0]
  hovering=pointer&&now-pointer[2]>250?pos.findIndex(([x,y],j)=>(recede<.4||j===1||j===2)&&Math.hypot(x-pointer[0],y-pointer[1])<Math.max(32,54*layout.u)):-1
  const nod=hovering>=0,look=direction(pointer), aim=direction(nod?pos[hovering]:watch)
  for(let j=0;j<2;j++)gaze[j]+=(look[j]-gaze[j])*(1-Math.exp(-dt*26))
  headX+=(aim[0]*(nod?29:18)-headX)*follow
  headY+=(aim[1]*(nod?35:19)-headY)*follow
  angle+=((-.88*aim[1]-.36*aim[0])*(nod?.21:.098)-angle)*follow
  if(still()){lid=sleep=headX=headY=angle=0;gaze=[0,0]}
  const wave=still()?0:Math.sin(clock*Math.PI/4.1), tilt=still()?0:.019*Math.sin(clock*.78)
  const age=clock-breathAt
  const breath=age-1.09
  if(breath>=0&&breath<1.6&&!still()){
    const inhale=smooth(0,.22,breath)*(1-smooth(.22,.44,breath))
    const blow=smooth(.2,.44,breath)*(1-smooth(.5,1.28,breath))
    return {aim:[headX+13*inhale-10*blow,headY-17*inhale+13*blow,angle+tilt+.09*inhale-.1*blow],
      yaw:headX*.006,eye:[...gaze,Math.max(lid,blow*.42),wave*(1-inhale)*(1-blow)+inhale-blow*.5],bg,clock,sleep,flight,breath}
  }
  return {aim:[headX,headY,angle+tilt],yaw:headX*.006,eye:[...gaze,lid,wave],bg,clock,sleep,flight}
}
const steps=$('steps')
function thread(cam,progress,flight,travel,camera,returning) {
  const {sx,sy,skyY,mobile,u}=layout
  const vanish=smooth(.03,.3,progress)*(1-smooth(.42,.66,flight))
  const hero=1-smooth(0,.28,t),call=Number(t>=callAt)*(1-smooth(.01,.24,progress))
  if(forward){
    if(target===1&&t>=callAt)scene.classList.add('call')
    if(target===2&&t>=3.53)scene.classList.add('read')
    if(target===3&&t>=traceAt){
      scene.classList.add('tracing')
      if(t>=arrivalAt)scene.classList.add('arrival')
    }
  }
  const available=[false,t>=callAt,t>=3.53,t>=traceAt]
  if(available[target]&&stages[target].inert)stages[target].inert=false
  const hold=smooth(middleAt,2.18,t)*(1-smooth(.4,.64,flight))
  const shift=smooth(.34,.74,progress)*(1-returning)
  const world=project(cam,camera,returning)
  const lift=(layout.table-skyY-Math.max(mobile?15:12,u*27))/sy-(mobile?mobileTrace:trace)[9][1]
  const p=world.map(([x,y],i)=>[x*sx,(y+(i>=9&&i<=12?lift*shift:0))*sy+skyY])
  pos=[p[3],p[9],p[12],p[15]]
  placeTags(cam,vanish,travel,hold)
  line(['tail'],pathData(p,0))
  opacity($('tail'),(1-returning)*.52)
  const first=pathData(p,3,2),middle=pathData(p,9),last=pathData(p,12)
  line(['startGrey'],first)
  line(['middleGrey'],middle)
  line(['beyond'],last)
  opacity($('before'),1-vanish)
  // Stop the visible stroke at the rim until the same tick that lights the node.
  let finalEdge=travel-2
  if(finalEdge>0&&finalEdge<1){
    const rim=dots[3].r.baseVal.value+Math.max(1.25,2.05*u)
    finalEdge*=1-rim/$('beyond').getTotalLength()
  }
  draw('beyond',Math.max(finalEdge,1-smooth(0,.4,t)))
  const preview=1-smooth(0,.2,t)
  opacity($('preview'),preview)
  if(preview){
    line(['route','pulse','halo'],pathData(p,3,4))
    if(!chase&&!still())ignite()
  }
  for(const id of ['startGrey','beyond']){
    $(id).style.stroke=hold>.4?'#b9afa1':'#b1b1b1'
    $(id).style.strokeOpacity=1-.37*hold-.68*smooth(.85,.96,flight)
  }
  const membership=1-.34*smooth(.61,.94,flight)
  edge('first',first,travel,(1-hold)*(flight?smooth(.42,.66,flight):1)*membership)
  edge('last',last,finalEdge,travel>2?membership:0)
  edge('held',middle,travel-1,1)
  const point=travel<1?arc(p,3,2,travel):travel<=2?arc(p,9,1,travel-1):arc(p,12,1,travel-2)
  $('spark').setAttribute('cx',point[0])
  $('spark').setAttribute('cy',point[1])
  $('spark').setAttribute('r',Math.max(18,u*39))
  opacity($('spark'),smooth(0,.16,t)*(1-smooth(2.14,2.22,t))*(1-smooth(.78,.95,t)+smooth(1.89,1.96,t))+smooth(5.41,5.48,t)*(1-smooth(5.77,5.87,t)))
  let anchor=arc(p,9,1,.5)
  const f=mix(.24,.51,cam)
  const start=sampleCurve(p,9,f),end=sampleCurve(p,9,f+.05)
  const dx=(end[0]-start[0])/sx,dy=(end[1]-start[1])/sy
  const length=Math.max(.01,Math.hypot(dx,dy))
  source={x:start[0]/sx,y:(start[1]-skyY)/sy,tx:dx/length,ty:dy/length}
  movingGlow={x:point[0]/sx,y:(point[1]-skyY)/sy,strength:smooth(.02,.14,t)*(1-smooth(.76,1.04,t))+smooth(middleAt-.02,middleAt+.1,t)*(1-smooth(2.14,2.34,t))+smooth(traceAt,traceAt+.12,t)*(1-smooth(arrivalAt,arrivalAt+.17,t))}
  leader(anchor,progress,flight)
  opacity($('hero'),hero)
  const back=$('back')
  const reposition=document.activeElement===back?1:1-smooth(.27,.48,progress)+smooth(.57,.79,progress)
  const backOpacity=reposition*smooth(2.15,2.5,t)*(1-smooth(0,.21,flight))
  opacity(back,backOpacity)
  back.inert=backOpacity===0
  back.classList.toggle('proof',progress>.5)
  if(steps.classList.contains('summaryList')!==(flight>0)){
    steps.classList.toggle('summaryList',flight>0)
    if(flight>0)$('output').after(steps)
    else $('trace').before(steps)
  }
  const reveal=Number(t>=traceAt)
  const list=flight>0?smooth(.77,.96,flight):1-smooth(1.77,1.96,t)
  steps.setAttribute('aria-hidden',list===0||t===0)
  opacity(steps,list)
  ;[...steps.children].forEach((item,j)=>{
    const a=j===2?reveal:smooth(.29+j*.68,.5+j*.68,t)
    opacity(item,a)
    item.style.visibility=a?'visible':'hidden'
  })
  opacity($('trace'),call)
  const {slot,why,w,relation}=layout
  const move=mobile?smooth(.23,.52,progress):smooth(.19,.72,progress)
  const left=mobile?(w-relation)/2:layout.panel
  const top=mobile?why.bottom+5:why.bottom+layout.h*.043
  $('relation').style.transform='translate3d('+mix(slot.left,left,move)+'px,'+mix(slot.top,top,move)+'px,0)'
  const bridge=1-smooth(.01,.24,progress)+smooth(.685,.805,progress)
  const relationOpacity=Number(t>=callAt)*(1-smooth(.02,.2,flight))*bridge
  opacity($('relation'),relationOpacity)
  $('relation').setAttribute('aria-hidden',relationOpacity===0)
  opacity($('evidence'),Number(t>=3.53)*(1-smooth(.02,.15,flight)))
  opacity(document.querySelector('.panel'),1)
  opacity($('result'),reveal)
  opacity($('sample-note'),Math.max(hero,smooth(.62,.82,progress)*(1-smooth(0,.22,flight))))
  $('entry').style.setProperty('--light',Number(t>=3.53)*(1-smooth(0,.12,flight)))
  const pic=flight>.5?3:progress>.4?2:cam>.5?1:0
  const name=view?'pose-'+view:photos[pic]+(mobile?'-phone':'')
  if(!glScene&&poster!==name){
    poster=name
    $('poster').style.backgroundImage=pic||view?'url(assets/'+name+'.webp)':''
  }
}
function frame(now) {
  raf=0
  if(!visible||document.hidden)return
  const dt=Math.max(0,(now-last)/1000)
  last=now
  if(!still())clock+=Math.min(.12,dt)
  const goal=goals[target], step=still()?10:dt
  const intakeTime=clock-intakeAt
  if(target===2&&intakeTime<2.35&&forward&&!still()){
    t=Math.min(goal,t+step,goals[1]+.12*Math.min(intakeTime,.78)+Math.max(0,intakeTime-.78))
  }else t+=Math.sign(goal-t)*Math.min(Math.abs(goal-t),step)
  if(focusNext&&Math.abs(goal-t)<1e-6){t=goal;show(target,true);focusNext=false}
  const state=t===0?'K1':t<goals[1]?'T1':t===goals[1]?'K2':t<goals[2]?'T2':t===goals[2]?'K3':t<goals[3]?'T3':'K4'
  const progress=clamp((t-goals[1])/(goals[2]-goals[1]))
  const flight=clamp((t-goals[2])/(goals[3]-goals[2]))
  const returning=smooth(.18,.76,flight)
  const cam=smooth(.09,1.62,t),back=smooth(0,.76,progress),approach=smooth(.045,.83,flight)
  const recede=back*(1-approach)
  const travel=smooth(.04,.78,t)+smooth(middleAt,2.18,t)+smooth(traceAt,arrivalAt,t)
  const pathKey=[t,layout.w,layout.h,layout.skyY].join()
  if(lastPath!==pathKey){
    lastPath=pathKey
    thread(cam*(1-returning),progress,flight,travel,cameraAt(cam,0,0),returning)
  }
  if(lower.ready&&!debug){
    $('poster').hidden=true
    if(!still()&&focusNext)schedule()
    return
  }
  const body=pose(now,Math.min(dt,.08),cam*(1-returning),recede,flight)
  if(glScene&&!lower.ready&&(!still()||lastReduced!==pathKey)){
    if(!introPlayed){
      introPlayed=true
      if(!still()&&!target&&!view&&scrollY<4&&clock-breathAt>3)wakePull=clock+.46
    }
    const manual=clock-breathAt<1.23
    const age=target===2?intakeTime/1.39:target===0?(manual?(clock-breathAt)/1.22:(clock-wakePull)/1.66):2
    const power=target===2?1:manual?.98:.77
    const pull=age>0&&age<1&&!still()&&source&&scrollY<layout.h*.42?{...source,age,power}:null
    const pulse=pull?smooth(.0,.31,age)*(1-smooth(.6,1.,age)):0
    if(pull){
      const lift=smooth(.25,.78,age)*(1-smooth(.78,1,age))
      body.aim[0]+=(-19*pulse+30*lift)*power
      body.aim[1]+=(30*pulse-52*lift)*power
      body.aim[2]+=(-.16*pulse+.23*lift)*power
      body.eye[1]=mix(body.eye[1],1,pulse)
      body.eye[2]=Math.max(body.eye[2],lift*.38*power)
      body.eye[3]+=pulse*.49*power
    }
    const reflection=still()?0:Math.max(pulse*.64*power,smooth(arrivalAt-.15,arrivalAt,t)*(1-smooth(arrivalAt,arrivalAt+.34,t)))
    const torch=still()?null:pull?{x:source.x,y:source.y,strength:pulse*power}:movingGlow
    const bend=0
    const rig=dragon(body,cam,back,approach,view,layout.mobile,bend,null)
    if(bend){
      body.eye[0]*=1-bend
      body.eye[1]*=1-bend
      body.eye[2]*=1-bend
    }
    glScene.draw({...rig,pull,torch,reflection,breath:body.breath,bend,recede,eye:body.eye,clock:still()?0:clock,still:still(),safe:layout.safe,dt,masks:view?null:masks})
    lastReduced=still()?pathKey:''
    if(!$('poster').hidden){
      $('smoke').style.opacity='1'
      $('poster').hidden=true
    }
  }
  if(debug){
    count++
    if(now-sample>750){fps=1000*count/(now-sample);sample=now;count=0}
    const message=state+' · '+(still()?'static':fps.toFixed(1)+' fps')+' · '+(glScene?'WebGL2 ×'+glScene.scale:'poster')+
      (state==='K3'||state==='K4'?' · '+body.bg.name:sleep>.02?' · resting':hovering!==-1?' · attentive':'')
    if($('status').textContent!==message)$('status').textContent=message
  }
  if(!still()&&(glScene&&!lower.ready||focusNext))schedule()
}
document.addEventListener('visibilitychange',()=>{
  last=sample=performance.now()
  if(document.hidden&&!glScene){
    generation?.abort()
    initialized=false
  }else if(!initialized)init()
  count=0
  schedule()
})
function reset(){
  lastReduced=lastPath=''
  clock=0
  life.reset()
  breathAt=glanceAt=intakeAt=wakePull=-10
  if(still())chase?.cancel()
  $('breathe').hidden=!!target||(!glScene&&!lower.ready)||still()
  if(still()&&!glScene){
    generation?.abort()
    initialized=false
  }
  lower.refresh()
  if(!still()&&!initialized&&visible)init()
  window.dispatchEvent(new Event('ad:motion'))
  schedule()
}
reduce.addEventListener('change',reset)
schedule()
let generation,initializing=Promise.resolve()
function init(){
  if(!visible||document.hidden||still())return
  if(lower.ready){$('poster').hidden=true;initialized=true;return}
  initialized=true
  generation?.abort()
  generation=new AbortController()
  const attempt=generation
  initializing=initializing.then(()=>initialize(attempt))
}
async function initialize(attempt){
  const {signal}=attempt
  if(signal.aborted)return
  try {
    if(!view){
      await new Promise(r=>setTimeout(r,380))
      if(lower.ready){$('poster').hidden=true;return}
    }
    const {create}=await import('./volume.js')
    signal.throwIfAborted()
    const engine=await create($('smoke'),still(),signal)
    signal.throwIfAborted()
    const body={bg:life.update(0,false,false,0,layout.mobile),clock:0,eye:[0,0,0,0],aim:[0,0,0],yaw:0,sleep:0}
    await engine.warm({...dragon(body,0,0,0,view,layout.mobile),recede:0,eye:body.eye,clock:0,still:still(),safe:layout.safe,dt:0,masks})
    signal.throwIfAborted()
    engine.resize(still())
    glScene=engine
    $('breathe').hidden=!!target||still()
    if(lower.ready)$('poster').hidden=true
    schedule()
    lastReduced=''
  }catch(err){
    if(signal.aborted)return
    attempt.abort()
    console.warn('Using static smoke poster.',err)
  }
}
$('smoke').addEventListener('webglcontextlost',event=>{
  event.preventDefault()
  generation?.abort()
  glScene=null
  initialized=false
  $('breathe').hidden=true
  $('smoke').style.opacity='0'
  $('poster').hidden=false
  lastPath=''
  schedule()
})
$('smoke').addEventListener('webglcontextrestored',init)
