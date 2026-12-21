const tau=Math.PI*2
const unit=x=>Math.max(0,Math.min(1,x))
const step=(a,b,x)=>{const t=unit((x-a)/(b-a));return t*t*(3-2*t)}
const fract=x=>x-Math.floor(x)
function halo(c,x,y,r,color,a){
 const fill=c.createRadialGradient(x,y,0,x,y,r)
 fill.addColorStop(0,color);fill.addColorStop(.34,color+'5f');fill.addColorStop(1,color+'00')
 c.globalAlpha=a;c.fillStyle=fill;c.fillRect(x-r,y-r,r*2,r*2)
}
function disc(c,x,y,r,color,a){
 c.fillStyle=color;c.globalAlpha=a;c.beginPath();c.arc(x,y,r,0,tau);c.fill()
}
function line(c,d,color,width,a){
 c.globalAlpha=a;c.strokeStyle=color;c.lineWidth=width;c.stroke(d)
}
function facet(c,d,color,a){
 const p=new Path2D(d)
 c.globalAlpha=a;c.fillStyle=color;c.fill(p)
 line(c,p,'#a9ebff',1,a*.88)
}
function orbit(c,x,y,rx,ry,phase,width,a){
 const p=new Path2D()
 p.ellipse(x,y,rx,ry,0,phase,phase+tau*.92)
 line(c,p,'#95dfff',width,a)
}
function keystone(c,t,paths){
 const k=step(0,54,t),charge=step(76,164,t)
 const pulse=.5+.5*Math.sin(t*.098)
 const rise=204*(1-k)
 c.save()
 c.translate(820,0)
 c.globalCompositeOperation='lighter'
 c.save();c.translate(0,678);c.scale(1,.18)
 halo(c,0,0,212,'#3bafff',.58)
 for(const [i,r] of [56,92,102,151,169].entries()){
  orbit(c,0,0,r,r,1.8*i+t*(i%2?.014:-.012),i===2?4:2,i===3?.75:.45)
 }
 for(let i=0;i<72;i++){
  const a=i*tau/72+t*.003
  const len=i%6?4:16
  line(c,new Path2D('M'+[156*Math.cos(a),156*Math.sin(a)]+'L'+[(156+len)*Math.cos(a),(156+len)*Math.sin(a)]),'#a7e5ff',1.7,.64)
 }
 c.restore()
 c.save()
 c.translate(0,rise)
 c.scale(.64+.36*k,1)
 const glass=c.createLinearGradient(0,250,0,676-rise)
 for(const [u,a] of [[0,.18],[.1,.88],[.22,.19],[.34,.06],[.44,.91],[.54,.99],[.62,.29],[.7,.05],[.8,.77],[1,.03]]){
  glass.addColorStop(u,'rgba(113,211,255,'+a+')')
 }
 c.fillStyle=glass;c.globalAlpha=.28;c.fillRect(-28,265,56,410-rise)
 for(const x of [-29,-25,-17,-8,0,8,17,25,29]){
  const axis=new Path2D()
  axis.moveTo(0,248);axis.lineTo(x,299);axis.lineTo(x*.94,615-rise*.9);axis.lineTo(0,677-rise)
  line(c,axis,glass,x?1.7:4,.92)
 }
 for(let i=0;i<85;i++){
  const h=fract(i*.413+t*.005),x=53*Math.sin(i*2.13+h*3)
  disc(c,x,670-rise-h*(396-rise),.65+fract(i*.357)*1.5,'#c4edff',Math.sin(Math.PI*h)*.71)
 }
 c.restore()
 c.translate(0,rise+467)
 const cool='#76daff',warm='#ffad69'
 const focus=charge*(.68+.15*pulse)
 halo(c,0,0,157,cool,.26+.15*k)
 for(const [i,path] of paths.entries()){
  const angle=(i/paths.length)*tau+t*.009
  const a=(1-charge)*.8+(path.stays?.91:.08)*charge
  const x=150*Math.cos(angle),y=52*Math.sin(angle)
  const color=path.stays&&charge>.45?warm:cool
  const ray=new Path2D()
  ray.moveTo(0,0);ray.quadraticCurveTo(x*.62,y*.4-28,x,y)
  line(c,ray,color,1.45,a*.76)
  halo(c,x,y,21,color,a*.87);disc(c,x,y,3.8,color,a)
  orbit(c,x,y,8,8,angle,1.35,a)
 }
 orbit(c,0,0,150,52,t*.009,1,.35)
 orbit(c,0,0,71,71,-t*.009,1.5,.61)
 orbit(c,0,0,65,65,t*.03,2.2,.43)
 for(let i=0;i<36;i++){
  const a=i*tau/36-t*.004,r=i%3?75:80
  line(c,new Path2D('M'+[69*Math.cos(a),69*Math.sin(a)]+'L'+[r*Math.cos(a),r*Math.sin(a)]),cool,1.55,.6)
 }
 c.globalCompositeOperation='source-over'
 facet(c,'M0 -59L42 -2L0 58L-42 -2Z','#102f52',.98)
 facet(c,'M0 -59L-42 -2L-18 -12Z','#83deff',.8)
 facet(c,'M0 -59L42 -2L18 -12Z','#449ad4',.88)
 facet(c,'M-42 -2L0 58L-18 9Z','#2a659f',.93)
 facet(c,'M42 -2L0 58L18 9Z','#6cbdeb',.76)
 halo(c,0,0,56,warm,focus*.78)
 const crown=new Path2D('M-18 -10L-10 -3L0 -16L10 -3L18 -10L14 9H-14Z M-11 15H11')
 c.lineJoin='round';line(c,crown,charge>.5?'#ffe3ba':'#dcfaff',3.4,1)
 c.restore()
}
export function slot(i,w,h,compact){
 return compact?[(i<4?(i+.5)/4:(i-3.5)/3)*w,h*(i<4?.756:.834)]:[(.102+.131*i+(i>=4?.015:0))*w,h*.79]
}
export function drawRoutes(c,w,h,t,paths,compact,axis,baseY,focus=-1,travel=0){
 const titles=[...new Set(paths.flatMap(p=>p.chain))]
 const reset=step(91,150,t)
 const size=Math.min(17,Math.max(compact?10.5:12,w*(compact?.03:.012)))
 const radius=compact?5:Math.min(15,w*.011)
 const points=new Map(titles.map((title,i)=>[title,slot(i,w,h,compact)]))
 const warm='#ffb473',cool='#99d7ff'
 c.save()
 const shade=c.createLinearGradient(0,h*.665,0,h*.915)
 shade.addColorStop(0,'#01081000');shade.addColorStop(.48,'#020912aa');shade.addColorStop(.82,'#020811cb');shade.addColorStop(1,'#02081100')
 c.fillStyle=shade;c.fillRect(0,h*.665,w,h*.25)
 for(let i=0;i<paths.length;i++){
  const {from,to,stays}=paths[i]
  const [x,y]=points.get(from),[end]=points.get(to)
  const arch=compact?(end-x)*.109:Math.min(h*.108,(end-x)*.198)
  const fraction=step(9+i*7,45+i*7,t)
  const chosen=i===focus
  const alpha=chosen?1-reset*(stays?0:.3):(1-reset*(stays?0:.75))*(focus<0?1:.46)
  const color=stays&&reset>.4?warm:chosen?'#daf6ff':cool
  const p=new Path2D()
  p.moveTo(x,y);p.bezierCurveTo(x+arch*.55,y-arch*1.32,end-arch*.55,y-arch*1.32,end,y)
  c.save()
  c.beginPath();c.rect(x-2,y-arch-3,(end-x+5)*fraction,arch+10);c.clip()
  if(!stays&&reset>.5)c.setLineDash([4,4])
  line(c,p,color,chosen?2.2:stays?2:1.3,alpha*.96)
  if(chosen||stays)line(c,p,color,chosen?7:6,chosen?.18:.13)
  c.restore()
  const a=chosen?travel:fract((t-9-i*7)/54),b=1-a
  const px=x+(end-x)*a*a*(3-2*a)+3*a*b*(b-a)*arch*.55,py=y-3.96*a*b*arch
  if(px<=x+fraction*(end-x)&&alpha>.3&&(focus<0||chosen&&(stays||reset<.4))){
   halo(c,px,py,12,color,alpha);disc(c,px,py,2.1,'#fff',alpha)
  }
  const mid=(end+x)/2,cy=y-arch*.99
  if(focus<0&&!compact&&t>72&&t<188){
   const u=unit((t-73-i*6)/76)
   const gain=Math.sin(Math.PI*u)**2
   const point=q=>{
    const x=axis+(mid-axis)*q*q*(3-2*q)
    const y=baseY+(cy-baseY)*q-20*Math.sin(Math.PI*q)
    return [x,y]
   }
   const [bx,by]=point(u)
   const tail=new Path2D()
   for(let j=0;j<13;j++){
    const q=unit(u-(12-j)*.012)
    tail.lineTo(...point(q))
   }
   line(c,tail,color,1.1,gain*.55)
   halo(c,bx,by,14,color,gain*.94)
   disc(c,bx,by,2,color,gain)
  }
  if(stays||reset<.55){
   const d=compact?2.7:4.2
   const arrow=new Path2D()
   arrow.moveTo(mid-d,cy-d);arrow.lineTo(mid,cy);arrow.lineTo(mid-d,cy+d)
   if(fraction>.56)line(c,arrow,color,compact?1.4:1.9,alpha)
  }
  if(!stays&&reset>.1){
   const cross=new Path2D()
   const d=compact?2.75:4.2
   cross.moveTo(mid-d,cy-d);cross.lineTo(mid+d,cy+d);cross.moveTo(mid-d,cy+d);cross.lineTo(mid+d,cy-d)
   disc(c,mid,cy,d*1.75,'#07121f',reset);line(c,cross,'#bfdae9',1.45,reset)
  }
 }
 c.font='550 '+size+'px Inter, sans-serif'
 c.textAlign='center';c.textBaseline='top'
 for(const [title,[x,y]] of points){
  const selected=paths.some(p=>p.stays&&[p.from,p.to].includes(title))
  const a=selected||paths[focus]?.chain.includes(title)?1:1-.37*reset
  const color=selected&&reset>.4?warm:cool
  halo(c,x,y,radius*3.65,color,a*.55)
  disc(c,x,y,radius,'#081628',1)
  const ring=new Path2D();ring.arc(x,y,radius,0,tau);line(c,ring,color,1.4,a)
  disc(c,x,y,radius*.4,color,a)
  c.globalAlpha=a;c.fillStyle=selected&&reset>.4?'#ffe6ce':'#e8f6ff'
  const label=compact&&title.length>11?title.split(' '):[title]
  label.forEach((s,i)=>c.fillText(s,x,y+radius+size*.48+i*size*1.07))
 }
 c.restore()
}
export function ward(stage){
 const {paths}=JSON.parse(document.getElementById('audit-data').textContent)
 const hero=document.getElementById('hero'),map=document.getElementById('map21')
 const caption=hero.querySelector('.path-result')
 const sample=hero.querySelector('.case-control small')
 const result=paths.filter(p=>p.stays)
 const full=paths.length+' paths before the fix.'
 const outcome=(paths.length-result.length)+' paths closed. '+(result.length===1?result[0].from+' still reaches '+result[0].to+'.':result.length+' still open.')
 const crystal=document.createElement('canvas'),routes=document.createElement('canvas')
 crystal.id='sigil';routes.id='arcs'
 routes.setAttribute('role','img')
 routes.setAttribute('aria-label',paths.map(p=>p.from+' to '+p.to+(p.stays?' remains open':' closes')).join('. ')+'.')
 stage.append(crystal);hero.append(routes)
 const c=crystal.getContext('2d'),r=routes.getContext('2d')
 let g,on=false,original='',height
 function layout(geo){
  g=geo
  height=hero.offsetHeight
  const d=Math.min(2,devicePixelRatio||1,2200/g.w)
  routes.width=Math.round(g.w*d);routes.height=Math.round(height*.3*d)
  r.setTransform(d,0,0,d,0,-height*.64*d)
  crystal.width=512;crystal.height=600
  if(matchMedia('(prefers-reduced-motion:reduce)').matches)reset()
 }
 function reset(){
  routes.hidden=crystal.hidden=true
  delete hero.dataset.arcMode
  delete hero.dataset.heart
  map.style.opacity='';map.removeAttribute('aria-hidden')
  hero.removeAttribute('data-ward')
  if(on&&map.dataset.scan==='rescan'){caption.textContent=original;sample.textContent='Sample rescan'}
  on=false
 }
 reset()
 function paint(name,f,[x,y,size]){
  if(name!=='wrap'&&name!=='unwrap'){if(on)reset();return}
  if(!on){
   original=caption.textContent
   on=true;hero.dataset.ward=''
   routes.hidden=crystal.hidden=false
  }
  const t=name==='wrap'?f:185+f
  const a=step(12,44,t)*step(320,270,t)
  const graph=step(4,23,t)*step(322,290,t)
  const base=size/1280
  const hit=hero.querySelector(".heart-hit")
  if(hit){
   hero.toggleAttribute("data-heart",a>.52)
   hit.style.left=(g.baseX+(g.mobile?0:g.w*.037))+"px"
   hit.style.top=(g.baseY+(-222+204*(1-step(0,54,t)))*base)+"px"
   hit.style.width=hit.style.height=Math.max(46,142*base)+"px"
   if(a>.1&&hero.hasAttribute('data-inspecting')){
    const thread=document.getElementById('refraction')
    const [x0,y0]=thread.dataset.pin.split(',').map(Number)
    const x1=parseFloat(hit.style.left),y1=parseFloat(hit.style.top)
    const dx=x1-x0,dy=y1-y0
    const curve=thread.dataset.side==='top'
      ?[x0-68,y0+dy*.24,x1-70,y1-dy*.05]
      :[x0+dx*.47,y0+dy*.06,x1-dx*.57,y1+dy*.2]
    for(const line of thread.children)line.setAttribute('d','M'+[x0,y0]+'C'+[...curve,x1,y1])
    thread.style.opacity=a*step(.18,0,scrollY/g.h)
   }
  }
  crystal.style.cssText='width:'+512*base+'px;height:'+600*base+'px;left:'+(g.baseX+(g.mobile?0:g.w*.037)-256*base)+'px;top:'+(g.baseY-529*base)+'px;opacity:'+a
  c.setTransform(1,0,0,1,-564,-160);c.clearRect(564,160,512,600)
  keystone(c,t,paths)
  if((graph>.5)!==hero.hasAttribute('data-arc-mode'))hero.toggleAttribute('data-arc-mode',graph>.5)
  map.style.opacity=1-graph
  map.setAttribute('aria-hidden',String(graph>.5))
  routes.style.opacity=graph;routes.setAttribute('aria-hidden',String(graph<=.5))
  const text=graph<.5?original:t<118?full:outcome
  if(caption.textContent!==text){caption.textContent=text;sample.textContent=text===full?'Sample audit':'Sample rescan'}
  r.clearRect(0,height*.64,g.w,height*.31)
  if(graph>0)drawRoutes(r,g.w,height,t,paths,g.mobile,g.baseX+g.w*.037,g.baseY-11*base)
 }
 return {paint,layout}
}
