import {score,endIntro,openingAudio,portalSound} from './sound.js'

const unit=x=>Math.min(1,Math.max(0,x))
const ramp=(a,b,t)=>{const k=unit((t-a)/(b-a));return k*k*(3-2*k)}
const mix=(a,b,t)=>a+(b-a)*t
const tau=Math.PI*2
function random(seed){
 return ()=>{seed=(1664525*seed+1013904223)>>>0;return seed/4294967296}
}
let clouds
export function makeCloud(){
 if(clouds)return clouds
 const noise=random(419),size=512,field=new Float32Array(size*size)
 for(let m=4;m<=256;m*=2){
  const grid=Float32Array.from({length:m*m},()=>noise()-.5),a=Math.pow(4/m,.62)
  for(let y=0;y<size;y++){
   const v=y*m/size,i=Math.floor(v),j=(i+1)%m,b=ramp(0,1,v-i)
   for(let x=0;x<size;x++){
    const u=x*m/size,k=Math.floor(u),l=(k+1)%m,t=ramp(0,1,u-k)
    field[y*size+x]+=a*mix(mix(grid[i*m+k],grid[i*m+l],t),mix(grid[j*m+k],grid[j*m+l],t),b)
   }
  }
 }
 return clouds=field
}
function glow(c,x,y,r,alpha,color){
 if(alpha<=0||r<1)return
 const g=c.createRadialGradient(x,y,0,x,y,r)
 g.addColorStop(0,color);g.addColorStop(.19,color+'89');g.addColorStop(.55,color+'26');g.addColorStop(1,color+'00')
 c.globalAlpha=alpha;c.fillStyle=g;c.fillRect(x-r,y-r,r*2,r*2)
}
export function vapour(){
 const fog=document.createElement('canvas'),c=fog.getContext('2d'),field=makeCloud()
 const noisy=(x,y)=>field[((y&511)<<9)+(x&511)]
 let image
 return (ctx,w,h,x0,y0,t,opening)=>{
  const l=Math.max(w,h),scale=Math.min(1,640/l)
  const width=Math.round(w*scale),height=Math.round(h*scale)
  if(width!==fog.width||height!==fog.height||!image){
   fog.width=width;fog.height=height
   image=c.createImageData(width,height)
  }
  const motion=opening?1+t:t,k=motion*170,u=x0*scale,v=y0*scale
  const edge=Math.hypot(Math.max(u,width-u),Math.max(v,height-v))
  const radius=opening?edge*(1.68*t-.32):edge*(.013+1.55*Math.pow(t,1.8))
  const warp=1.08/(.55+.55*motion)
  const softness=opening?edge*.34:Math.max(radius*.29,5)
  const clear=opening?ramp(0,.16,t):0,falloff=1-ramp(.72,1,t)
  const cover=ramp(.84,1,t),heat=opening?.62*clear:1-ramp(.56,1,t)
  const lift=opening?.83:1-ramp(.4,1,t)*.17
  const pixels=image.data
  let j=0
  for(let y=0;y<height;y++){
   const dy=y-v,b=dy*warp+253
   for(let x=0;x<width;x++){
    const dx=x-u,d=Math.sqrt(dx*dx+dy*dy)
    const a=dx*warp+196
    const wobble=noisy(a*.64+k*.42,b*.63-19-k*.13)
    const curl=noisy(a*.84+wobble*86,b-k*.36+53*wobble)
    const n=noisy(a+curl*65-k*.24,b+wobble*66+curl*42+k*.57)
    const plume=.55*wobble+.84*curl+.57*n
    const dist=(radius-d+(opening?edge*.37:radius*.43)*plume)/softness
    const density=ramp(-1,1,dist)
    const alpha=opening?(1-density*clear)*falloff:mix(density,1,cover)
    if(alpha<.003){pixels[j+3]=0;j+=4;continue}
    const light=unit(.48+n*.58+plume*.54)
    const ridge=unit(1-Math.abs(dist-.24)*.65)
    const hot=ridge*ridge*heat
    const glint=light*light
    pixels[j++]=13+lift*(89*glint+34*light)+hot*(26+glint*82)
    pixels[j++]=19+lift*(109*glint+34*light)+hot*(58+glint*93)
    pixels[j++]=30+lift*(119*glint+26*light)+hot*(94+glint*102)
    pixels[j++]=255*alpha
   }
  }
  c.putImageData(image,0,0)
  ctx.globalCompositeOperation='source-over'
  ctx.globalAlpha=1
  ctx.drawImage(fog,0,0,w,h)
 }
}
function painter(canvas){
 const c=canvas.getContext('2d'),rnd=random(5371),mist=vapour()
 const stars=Array.from({length:520},()=>[rnd(),rnd(),rnd(),rnd()])
 const sparks=Array.from({length:490},()=>[rnd()*tau,rnd(),rnd(),rnd(),rnd()])
 const layer=document.createElement('canvas'),ink=layer.getContext('2d')
 let w,h,s,px,py,fade
 function feather(v){
  if(layer.width!==v.videoWidth||layer.height!==v.videoHeight||!fade){
   layer.width=v.videoWidth;layer.height=v.videoHeight
   fade=ink.createLinearGradient(0,0,0,layer.height)
   for(const [t,a] of [[0,0],[.018,.12],[.068,.90],[.085,1],[.93,1],[.98,.20],[1,0]])fade.addColorStop(t,'rgba(0,0,0,'+a+')')
  }
  ink.globalCompositeOperation='copy'
  ink.drawImage(v,0,0)
  ink.globalCompositeOperation='destination-in'
  ink.fillStyle=fade;ink.fillRect(0,0,layer.width,layer.height)
  return layer
 }
 const resize=()=>{
  const width=canvas.clientWidth,height=canvas.clientHeight
  const dpr=Math.min(devicePixelRatio||1,1.6,1930/width,1930/height)
  const lastX=px/w,lastY=py/h
  w=canvas.width=Math.max(1,Math.round(width*dpr))
  h=canvas.height=Math.max(1,Math.round(height*dpr))
  if(Number.isFinite(lastX)){px=w*lastX;py=h*lastY}
  s=Math.min(w,h)
 }
 function embers(progress,originX,originY,fade){
  c.globalCompositeOperation='lighter'
  c.lineCap='round'
  for(const [theta,offset,speed,q,z] of sparks){
   const t=unit((progress-offset*.46)*1.48)
   if(!t||t===1)continue
   const angle=theta+q*.21*t
   const r=(.8+speed*1.52)*t*t
   const dx=Math.cos(angle)*r*w*.64,dy=Math.sin(angle)*r*h*.77
   const x=originX+dx+(z-.5)*s*.065,y=originY+dy
   if(x<-2||x>w+2||y<-2||y>h+2)continue
   c.strokeStyle=z>.77?'#ffda94':z>.28?'#cbe7ff':'#77bff5'
   c.globalAlpha=fade*Math.sin(Math.PI*t)*(.28+.68*z)
   c.lineWidth=(.45+q*q*1.8)*Math.max(1,s/850)
   c.beginPath();c.moveTo(x,y);c.lineTo(x-dx*(.007+q**4*.084),y-dy*(.007+q**4*.084));c.stroke()
  }
  c.globalAlpha=1;c.globalCompositeOperation='source-over'
 }
 function paint(v,f){
  const near=ramp(1,70,f),turn=ramp(23,64,f),fire=ramp(68,86,f)
  const angle=ramp(15,57,f)
  const width=mix(.80*s,Math.min(2.68*h,4.12*w),near)+fire*.13*s
  const height=width*9/16
  const aim=mix(.742,.613,angle)-.012*ramp(88,104,f)
  const x=w*(.49+.13*Math.sin(Math.PI*turn))-width*aim
  const y=h*mix(.51,.438,near)-height*mix(.51,.348,near)
  const power=ramp(76,105,f)
  px=x+width*(.611-.023*ramp(88,106,f))
  py=y+height*.435
  c.globalCompositeOperation='source-over';c.globalAlpha=1
  c.fillStyle='#03060c';c.fillRect(0,0,w,h)
  c.globalCompositeOperation='lighter'
  glow(c,w*.48,h*.435,s*.79,.29,'#33567b')
  glow(c,w*.60,h*.57,s*.65,.115,'#5099cb')
  for(const [a,b,k,j] of stars){
   const m=1+near*(.17+k*.49)
   const xx=w*(.5+(a-.5)*m),yy=h*(.5+(b-.5)*m)-f*(.13+j*.24)
   c.fillStyle=k>.4?'#e3effc':'#c1defa'
   c.globalAlpha=(.10+k*.67)*(.48+.52*Math.sin(j*4+f*.024)**2)
   const r=(.42+j**3*1.65)*Math.max(1,s/840)
   c.fillRect(xx,yy,r,r)
  }
  c.save()
  c.globalAlpha=.76+.24*ramp(0,20,f)
  c.globalCompositeOperation='screen'
  c.drawImage(feather(v),x,y,width,height)
  c.restore()
  const gaze=ramp(60,71,f)*(1-ramp(90,98,f))
  if(gaze>0){
   for(const sign of [-1,1]){
    const ex=px+width*(sign*.0355+.001),ey=y+height*.345
    glow(c,ex,ey,width*.048,gaze*(.33+.43*fire),'#80caff')
    glow(c,ex,ey,width*.014,gaze*.63,'#f5fcff')
    glow(c,px+sign*width*.013,py,width*(.023+fire*.052),fire*.76,'#64c1ff')
   }
  }
  if(f>76){
   mist(c,w,h,px,py,power,false)
   const energy=ramp(76,85,f)*(1-ramp(85,99,f))
   c.globalCompositeOperation='lighter'
   glow(c,px,py,s*(.08+power*.53),energy*.62,'#80c9fc')
   glow(c,px,py,s*(.025+power*.16),energy*.82,'#effaff')
   embers(power,px,py,1-ramp(.65,1,power))
  }
  c.globalCompositeOperation='source-over';c.globalAlpha=1
 }
 function reveal(t){
  c.clearRect(0,0,w,h)
  mist(c,w,h,px,py,t,true)
  embers(.4+t*.65,px,py,(1-t)*.66*ramp(0,.14,t))
 }
 resize()
 return {paint,reveal,resize}
}

export function entrance(player,still){
 const root=document.documentElement,gate=document.getElementById('arrival')
 const canvas=gate.querySelector('canvas'),skip=document.getElementById('skip-intro')
 const replay=document.getElementById('replay21')
 let stop
 function returnHome(){
  const mist=vapour(),ctx=canvas.getContext('2d')
  const y=Number(root.dataset.portalY)
  const clean=new AbortController()
  let raf,stamp
  function finish(){
   cancelAnimationFrame(raf)
   clearTimeout(window.failOpen)
   clean.abort()
   portalSound('')
   root.classList.remove('homecoming')
   root.style.removeProperty('--portal-fog')
   delete root.dataset.portalY
   gate.dataset.phase='done'
   canvas.width=canvas.height=1
   stop=null
  }
  function tick(now){
   if(still()||document.hidden||!root.classList.contains('homecoming'))return finish()
   if(!stamp){
    stamp=now
    const ratio=Math.min(1,1024/Math.max(innerWidth,innerHeight))
    canvas.width=Math.round(innerWidth*ratio)
    canvas.height=Math.round(innerHeight*ratio)
    portalSound('open')
   }
   const t=unit((now-stamp)/920)
   if(t===1)return finish()
   const w=canvas.width,h=canvas.height
   ctx.clearRect(0,0,w,h)
   mist(ctx,w,h,w/2,h*y,t,true)
   gate.dataset.phase='dissolve'
   raf=requestAnimationFrame(tick)
  }
  stop=finish
  for(const type of ['pagehide','wheel','touchmove','keydown','resize']){
   window.addEventListener(type,finish,{signal:clean.signal,passive:true})
  }
  raf=requestAnimationFrame(tick)
 }
 function start(){
  if(still()){
   root.classList.remove('entering');player.sync();return
  }
  clearTimeout(window.failOpen)
  stop?.()
  gate.dataset.phase='loading'
  root.classList.remove('returning')
  root.classList.add('entering')
  player.sync()
  const previous=document.activeElement
  const film=Object.assign(document.createElement('video'),{muted:true,defaultMuted:true,autoplay:false,playsInline:true,preload:'auto',disableRemotePlayback:true})
  const clean=new AbortController()
  const on=(target,event,fn,options={})=>target.addEventListener(event,fn,{...options,signal:clean.signal})
  let raf=0,over=false,started=false,uncovered=false,timer,fx,stamp=0,finalFrame=-1
  const endMovie=()=>{film.pause();film.removeAttribute('src');film.load()}
  const showSite=()=>{
   if(uncovered)return
   uncovered=true
   endIntro(finalFrame<105)
   gate.dataset.phase='opening'
   root.classList.remove('entering')
   player.replay()
   player.sync()
  }
  function done(){
   if(over)return
   over=true
   clearTimeout(timer);cancelAnimationFrame(raf)
   clean.abort()
   endMovie()
   root.classList.remove('revealing')
   showSite()
   gate.dataset.phase='done'
   canvas.width=canvas.height=1
   if(document.activeElement===skip)skip.blur()
   if(previous===replay&&scrollY<10)replay.focus({preventScroll:true})
   stop=null
  }
  stop=done
  on(skip,'click',done)
  on(document,'keydown',e=>{
   if(e.target.closest?.('#sound')&&['Enter',' '].includes(e.key))return
   if(['Escape','Enter',' ','PageDown','ArrowDown','End'].includes(e.key))done()
  })
  on(window,'wheel',done,{passive:true})
  on(window,'touchmove',done,{passive:true})
  on(window,'hashchange',done)
  on(window,'pagehide',done)
  on(window,'ad:motion',()=>{if(still())done()})
  on(document,'visibilitychange',()=>{if(document.hidden)done()})
  on(window,'resize',()=>{fx?.resize();finalFrame=-1})
  on(film,'error',done)
  timer=setTimeout(done,2200)
  function tick(now){
   if(over)return
   try{
    if(stamp){
     const t=unit((now-stamp)/960)
     if(t===1){done();return}
     fx.reveal(t)
    }else if(film.readyState>=2){
     const frame=Math.min(105,Math.round(film.currentTime*24))
     if(frame!==finalFrame){
      gate.dataset.phase=frame<58?'approach':frame<77?'look':frame<105?'breath':'covered'
      fx.paint(film,frame)
      score('arrival',frame)
      finalFrame=frame
     }
     if(frame>=105){
      film.pause()
      stamp=now+115
      root.classList.add('revealing')
      showSite()
     }
    }
    raf=requestAnimationFrame(tick)
   }catch(e){done();console.warn('Intro playback ended early',e)}
  }
  on(film,'playing',()=>{
   if(started||over)return
   started=true
   clearTimeout(timer)
   timer=setTimeout(done,6100)
   raf=requestAnimationFrame(tick)
  })
  film.src='media/gaze.mp4'
  film.playbackRate=1.32
  openingAudio().then(()=>{if(!over)film.play().catch(done)})
  fx=painter(canvas)
 }
 replay.addEventListener('click',start)
 if(root.classList.contains('homecoming'))returnHome()
 else if(root.classList.contains('entering'))start()
}
