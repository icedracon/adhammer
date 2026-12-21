import {eyes} from './eye-track.js'

const unit=x=>Math.min(1,Math.max(0,x))
const ease=x=>(x=unit(x),x*x*(3-2*x))
function gaze(clip,f){
 const row=eyes[clip],j=Math.floor(f/4),a=row?.[j],b=row?.[j+1]||a
 if(!a||!b)return
 return a.slice(0,b.length).map((v,k)=>v+(b[k]-v)*(f/4-j))
}
function iris(c,mx,my,t,tilt){
 const turn=ease(t/.16)*(1-ease((t-1.02)/.52))
 const light=ease(t/.22)*(1-ease((t-.66)/.92))
 const blink=Math.sin(Math.PI*unit(t/.16))
 c.save()
 c.globalAlpha=light
 const wash=c.createRadialGradient(0,0,1,0,0,55)
 wash.addColorStop(0,'#c1fbff');wash.addColorStop(.28,'#54dfff91');wash.addColorStop(1,'#0085ff00')
 c.fillStyle=wash;c.fillRect(-56,-56,112,112)
 c.rotate(tilt)
 c.beginPath();c.ellipse(0,0,12.7,7.2,0,0,Math.PI*2);c.clip()
 c.fillStyle='#061323';c.fillRect(-14,-9,28,18)
 c.scale(1,1-.81*blink)
 c.beginPath();c.ellipse(0,0,13,7.2,0,0,Math.PI*2);c.clip()
 c.fillStyle='#edfdff';c.fillRect(-14,-9,28,18)
 c.rotate(-tilt)
 c.translate(mx*turn*6,my*turn*3.8)
 const rim=c.createRadialGradient(0,0,1,0,0,7.8)
 rim.addColorStop(0,'#033252');rim.addColorStop(.42,'#119ac2');rim.addColorStop(.86,'#51e3ff');rim.addColorStop(1,'#d8ffff')
 c.fillStyle=rim;c.beginPath();c.arc(0,0,7.8,0,Math.PI*2);c.fill()
 c.fillStyle='#06112b';c.beginPath();c.ellipse(0,0,2.4,6.8,.08,0,Math.PI*2);c.fill()
 c.fillStyle='white';c.beginPath();c.arc(2,-2.5,1.75,0,Math.PI*2);c.fill()
 c.restore()
}
export function attention(stage){
 const eye=document.createElement('canvas')
 eye.id='glance';eye.width=312;eye.height=148
 const c=eye.getContext('2d')
 stage.append(eye)
 let request=null,elapsed=-1,prior
 function end(){eye.hidden=true;request=null;elapsed=-1}
 end()
 addEventListener('ad:look',e=>{
  request=e.detail;elapsed=-1;prior=null
 })
 addEventListener('ad:look-end',end)
 addEventListener('ad:motion',end)
 function draw(name,f,x,y,size){
  if(!request)return
  const point=gaze(name,f)
  // No playback interruption. If the eyes are closed the first visible frame takes the cue.
  if(!point){eye.hidden=true;prior=null;return}
  if(elapsed<0)elapsed=0
  if(prior?.name===name)elapsed+=Math.max(0,f-prior.f)/24
  prior={name,f}
  if(elapsed>1.58){end();return}
  const s=size/1280
  const x0=x+s*point[0],y0=y+s*point[1]
  eye.hidden=false
  eye.style.transform='translate3d('+(x0-156*s)+'px,'+(y0-74*s)+'px,0) scale('+s+')'
  c.clearRect(0,0,312,148)
  for(let i=0;i<point.length;i+=2){
   const dx=point[i]-point[0],dy=point[i+1]-point[1]
   const angle=Math.atan2(request.y-y0-dy*s,request.x-x0-dx*s)
   c.save();c.translate(156+dx,74+dy)
   iris(c,Math.cos(angle),Math.sin(angle),elapsed,i?.23:-.49)
   c.restore()
  }
 }
 return draw
}
