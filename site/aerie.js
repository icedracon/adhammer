import {climate} from './climate.js'
import {ward} from './ward.js'
const clamp=x=>Math.min(1,Math.max(0,x))
const smooth=(a,b,x)=>{const t=clamp((x-a)/(b-a));return t*t*(3-2*t)}
const mix=(a,b,p)=>a+(b-a)*p
const blend=(a,b,p)=>a.map((v,i)=>mix(v,b[i],p))
const IW=1672,IH=941
const surface=[1120,598]
const coil=657/1280,stretch=517/1280
// The arch and near cliff are silhouettes in the original landscape's pixel space.
const rocks='M-3000 -3000H5000V5000H-3000Z M0 574L74 541 134 523Q253 464 363 505L492 570 516 606 418 618Q388 511 272 530Q203 540 188 611L201 682 98 651 0 619Z M576 590L609 578 608 560 679 546 741 538 760 524 805 523 820 514 910 512 942 519 1058 514 1147 504 1240 478 1372 439 1461 343 1645 264 1750 240 1750 1200 807 1200 667 760 614 696Z'
// Each key locates a point of the filmed animal inside the painted valley, before projection.
const flight=[
 [0,1070,338,1,955,360],[18,1060,312,.99,911,355],[40,944,336,.95,625,307],
 [61,777,409,.86,357,289],[85,632,480,.78,311,306],[111,481,558,.68,329,312],
 [134,369,579,.60,330,309],[152,310,585,.52,341,311],[170,265,583,.48,318,310],
 [185,247,579,.47,315,310],[202,265,578,.46,360,322],[220,385,581,.53,466,336],
 [239,639,512,.7,767,276],[253,794,389,.82,865,327],[264,855,324,.86,745,330],
 [278,912,343,.84,543,327],[298,964,353,.88,612,341],
 [317,1004,336,.96,839,348],[343,1053,316,.99,941,351],[369,1068,335,1,955,360]
]
function curve(path,t){
 const i=path.findIndex(k=>k[0]>=t)
 if(i<1)return path[i<0?path.length-1:0].slice(1)
 const b=path[i-1],c=path[i],a=path[i-2]||b,d=path[i+1]||c
 const u=(t-b[0])/(c[0]-b[0]),s=1-u
 return b.slice(1).map((v,j)=>{
  const n=j+1
  return v+u*u*(3-2*u)*(c[n]-v)+u*s*(c[0]-b[0])*(s*(c[n]-a[n])/(c[0]-a[0])-u*(d[n]-v)/(d[0]-b[0]))
 })
}
export function valley(stage){
 const range=document.getElementById('range')
 const canvas=document.getElementById('ice'),c=canvas.getContext('2d')
 const reflection=document.createElement('canvas'),r=reflection.getContext('2d')
 reflection.id='reflection'
 const spill=document.createElement('div')
 spill.id='spill'
 range.append(reflection,spill)
 const weather=climate(range,stage,rocks,t=>curve(flight,t))
 const seal=ward(stage)
 let geo,pan,lift,alive=false
 function layout({width:w,height:h,limit,center,introBottom=0}){
  const mobile=w<=670
  const W=mobile?Math.max(w*1.38,Math.min(690,w*1.62)):w
  const H=mobile?Math.min(w*1.08,Math.max(h*.47,W*.54)):Math.max(.78*h,Math.min(w*.565,h*.963))
  const s=mobile?Math.min(limit,1.16*w):Math.min(w*.91,h*.992)
  const baseY=mobile?Math.min(center+s*.229,h*.71):h*.648
  const top=baseY-H*surface[1]/IH
  const left=mobile?Math.max(w-W,.535*w-W*surface[0]/IW):0
  const baseX=left+W*surface[0]/IW
  const clearance=mobile?0:clamp((introBottom/h-.51)/.105)*h*.072
  geo={w,h,W,H,s,baseX,baseY,top,left,mobile,clearance}
  Object.assign(range.style,{width:W+'px',height:H+'px',top:top+'px',left:left+'px'})
  const cw=Math.min(W*.68,s*1.05),ch=Math.min(H*.35,s*.36)
  Object.assign(canvas.style,{width:cw+'px',height:ch+'px',left:(baseX-left-cw/2)+'px',top:(baseY-top-ch/2)+'px'})
  reflection.style.cssText=canvas.style.cssText
  canvas.width=reflection.width=720;canvas.height=reflection.height=210
  geo.cw=cw;geo.ch=ch;pan=null
  alive=false;spill.style.opacity=0
  weather.layout(geo)
  seal.layout(geo)
  camera(0)
 }
 function camera(t){
  const {W,H,left,top}=geo
  const dx=-left*smooth(22,117,t)*(1-smooth(228,338,t))
  const dy=geo.clearance*smooth(37,91,t)*(1-smooth(225,309,t))
  if(pan!==dx||lift!==dy){
   pan=dx;lift=dy
   range.style.transform='translate3d('+dx+'px,'+dy+'px,0)'
  }
 }
 function ice(v,pose,floor,contact,impact){
  if(contact<=.001&&!alive)return
  alive=contact>.001
  c.setTransform(1,0,0,1,0,0);c.clearRect(0,0,720,210)
  r.setTransform(1,0,0,1,0,0);r.clearRect(0,0,720,210)
  if(!alive)return
  const [x,y,size]=pose,{baseX,baseY,cw,ch}=geo
  const long=floor===stretch
  const width=size*(long ? .395:.239)
  const cx=x+size*(long ? .537:.711)
  const ground=y+size*floor
  c.save()
  c.setTransform(720/cw,0,0,210/ch,360,105)
  c.translate(cx-baseX,ground-baseY)
  function pool(ox,oy,rx,ry,a,inner,outer){
   c.save();c.translate(ox,oy);c.scale(rx,ry)
   const gradient=c.createRadialGradient(0,0,0,0,0,1)
   gradient.addColorStop(0,inner);gradient.addColorStop(.57,outer);gradient.addColorStop(1,outer+'00')
   c.globalAlpha=a*contact;c.fillStyle=gradient;c.fillRect(-1,-1,2,2)
   c.restore()
  }
  pool(0,-width*.11,width*1.38,width*.46,.37,'#7ac4ff','#487dbc')
  pool(0,-width*.012,width*1.10,width*(long ? .085:.144),.79,'#01050c','#020916')
  pool(-width*.078,-width*.017,width*.78,width*(long ? .033:.061),.86,'#010711','#030911')
  if(v.readyState>=2){
   r.save()
   r.setTransform(720/cw,0,0,210/ch,360,105)
   r.translate(cx-baseX,ground-baseY)
   r.beginPath();r.rect(-cw,0,cw*2,ch);r.clip()
   r.scale(1,-.25);r.globalAlpha=.39*contact
   r.drawImage(v,x-cx,y-ground,size,size*9/16)
   r.restore()
  }
  if(impact>0&&impact<1){
   const k=1-(1-impact)**2
   c.globalCompositeOperation='lighter'
   for(let i=0;i<72;i++){
    const dir=(i%2?1:-1),u=(i*.61803)%1,q=(i*.357)%1
    const px=dir*width*(.31+q*.4+k*(.22+u*.53))
    const py=-width*(Math.sin(Math.PI*impact)*(.025+q*u*.17)+u*.016)
    c.fillStyle='#c9eaff';c.globalAlpha=(1-impact)*u*.73
    c.beginPath();c.arc(px,py,.4+q*.8,0,Math.PI*2);c.fill()
   }
  }
  c.restore()
 }
 function place(v,f,first){
  const name=v.dataset.clip
  const {w,W,H,s,left,top,baseX,baseY,mobile}=geo
  const flying=name==='flight-out'||name==='flight-back'
  const t=flying?(name==='flight-back'?185+f:f):0
  camera(t)
  const hover=[baseX-s*.765,baseY-s*.552,s,.83]
  const wave=Math.sin(Math.PI*clamp(f/(v.duration*24||192)))**2
  let pose=hover,contact=0,impact=0,floor=coil
  if(flying){
   const [x,y,lens,px,py]=curve(flight,t)
   const size=s*lens
   const pxWorld=left+pan+x/IW*W,pyWorld=top+lift+y/IH*H
   const fast=clamp((t-245)/20)*clamp((316-t)/15)
   const air=[pxWorld-px/1280*size,pyWorld-py/1280*size,size,.97-.22*fast]
   pose=blend(hover,air,smooth(0,35,t)*(1-smooth(322,369,t)))
  }else if(name==='wrap'||name==='unwrap'){
   const u=name==='wrap'?f:185+f
   const k=smooth(0,49,u)*smooth(360,289,u)
   const circle=smooth(79,140,u)*smooth(268,204,u)
   const size=mobile?Math.min(s,1.14*w):Math.min(s,w*(.584+.21*circle))
   const axis=baseX+(mobile?0:w*.037)
   pose=blend(hover,[axis-size*820/1280,baseY-size*.538,size,.92],k)
  }else if(['settle','dream','rise'].includes(name)){
   const k=name==='settle'?smooth(3,95,f):name==='rise'?1-smooth(90,182,f):1
   const size=Math.min(s*1.018,W*.887)
   pose=blend(hover,[baseX-size*.716,baseY-size*floor,size,.94],k)
   if(name==='settle'){
    pose[1]-=s*.024*smooth(13,57,f)*(1-smooth(57,104,f))
    contact=smooth(63,107,f);impact=clamp((f-93)/31)
   }else if(name==='rise'){
    contact=1-smooth(92,136,f);impact=clamp((f-102)/40)
   }else contact=1
  }else if(name==='lie-down'||name==='lie-up'){
   floor=stretch
   const down=name==='lie-down',p=down?f:184-f
   const size=Math.min(s*.96,W*.50)
   const k=smooth(0,83,p)
   pose=blend(hover,[baseX-size*.51,baseY-size*floor,size,.93],k)
   pose[1]-=size*.058*smooth(24,84,p)*(1-smooth(100,141,p))
   contact=smooth(90,144,p);impact=clamp((f-(down?127:56))/33)
  }else{
   const breathe=name==='breathe',gaze=name==='gaze',side=name==='listen'
   const size=s*(1+(gaze ? .045:breathe ? .012:-.035)*wave)
   const x=baseX+(mobile ? .02*w:(side ? .032:gaze?-.047:-.012)*w)*wave
   const y=baseY-s*(.552+(gaze?-.016:side ? .026:.012)*wave)
   pose=[x-size*.765,y,size,.83+wave*.06]
   if(breathe&&first){
    const p=smooth(0,45,f)
    pose=blend([baseX-s*.75,baseY-s*.55,s*.87,.78],pose,p)
   }
  }
  const passLight=smooth(69,143,t)*(1-smooth(214,285,t))
  spill.style.opacity=passLight*.84
  if(passLight){
   const [x,y]=curve(flight,t)
   spill.style.transform='translate3d('+(W*x/IW)+'px,'+(H*y/IH)+'px,0) translate(-50%,-50%)'
  }
  ice(v,pose,floor,contact,impact)
  weather.paint(v,f,t,pose,pan,lift)
  seal.paint(name,f,pose)
  return pose
 }
 return {layout,place}
}
