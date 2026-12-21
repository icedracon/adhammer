import {makeCloud} from './arrival.js'

const W=1672,H=941,tau=2*Math.PI
const clamp=x=>Math.max(0,Math.min(1,x))
const ramp=(a,b,f)=>{const t=clamp((f-a)/(b-a));return t*t*(3-2*t)}
const envelope=(a,b,c,d,t)=>ramp(a,b,t)*ramp(d,c,t)
const frac=x=>x-Math.floor(x)
function sheet(w,h){
 const el=document.createElement('canvas')
 el.width=w;el.height=h
 return el.getContext('2d')
}
function bloom(c,x,y,rx,ry,alpha,tint='#7fcaff'){
 if(alpha<=0)return
 c.save();c.translate(x,y);c.scale(rx,ry)
 const g=c.createRadialGradient(0,0,0,0,0,1)
 g.addColorStop(0,tint);g.addColorStop(.38,tint+'6a');g.addColorStop(1,tint+'00')
 c.globalAlpha=alpha;c.fillStyle=g;c.fillRect(-1,-1,2,2);c.restore()
}
function bank(){
 const c=sheet(256,192),field=makeCloud(),a=c.createImageData(256,192)
 for(let i=0;i<256*192;i++){
  const x=i%256,y=i>>8
  const distance=Math.hypot((x-128)/128,(y-96)/96)
  const n=field[(y*2+62)*512+x*2]
  a.data.set([184,222,255,255*ramp(1,.24,distance)*clamp(.39+1.3*n)],i*4)
 }
 c.putImageData(a,0,0)
 return c.canvas
}
function rockMask(rocks){
 const base=sheet(1000,570),m=sheet(1000,570)
 base.scale(1000/W,570/H)
 base.fill(new Path2D(rocks),'evenodd')
 m.filter='blur(9px)'
 m.drawImage(base.canvas,0,0)
 const a=m.getImageData(0,0,1000,570),field=makeCloud()
 for(let y=240;y<430;y++)for(let x=0;x<600;x++){
  const i=(y*1000+x)*4+3
  const n=field[(y&511)*512+(x&511)]
  const v=a.data[i]/255
  a.data[i]=255*ramp(.18,1,v+(n-.15)*v*(1-v)*1.7)
 }
 for(let i=3;i<a.data.length;i+=4)a.data[i]=255-a.data[i]
 m.putImageData(a,0,0)
 return m.canvas
}

// Branches follow the cracks on the painted shelf. Each delay is measured in video frames.
const veins=[
 [0,715,588,781,589,803,595,846,597,861,604,888,608,935,606,980,616,1030,613,1069,603,1098,600,1122,607,1177,607,1214,609,1257,605,1281,600,1304,599,1347,588,1386,587,1410,576,1425,575,1454,569,1501,552],
 [4,781,589,763,583,752,571,716,568,695,560,658,559],
 [8,846,597,872,588,898,585,924,573,980,566,999,557,1064,554,1106,546],
 [10,888,608,864,620,826,627,801,639,774,644,755,653],
 [17,980,616,962,631,936,633,905,646,887,648],
 [21,1030,613,1035,626,1058,633,1056,642,1111,646,1150,653,1208,647,1256,642,1307,639,1351,633,1383,633,1422,623,1460,616,1506,615],
 [26,1098,600,1115,584,1156,577,1173,562,1253,551,1277,539,1320,537],
 [32,1177,607,1190,611,1180,619,1192,625,1192,633,1208,647],
 [37,1257,605,1270,616,1257,624,1267,637,1256,642,1246,650,1255,659,1244,664,1208,673],
 [39,1281,600,1271,589,1274,582,1252,578,1243,566,1248,557,1228,553],
 [40,1281,600,1287,613,1300,617,1314,617,1339,628],
 [44,1347,588,1357,600,1348,605,1370,618,1383,633],
 [49,1410,576,1430,583,1443,589,1415,602,1422,611,1405,619,1422,623],
 [53,1443,589,1489,588,1524,595,1555,591]
].map(([delay,x,y,...nodes],index)=>{
 const path=new Path2D()
 path.moveTo(x,y)
 let length=0
 for(let i=0;i<nodes.length;i+=2){
  const dx=nodes[i]-x,dy=nodes[i+1]-y,n=Math.ceil(Math.hypot(dx,dy)/5)
  for(let j=1;j<=n;j++)path.lineTo(x+j*dx/n,y+j*dy/n+(j===n?0:1.5*Math.sin(j*5.4+i*23)))
  length+=Math.hypot(dx,dy);x+=dx;y+=dy
 }
 return {path,length,delay,weight:index===0||index===5?1.5:1}
})
function freeze(c,age,intensity){
 const power=envelope(0,13,54,134,age)*intensity
 if(!power)return
 c.save();c.globalCompositeOperation='lighter';c.lineCap='round'
 const head=715+Math.min(810,age*14)
 bloom(c,head,598,176,51,.57*power)
 bloom(c,1090,607,495,96,.28*power)
 for(const {path,length,delay,weight} of veins){
  const t=age-delay
  if(t<=0)continue
  const l=t*14
  c.setLineDash(l<length*1.17?[l,1200]:[])
  for(const [width,color,opacity] of [[15,'#148dff',.16],[4.5,'#3fbaff',.49],[1.45,'#defaff',.96]]){
   c.globalAlpha=power*opacity*weight*.67
   c.strokeStyle=color;c.lineWidth=width*weight;c.stroke(path)
  }
  if(l<length+100){
   c.setLineDash([60,1200]);c.lineDashOffset=60-l
   c.globalAlpha=power;c.lineWidth=2.4;c.strokeStyle='#f4feff';c.stroke(path)
  }
 }
 c.restore()
}

const skyCut=new Path2D('M0 0H1672V180L1567 130Q1362 46 1267 110Q1414 58 1477 201L1492 290L1427 330L1390 331Q1222 199 1141 230Q1293 204 1219 349L1003 374L853 365L730 397L0 380Z')
function lights(c,f,slumber,awake){
 if(!slumber&&!awake)return
 c.save()
 if(slumber){
  const shade=c.createLinearGradient(0,110,0,643)
  shade.addColorStop(0,'#020815e6');shade.addColorStop(.54,'#040c20a9');shade.addColorStop(1,'#07102400')
  c.fillStyle=shade;c.globalAlpha=slumber;c.fillRect(0,0,W,650)
 }
 if(awake){
  c.clip(skyCut)
  c.globalCompositeOperation='lighter'
  bloom(c,1125,182,558,254,awake*.26,'#52e9ee')
  const ribbon=c.createLinearGradient(0,0,0,-195)
  ribbon.addColorStop(0,'#75fcef00');ribbon.addColorStop(.055,'#83f4ef')
  ribbon.addColorStop(.32,'#28b3d88a');ribbon.addColorStop(.76,'#5d74fc3b');ribbon.addColorStop(1,'#4c47d000')
  c.fillStyle=ribbon
  for(let n=0;n<2;n++){
   for(let i=0;i<485;i++){
    const k=i/485,phase=k*13+f*.021+n*5
    const x=537+960*k+32*Math.sin(phase)
    const y=320+56*n-217*k+42*Math.sin(phase*.63)+18*Math.sin(phase*2.1)
    const ray=.63+.32*Math.sin(phase*5.3)+.11*Math.sin(i*1.73)
    c.save();c.translate(x,y);c.transform(1,0,-.31,.66+ray*.61,0,0)
    c.globalAlpha=awake*(.052+ray*.135)*Math.sin(k*Math.PI)**2*(n?.76:1)
    c.fillRect(-3,-195,6,195);c.restore()
   }
  }
 }
 c.restore()
}

export function climate(range,stage,rocks,track){
 const c=sheet(1,1),sky=document.getElementById('atmosphere')
 const air=c.canvas
 air.id='weather'
 range.insertBefore(air,range.firstChild)
 const body=sheet(1,1)
 body.canvas.id='crossing'
 stage.append(body.canvas)
 let g,cloud,mask,painted=false,crossing=false
 function layout(geo){
  g=geo
  const scale=Math.min(1,g.W*1.32/W)
  for(const ctx of [c,body]){
   ctx.canvas.width=Math.round(W*scale);ctx.canvas.height=Math.round(H*scale)
   ctx.setTransform(scale,0,0,scale,0,0)
  }
  Object.assign(body.canvas.style,{left:g.left+'px',top:g.top+'px',width:g.W+'px',height:g.H+'px'})
  sky.style.opacity=''
  range.style.removeProperty('--wind')
 }
 function mist(ctx,x,y,rx,ry,angle,amount){
  if(amount<.002)return
  cloud??=bank()
  ctx.save();ctx.translate(x,y);ctx.rotate(angle)
  ctx.globalAlpha=clamp(amount);ctx.drawImage(cloud,-rx,-ry,2*rx,2*ry)
  ctx.restore()
 }
 function frost(f,pose,power){
  freeze(c,f-40,power)
  const k=envelope(17,31,51,88,f)*power
  if(!k)return
  const x0=(pose[0]+pose[2]*758/1280-g.left)*W/g.W
  const y0=(pose[1]+pose[2]*282/1280-g.top)*H/g.H
  for(let i=0;i<52;i++){
   const a=frac(i*.618)
   const u=(f-16-31*a)/26
   if(u<0||u>=1.28)continue
   const t=Math.min(1,u),x=x0+(715-x0)*t-58*Math.sin(t*3.14)
   const y=y0+(586-y0)*t**1.4
   const p=k*ramp(1.28,.71,u)
   const q=Math.sin(i*17+t*6)
   mist(c,x+q*38*t,y+q*13*t,17+94*t,7+61*t,1.82-1.9*t*t+q*.35,.19*p)
   c.fillStyle='#cfedff';c.globalAlpha=p*.84;c.fillRect(x+54*q*t,y+q*15,1.5,2.2)
  }
  bloom(c,715,587,168,48,.68*k*ramp(33,47,f))
 }
 function wake(t){
  const out=t<190
  const intensity=envelope(16,57,295,352,t)
  if(!intensity)return
  for(let i=0;i<16;i++){
   const x=108+48*i
   const y=552+56*Math.sin(i*1.82)
   mist(c,x+.32*t,y,260,56,.12*Math.sin(i+t*.03),.17*intensity)
  }
  c.save();c.globalCompositeOperation='destination-out'
  for(let i=0;i<=54;i+=4){
   const [x,y,l]=track(Math.max(0,t-i))
   bloom(c,x,y,200*l,116*l,.86*(1-i/58))
  }
  c.restore()
  for(let i=0;i<47;i+=2){
   const [x,y,l]=track(Math.max(0,t-i)),age=i/47
   const push=(37+100*Math.sin(age*2.17))*l
   for(const dir of [-1,1]){
    const twist=.29*Math.sin((t-i)*.12+dir)+dir*age*.17
    mist(c,x+(out?1:-1)*age*76,y+dir*push,130*l,26+18*age,twist,.17*intensity*(1-age))
   }
  }
 }
 function eddy(x,y,t,start,end,returning){
  const age=(t-start)/(end-start),k=envelope(0,.3,.64,1,age)
  if(!k)return
  const spin=returning?1-age:age
  bloom(c,x,y,150,93,.21*k)
  for(let i=0;i<37;i++){
   const u=frac(i*.386+spin*1.12),a=i*2.4+u*1.7
   const dx=136*u*Math.cos(a),dy=86*u*Math.sin(a)-24*u
   mist(c,x+dx,y+dy,44+81*u,25+28*u,a+.7,.27*k*(1-u))
  }
  c.save();c.globalCompositeOperation='lighter';c.strokeStyle='#ace5ff'
  for(let i=0;i<152;i++){
   const u=frac(i*.721+spin*1.35),a=i*2.4+.75*u
   const r=Math.pow(u,.81)*(65+135*frac(i*.566))
   const dx=Math.cos(a)*r,dy=Math.sin(a)*r*.61-27*u*u
   c.globalAlpha=k*Math.sin(Math.PI*u)*.83;c.lineWidth=.7+frac(i*.216)*1.5
   c.beginPath();c.moveTo(x+dx,y+dy);c.lineTo(x+dx*1.045+1,y+dy*1.045);c.stroke()
  }
  c.restore()
 }
 function pass(v,t,pose,pan,lift){
  const fade=envelope(45,63,251,269,t)
  if(!fade||v.readyState<2){
   if(crossing){body.clearRect(0,0,W,H);body.canvas.style.opacity=0}
   crossing=false;return
  }
  mask??=rockMask(rocks)
  crossing=true
  const [x,y,size,alpha]=pose
  const l=(x-g.left-pan)*W/g.W,top=(y-g.top-lift)*H/g.H
  const w=size*W/g.W,h=size*.5625*H/g.H
  body.save();body.clearRect(0,0,W,H)
  body.drawImage(v,l,top,w,h)
  body.globalCompositeOperation='destination-in'
  const edge=body.createLinearGradient(l,0,l+w,0)
  edge.addColorStop(0,'transparent');edge.addColorStop(.07,'black')
  edge.addColorStop(.93,'black');edge.addColorStop(1,'transparent')
  body.fillStyle=edge;body.fillRect(0,0,W,H)
  // Leave the bridge only under the cover of the returning head's vapour.
  body.globalCompositeOperation='destination-out'
  body.globalAlpha=ramp(223,209,t)
  body.drawImage(mask,0,0,W,H)
  body.globalAlpha=1
  for(const [cx,cy,start,end] of [[610,548,75,145],[423,565,99,152],[415,566,203,235],[597,521,222,253]]){
   const a=envelope(start,start+11,end-12,end,t)
   if(!a)continue
   bloom(body,cx,cy,85,80,.83*a)
   for(let i=0;i<11;i++){
    const angle=i*2.4+t*.066
    mist(body,cx+Math.cos(angle)*51,cy+Math.sin(angle)*49,77,38,angle,.32*a)
   }
   eddy(cx,cy,t,start,end,start>190)
  }
  body.restore()
  body.canvas.style.opacity=fade*alpha
  body.canvas.style.transform='translate3d('+pan+'px,'+lift+'px,0)'
  pose[3]=alpha*(1-fade)
 }
 function paint(v,f,t,pose,pan,lift){
  const name=v.dataset.clip
  const rest=name==='dream'?1:name==='settle'?ramp(54,163,f):name==='rise'?ramp(90,4,f):
   name==='lie-down'?.64*ramp(84,174,f):name==='lie-up'?.64*ramp(95,0,f):0
  const awake=name==='rise'?envelope(15,92,115,184,f):name==='lie-up'?.63*envelope(24,87,102,178,f):0
  const breath=name==='breathe'||name==='listen'
  if(painted)c.clearRect(0,0,W,H)
  painted=!!(t||breath||rest||awake)
  sky.style.opacity=rest?String(.94-.58*rest):''
  range.style.setProperty('--wind',String(1-rest))
  if(!painted&&!crossing)return
  c.save()
  lights(c,f,rest,awake)
  if(breath)frost(f,pose,name==='listen'?.43:1)
  wake(t)
  pass(v,t,pose,pan,lift)
  c.restore()
 }
 return {layout,paint}
}
