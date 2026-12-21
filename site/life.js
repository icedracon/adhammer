import {idle} from './idle.js'
import {depth} from './depth.js'
import {Reel} from './reel.js'

const query=new URLSearchParams(location.search)
const choice=query.get('act')
const fast=query.get('life')==='fast'
const range=(a,b)=>a+Math.random()*(b-a)
const interval=first=>fast?range(5000,10000):first?range(6900,10900):range(35000,80000)
const mix=(a,b,k)=>a+(b-a)*k
const smooth=x=>{const p=Math.max(0,Math.min(1,x));return p*p*(3-2*p)}
const phone=()=>innerWidth<=760
const period=1000/24
const WRAP_SOURCE='wrap'
const routes={
  flight:{weight:3,clips:['flight-out','flight-back'],cut:[0,184,0,184]},
  away:{weight:2,clips:['flight-out','flight-back'],cut:[0,184,0,184]},
  lie:{weight:3,clips:['lie-down','lie-up'],cut:[0,184,0,184]},
  wrap:{weight:2,clips:[WRAP_SOURCE,'unwrap'],cut:[0,184,0,184]}
}
export const eyes={
  'flight-out':[[0,828,211],[12,782,234],[24,667,255],[36,484,276],[48,325,292],[60,236,298],[72,203,306],[84,207,306],[96,225,305],[120,260,306],[144,263,303],[168,250,302],[184,251,305]],
  'flight-back':[[0,251,305],[6,245,313],[12,263,323],[18,304,337],[24,357,344],[30,439,344],[36,530,335],[42,608,316],[48,684,293],[54,752,280],[60,779,285],[66,772,307],[72,738,332],[78,651,354],[84,546,374],[90,448,379],[96,372,380],[102,331,376],[108,324,368],[114,363,350],[120,429,322],[126,513,289],[132,606,262],[138,675,241],[144,740,222],[156,795,207],[168,814,206],[184,828,211]],
  'lie-down':[[0,828,211],[16,799,268],[32,762,410],[40,780,478],[48,807,514],[56,858,537],[64,925,553],[72,1001,553],[80,1075,537],[88,1115,505],[96,1147,471],[104,1126,452],[112,1090,443],[120,1030,435],[128,980,430],[144,925,429],[160,922,434],[184,922,434]],
  'lie-up':[[0,922,434],[8,922,434],[16,925,425],[24,921,390],[32,916,342],[48,957,293],[64,887,192],[72,897,182],[80,925,170],[88,962,163],[96,999,162],[112,1034,176],[120,1012,182],[128,934,185],[136,868,202],[144,837,209],[160,833,210],[184,828,211]],
  wrap:[[0,828,211],[8,800,233],[16,757,253],[24,707,271],[40,598,300],[48,541,311],[56,480,316],[60,448,311],[68,398,284],[72,386,266],[76,384,246],[80,389,228],[88,420,202],[96,474,186],[108,574,168],[120,683,152],[128,746,146],[136,792,146],[144,819,153],[152,827,163],[164,828,175],[184,828,177]],
  unwrap:[[0,828,178],[16,815,177],[32,677,212],[48,530,255],[56,472,278],[64,422,290],[72,376,277],[80,421,220],[88,508,172],[96,606,178],[104,685,192],[112,761,208],[128,814,214],[144,833,211],[184,828,211]]
}
const tail=[
  [12,350,491,78,38],[16,215,491,93,44],[24,159,491,107,50],[32,134,492,117,49],
  [40,121,489,120,51],[48,113,483,120,53],[56,135,477,106,55],[64,166,495,88,64],
  [72,215,535,103,62],[80,369,578,140,65],[84,465,600,142,66],[88,568,611,121,62],
  [92,672,614,91,63],[96,785,590,79,62],[100,844,564,99,65],[104,878,551,121,57],
  [108,847,533,115,55],[112,804,521,104,55],[116,724,507,99,51],[120,650,494,101,55],
  [124,597,491,97,57],[128,564,498,82,59],[132,552,530,64,68],[136,579,561,73,75],
  [144,643,601,101,65],[152,706,620,118,60],[160,796,634,112,54]
]
const knot=[[62,956,523,93,81],[70,1045,498,104,89],[76,1127,470,108,83],
  [80,1181,438,111,77],[83,1232,421,112,82],[88,1256,411,140,91],[99,1186,407,170,91],[110,1112,405,220,100]]
const taper=[[64,900,330,114,140],[76,878,369,125,140],[84,914,380,144,152],[96,1020,415,172,156],[108,1146,469,169,135],[122,1220,513,141,132]]
const underside=[[32,684],[40,640],[52,624],[64,645],[76,644],[88,631],[96,604],[101,590],[118,587],[124,577],[128,554],[132,535],[140,519],[150,516]]
export function track(keys,f){
  const i=keys.findIndex(k=>k[0]>=f)
  if(i<=0)return keys[i<0?keys.length-1:0].slice(1)
  const a=keys[i-1],b=keys[i]
  return a.slice(1).map((x,j)=>mix(x,b[j+1],(f-a[0])/(b[0]-a[0])))
}
function textEdge(node){
  const range=new Range()
  const walker=document.createTreeWalker(node,NodeFilter.SHOW_TEXT)
  let right=0
  while(walker.nextNode()){
    if(!walker.currentNode.data.trim())continue
    range.selectNodeContents(walker.currentNode)
    for(const box of range.getClientRects())right=Math.max(right,box.right)
  }
  return right
}
function suitable(name,node){
  if(phone()&&name!=='flight'&&name!=='lie')return false
  if(!node)return name==='flight'||name==='away'
  const r=node.getBoundingClientRect()
  if(name==='lie')return r.top>=innerHeight/2&&r.top<innerHeight&&parseFloat(getComputedStyle(node).borderTopWidth)>0
  return r.top>=Math.max(114,Math.min(r.height*.54,innerHeight*.23))&&r.bottom<=innerHeight&&
    r.left>=0&&r.right<innerWidth*.76&&getComputedStyle(node).backgroundColor.startsWith('rgb(')
}
function select(last,force){
  let total=0
  const options=[]
  for(const [name,{weight}] of Object.entries(routes)){
    if(force?force!==name:name===last)continue
    const selector=name==='lie'?'.sheet+.sheet':name==='wrap'?'.worked':null
    const target=selector?[...document.querySelectorAll(selector)].find(el=>suitable(name,el)):null
    if(!suitable(name,target))continue
    const context=name==='wrap'&&target||name==='lie'&&target
    total+=weight*(context?3:1)
    options.push({name,target,total})
  }
  const roll=Math.random()*total
  return options.find(o=>roll<o.total)
}

function flight(run,home,f,elapsed,head,w,h,k){
  const {part,hold,name,holding}=run
  const away=name==='away',rest=holding?elapsed:part?hold:0
  const glide=away?smooth(rest/1640):hold?smooth(rest/hold):0
  const title=run.title.getBoundingClientRect()
  const ceiling=Math.min(.16*h,Math.max(0,title.top,-title.bottom))
  // The page can move underneath a flight. Only its contrast mask follows the text.
  const laneHeight=(run.laneHeight??=ceiling/h)*h
  const room=smooth((laneHeight-46)/62)
  const rail=home.left+.31*home.width
  const startX=home.left+316*k,startY=home.top+211*k
  const span=Math.min(w,1.86*h,1840)
  const high=Math.max(.065*h,Math.min(.085*h,laneHeight*.54))
  const farX=mix(rail,home.left-(.21+(away?.069:.034)*glide)*span,room)
  const farY=high-glide*.009*h
  let scale,cx,cy,bank=0,body=1,light=1
  const lane=Math.min(span/1280,home.width/398)
  const distant=lane*.68
  if(!part){
    const climb=smooth((f-4)/51),stretch=smooth((f-5)/44)
    const glideIn=smooth((f-57)/105)
    scale=mix(mix(k,lane*.445,stretch),distant,glideIn)
    cx=mix(startX,farX,.74*smooth(f/101)+.26*smooth((f-53)/131))
    cy=mix(startY,farY,climb)+scale*(head[1]-211)*.28*(1-glideIn)
    if(!away)body=smooth(((184-f)*period+hold-rest)/780)
    light=(1-.11*glideIn)*(away?1-glide:1)
  }else{
    const turn=smooth((f-4)/57)
    const bankIn=smooth((f-54)/48)
    const land=smooth((f-104)/80)
    const returnX=mix(farX,home.left+.59*home.width,turn)
    cx=mix(mix(returnX,home.left+.17*home.width,bankIn),startX,land)
    const low=(away?.555:.49)*h
    cy=mix(farY,low,smooth((f-25)/80))+(startY-low)*land
    const approach=smooth(f/17)*(1-smooth((f-17)/21))
    cy+=Math.min(11,.014*h)*approach-Math.min(6,.008*h)*Math.sin(Math.PI*Math.min(f/23,1))
    scale=mix(mix(distant,lane*.55,smooth((f-35)/62)),k,smooth((f-108)/76))
    scale+=lane*.13*approach*room
    bank=smooth((f-44)/26)*(1-smooth((f-109)/30))
    const fold=smooth((f-58)/17)*(1-smooth((f-80)/24))
    light=(.89+.11*turn+.16*approach+.12*fold)*(away?smooth(f/6):1)
    body=smooth((f-4)/16)*(1-.16*fold)
  }
  const x=cx-head[0]*scale,y=cy-head[1]*scale
  return {x,y,scale,light,bank,body,ceiling:(ceiling-y)/scale,fade:part?1-smooth((f-98)/69):smooth(f/54)}
}

function placement(run,home,clip,f,elapsed){
  const {name,target,part}=run
  const head=track(eyes[clip],f)
  const r=target?.getBoundingClientRect()
  const w=document.documentElement.clientWidth
  const h=innerHeight,k=home.width/768,ox=home.left-512*k,oy=home.top
  let scale=k,x=ox,y=oy,light=1,floor=0,clear=720,bank=0,loops=0,fade=0,body=1,ceiling=-1
  if(name==='lie'){
    const a=part?1-smooth((f-9)/149):smooth(f/157)
    const size=Math.min((home.right-(phone()?.048:.12)*w)/995,h/407)
    scale=mix(k,size,a)
    x=mix(ox,home.right-1210*size,a)
    y=mix(oy,r.top-516*size,a)
    if(!part)y-=Math.max(0,y+track(underside,f)[0]*scale-r.top)*smooth((f-24)/29)
    floor=part?1-smooth((f-7)/36):smooth((f-70)/56)
    clear=(r.top-y-Math.min(93,parseFloat(getComputedStyle(target.previousElementSibling).paddingBottom)))/scale
    light=1-.26*Math.sin(a*Math.PI)
    fade=1-Math.abs(2*a-1)
  }else if(name==='wrap'){
    const a=part?1-smooth((f-68)/109):smooth(f/58)
    const size=Math.min(1.15,(home.right-r.right)/445,run.wrapSize)
    scale=mix(k,size,a)
    x=mix(ox,r.right-776*size,a)
    const swing=smooth((f-16)/48)*(1-smooth((f-74)/38))
    x+=Math.min(285*size,Math.max(0,w-x-1276*scale))*swing
    const arc=smooth((f-38)/22)*(1-smooth((f-(part?87:112))/24))
    const gap=run.textRight+28+(99-head[0])*scale-x
    const swingMin=(part?28:55)*size
    x+=arc*.5*(swingMin+gap+Math.hypot(gap-swingMin,58*size))
    const lift=166*smooth((f-15)/39)*(1-smooth((f-73)/33))
    y=mix(oy,r.top-(242+lift)*size,a)
    loops=.32*smooth((f-22)/28)*(1-smooth((f-123)/35))
    light=1-.13*loops
    fade=loops*2.9
  }else{
    ;({scale,x,y,light,bank,body,ceiling,fade}=flight(run,home,f,elapsed,head,w,h,k))
  }
  const windowed=(a,b,c,d)=>smooth((f-a)/(b-a))*(1-smooth((f-c)/(d-c)))
  const fin=clip==='lie-up'?windowed(11,20,149,163):0
  const hot=clip==='flight-out'?windowed(62,72,91,109):0
  const end=clip==='flight-back'?windowed(70,79,108,126):0
  const neck=clip==='lie-up'?windowed(104,116,130,139):0
  const bridge=clip==='unwrap'?windowed(42,51,77,84):0
  const coil=clip==='flight-out'?windowed(0,5,5,11):0
  const splice=clip==='unwrap'?Math.max(0,1-(f+1)/4):0
  const wake=clip==='lie-up'?windowed(6,25,94,124):0
  const drift=clip==='flight-out'?smooth((f-169)/15):clip==='flight-back'?1-smooth(f/18):0
  const mask=fin?track(tail,f):hot?track(knot,f):end?track(taper,f):[0,0,1,1]
  let edge=home.left-8
  if(name==='wrap'){
    const peek=part?windowed(10,40,90,114):windowed(20,49,114,148)
    edge=mix(r.right-44,Math.min(r.right-44,run.textRight+4),peek)
  }
  const boundary=(edge-x)/scale
  const feather=mix(Math.max(18,home.width*(target?.08:.16)/scale),108/scale,wake)
  return {x,y,scale,head,mask,fin,hot,end,neck,bridge,part,light,floor,clear,loops,bank,boundary,
    feather,body,ceiling,fade,coil,splice,wake,drift}
}

function holdPose(s,run,flow,t){
  const {hold,glance,part}=run
  const clock=run.clock+(part?hold:0)
  const wrap=run.name==='wrap'
  const easeOut=wrap?smooth((hold-clock)/820):1-smooth((clock-hold)/1850)
  const breathe=ms=>{
    const u=wrap?ms:Math.max(0,Math.min(ms,hold))%8040
    const release=wrap?Math.min(3320,(glance?.originalHold??hold)-4440):3520
    const carry=wrap?0:Math.max(0,ms-hold)
    return smooth(u/4000)*(1-smooth((Math.max(0,u-4000)+carry)/release))
  }
  s.breathe=smooth(clock/540)*easeOut
  s.rise=breathe(clock)*(wrap?easeOut:1)
  s.mane=breathe(clock-330)*(wrap?easeOut:1)
  const blink=clock-(wrap?4760:5560)
  s.blink=smooth(blink/210)*(1-smooth((blink-295)/360))*easeOut
  if(!wrap)return
  const read=smooth((clock-1210)/240)*easeOut
  const tip=smooth((clock-1400)/770)*smooth((hold-clock)/980)
  const age=glance?t-glance.at:-1
  const attention=ms=>smooth(ms/300)*(1-smooth((ms-715)/545))
  const eye=attention(age),nod=attention(age-125)
  const dx=glance?.x||0,dy=glance?.y||0
  s.blink*=1-eye
  s.irisX=mix(-4.7*read,6*dx,eye)
  s.irisY=mix(4.2*read,5.2*dy,eye)
  s.attend=eye
  s.read=read
  s.tilt=mix(.097*tip,.069*dy,nod)
  s.lean=mix(-6*tip,11*dx,nod)
  if(nod>0)s.look=flow.lookPose(nod*(.14+.05*dx))
}

export class Life {
  constructor(flow){
    this.flow=flow
    this.reel=new Reel()
    this.greet=document.getElementById('greet')
    this.forced=Object.hasOwn(routes,choice)&&(!phone()||choice==='flight'||choice==='lie')?choice:null
    this.due=this.forced?0:interval(true)
    this.faded=0
  }
  async prepare(run){
    try{
      await idle()
      if(this.run!==run)return
      const canvas=this.flow.host.querySelector('canvas')
      if(this.canvas!==canvas){
        this.canvas=canvas
        this.program=depth(canvas)
      }
      this.draw=await this.program
      if(this.run!==run)return
      this.reel.failed=false
      await this.reel.load(run.clips,this.draw,run.controller.signal)
      run.ready=true
    }catch(e){
      if(run.controller.signal.aborted)return
      console.warn('Dragon motion unavailable',e)
      if(this.run===run)this.cancel()
    }
  }
  start(option,t){
    const {name,target}=option
    const hold=name==='away'?1640+range(4000,8000):name==='lie'?range(10000,25000):
      name==='wrap'?range(6000,12000):Math.random()<.5?range(700,1650):0
    const run=this.run={name,target,...routes[name],reel:this.reel,controller:new AbortController(),hold,at:t,part:0,clock:0,phase:0,stamp:-Infinity,jet:-Infinity}
    this.prepare(run)
  }
  begin(t){
    const p=this.flow,run=this.run,c=this.canvas
    this.last=run.name
    this.forced=null
    this.waiting=false
    this.active=true
    run.at=t
    if(!run.target)run.title=document.getElementById(this.hero?'question':'fix-title')
    this.reel.play(0,run.controller.signal)
    p.settle=null
    p.nextPulse=p.glow=0
    p.pulse=-Infinity
    p.timed=false
    p.front.playbackRate=1
    if(p.front.currentTime)p.front.currentTime=0
    if(run.name==='wrap'){
      const r=run.target.getBoundingClientRect()
      run.wrapSize=Math.min(r.top/250,r.height/337)
      run.textRight=textEdge(run.target.previousElementSibling)
      run.width=innerWidth
    }
    p.host.parentElement.dataset.life=run.name
    p.host.style.overflow='visible'
    c.width=phone()?768:1280
    c.height=c.width*9/16
    c.style.cssText='width:1280px;height:720px;transform-origin:0 0'
    this.greet.style.cssText='inset:0 auto auto 0;width:100px;height:100px;transform-origin:0 0'
  }
  cancel(){
    const p=this.flow
    this.run?.controller.abort()
    this.run=null
    this.waiting=false
    this.due=(this.now||0)+interval(!this.last)
    if(this.active){
      this.active=false
      const c=this.canvas
      c.width=Math.max(1,Math.min(768,Math.round(p.host.clientWidth*devicePixelRatio)))
      c.height=Math.round(c.width*15/16)
      c.removeAttribute('style')
      this.greet.removeAttribute('style')
      p.host.removeAttribute('style')
      delete p.host.parentElement.dataset.life
      p.pose=null
      p.drawAt=-Infinity
      p.play()
    }
  }
  puff(t){
    const r=this.run
    if(r.far)return
    r.jet=t
    r.exit=t+910
  }
  glance(t){
    const r=this.run,p=this.flow
    if(!r.holding||r.exit||r.glance||!this.hit||t-r.endAt>r.hold-980)return
    if(!p.pointer||p.moved<r.endAt-900){r.near=null;return}
    const [x,y,radius]=this.hit,k=radius/128
    const dx=p.pointer[0]-x,dy=p.pointer[1]-y
    if(Math.hypot(dx+49*k,dy-41*k)>radius){r.near=null;return}
    r.near??=t
    if(t-Math.max(r.near,p.dwell)<400)return
    const distance=Math.max(16,Math.hypot(dx,dy))
    r.glance={at:t,x:dx/distance,y:dy/distance,originalHold:r.hold}
    r.hold=Math.max(r.hold,t-r.endAt+2110)
  }
  update(t,dt,rest){
    this.now=t
    const p=this.flow
    if(this.faded){
      const opacity=smooth((t-this.faded)/310)
      this.canvas.style.opacity=opacity===1?'':opacity
      if(opacity===1)this.faded=0
    }
    if(!this.active){
      if(!p.ready||p.front.dataset.clip!=='idle'||rest||p.looking||t-p.response<1650||
        p.pointer&&p.pointer[0]>p.bounds.left&&t-p.moved<5200){
        if(this.run)this.cancel()
        return false
      }
      if(!this.run){
        if(t<this.due-4200||t<this.retryAt)return false
        const option=select(this.last,this.forced)
        if(option)this.start(option,t)
        else this.retryAt=t+1000
        return false
      }
      const r=this.run
      if(!suitable(r.name,r.target)||r.reel?.failed||t-r.at>16000){this.cancel();return false}
      if(!r.ready||t<this.due)return false
      this.waiting=true
      if(!p.home(t))return false
      this.begin(t)
      dt=0
    }
    const r=this.run
    if(r.reel.failed||this.canvas!==p.host.querySelector('canvas')||
      phone()&&r.name!=='lie'&&r.name!=='flight'||t-r.at>63000){
      this.cancel()
      return false
    }
    if(r.name==='wrap'&&(r.holding||!r.part&&r.id>=160)){
      this.glance(t)
    }else if(!r.exit&&!r.far&&p.pointer&&t-p.moved<130&&this.hit){
      const [x,y]=p.pointer
      if(Math.hypot(x-this.hit[0],y-this.hit[1])<this.hit[2]||x>p.bounds.left&&
        Math.abs(y-p.bounds.top-.3*p.bounds.width)<.25*p.bounds.width)r.exit=t+125
    }
    if(rest&&!r.exit&&!r.part&&!r.holding&&r.name!=='lie')r.exit=t
    if(r.exit&&t>=r.exit+280){
      if(!rest&&p.pointer&&p.pointer[0]<=p.bounds.left)p.aim(p.bounds.left+.18*p.bounds.width,p.pointer[1],t)
      this.cancel()
      this.faded=t
      this.canvas.style.opacity=0
      return false
    }
    const delta=r.holding?dt:Math.min(dt,90)
    if(r.endAt!=null&&t+.001>=r.endAt){
      if(r.part){
        this.cancel()
        return false
      }
      r.holding=true
      r.clock=t-r.endAt
      if(r.clock+.001>=r.hold){
        r.part=1
        r.holding=false
        r.endAt=null
        if(r.parked){
          this.canvas.style.visibility=''
          r.parked=false
        }
        this.reel.play(1,r.controller.signal)
      }
    }
    if(r.name==='away'&&r.holding&&r.clock>=1640){
      if(!r.parked){
        r.parked=true
        p.host.dataset.state='away'
        this.canvas.style.visibility='hidden'
      }
      return true
    }
    const f=r.holding?184:Math.min(184,this.reel.current(r.part))
    if(f===184&&r.endAt==null){
      this.reel.pause(r.part)
      r.endAt=t+period
    }
    const id=r.part*192+f
    const image=id===r.id||f===0&&this.draw.prime?null:this.reel.image(r.part)
    const clock=r.holding?r.clock:f*period
    r.clock=clock
    const sleeping=rest&&r.name==='lie'&&r.holding
    r.asleep=mix(r.asleep||0,+sleeping,1-Math.exp(-delta/480))
    r.phase+=delta*.00147*(1-.55*r.asleep)
    const clip=r.clips[r.part]
    const state=r.holding?({away:'dissolve',flight:'glide',wrap:'wrapped',lie:sleeping?'lying-asleep':'lying'})[r.name]:clip
    if(p.host.dataset.state!==state)p.host.dataset.state=state
    if(r.id===id&&(!r.holding||t-r.stamp<32)&&!r.exit&&r.scroll===scrollY)return true
    r.scroll=scrollY
    r.stamp=t
    r.id=id
    const home=p.bounds
    if(r.name==='wrap'&&r.width!==innerWidth){
      r.width=innerWidth
      r.textRight=textEdge(r.target.previousElementSibling)
    }
    const s=placement(r,home,clip,f,clock)
    const restPose=r.holding&&!!r.target
    s.phase=r.phase
    s.asleep=r.asleep
    s.breathe=s.blink=0
    if(restPose||clip==='lie-up'&&clock<4000)holdPose(s,r,p,t)
    s.puff=(t-r.jet)/1000
    if(s.puff>1.2)s.puff=0
    const [hx,hy]=s.head
    const px=s.x+(hx+(s.lean||0))*s.scale,py=s.y+(hy+112*(s.tilt||0)+8*s.coil)*s.scale
    const radius=Math.max(32,128*s.scale)
    this.hit=[px,py,radius]
    this.eye=[(px-home.left)*768/home.width,(py-home.top)*768/home.width]
    r.far=!r.target&&((!r.part&&f>45)||(r.part&&f<126))
    const dx=s.x-home.left,dy=s.y-home.top
    this.canvas.style.transform='translate3d('+dx+'px,'+dy+'px,0) scale('+s.scale+')'
    if(r.exit)this.canvas.style.opacity=1-smooth((t-r.exit)/280)
    this.greet.style.transform='translate3d('+(px-home.left-radius)+'px,'+(py-home.top-radius)+'px,0) scale('+radius/50+')'
    this.greet.style.pointerEvents=r.far?'none':'auto'
    this.draw(image,s)
    return true
  }
}
