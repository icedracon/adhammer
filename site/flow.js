import {renderer} from './vapor.js'

import {Track} from './track.js'
import {idle,scrolling,whenIdle} from './idle.js'
const files={idle:'idle-a',fall:'fall-a',sleep:'sleepidle-a',wake:'wake-a'}
const clamp=x=>Math.min(1,Math.max(0,x))
const ready=v=>v.readyState>=2&&!v.seeking
const interval=()=>6000+4000*Math.random()
const smooth=n=>{const x=clamp(n);return x*x*(3-2*x)}
const lag=3000/24
const peek=ms=>smooth(ms/425)-smooth((ms-620)/730)
const readEnd=125+150+490+900
const recoil=ms=>ms>=675?0:smooth(ms/120)-1.42*smooth((ms-120)/175)+.42*smooth((ms-295)/380)
function gesture(ms,action){
  if(action==='read'||action==='linger'){
    const slow=action==='linger'
    const dip=slow?910:490
    const release=ms-150-dip-900
    return -.08*smooth(ms/150)+1.08*smooth((ms-150)/dip)
      -.07*smooth(release/180)-.96*smooth((release-180)/(slow?940:610))
      +.03*smooth((release-(slow?1120:790))/180)
  }
  const t=ms/(action==='up'?1.12:1)
  return -.13*smooth(t/145)+1.13*smooth((t-145)/375)
    -1.06*smooth((t-865)/500)+.06*smooth((t-1365)/105)
}
const indexOf=v=>Math.min(Math.round(v.duration*24)-1,Math.floor(v.currentTime*24+1e-4))
// Idle muzzle lift sampled every four frames.
const pitch=[0,.25,.625,1.5,2.875,4.5,6.75,9.375,12.375,15.375,17.625,18.875,
  19,18.5,17.375,15.75,13.875,11.875,10,7.875,6,4,2.375,.875,
  .125,0,.125,.25,.625,1,1.25,1.375,1.375,1.25,1.125,1,.75,.625,.375,.25,.125,0]
function counterturn(frame){
  const i=Math.floor(frame/4),u=frame/4-i
  return (pitch[i]||0)*(1-u)+(pitch[i+1]||0)*u
}

function idleEye(track,frame){
  if(!track)return [828,211,1]
  if(frame<=62||frame>=94)return [...track[frame],1]
  const p=(frame-62)/32
  return [...track[62].map((v,i)=>v+(track[94][i]-v)*p),clamp(Math.abs(frame-78)/5)]
}

function landmark(keys,frame){
  const i=keys.findIndex(p=>p[0]>=frame)
  if(i<1)return (i<0?keys.at(-1):keys[0]).slice(1)
  const [a,x,y]=keys[i-1],[b,u,v]=keys[i],p=(frame-a)/(b-a)
  return [x+(u-x)*p,y+(v-y)*p]
}

const marks={
  fall:[[0,828,211],[36,776,250],[75,750,365],[123,808,458],[191,824,466]],
  sleep:[[0,824,466],[72,809,442],[152,824,466]],
  wake:[[0,824,466],[24,785,406],[53,690,187],[75,659,116],[116,725,157],[151,780,174],[191,828,211]]
}
const muzzle=[[0,-64,72],[16,-81,60],[25,-90,51],[32,-80,65],[40,-56,69],[49,-34,74],[63,-28,73]]

function anchor(s,x,y){
  const r=s.head*Math.PI/180,c=Math.cos(r),d=Math.sin(r)
  const u=x+s.dx-1020,v=y+s.dy-231
  return [1020+s.scale*(c*u+d*v),336+s.scale*(c*v-d*u-105)]
}

async function atlas(signal,prime){
  const worker=new Worker(new URL('./frames.js',import.meta.url))
  const sheets=[]
  try{
    for(let i=0;i<4;i++){
      await idle()
      signal.throwIfAborted()
      const response=await fetch('media/look-'+i+'.webp',{signal,priority:'low'})
      if(!response.ok)throw Error('Missing turn')
      const sheet=await response.blob()
      await idle()
      signal.throwIfAborted()
      const image=await new Promise((resolve,reject)=>{
        worker.onerror=reject
        worker.onmessage=({data})=>data.image?resolve(data.image):reject()
        worker.postMessage({sheet})
      })
      sheets.push(image)
      signal.throwIfAborted()
      if(!i)await prime(image)
    }
    return sheets
  }catch(e){
    for(const sheet of sheets)sheet.close()
    throw e
  }finally{worker.terminate()}
}

export class Flow {
  constructor(host,plate){
    this.host=host
    this.plate=plate
    this.output=renderer(host)
    const probe=document.createElement('video')
    this.format=probe.canPlayType('video/webm; codecs="av01.0.04M.08"')&&probe.canPlayType('video/webm; codecs="vp9"')?'webm':'mp4'
    const cache=this.format==='webm'&&window.VideoDecoder&&window.Worker&&!(navigator.deviceMemory<4)
    const track=()=>cache?new Track(()=>this.native(),this.output.planes):this.video()
    this.front=track()
    this.next=track()
    this.retryAt=0
    fetch('media/eyes.json').then(r=>r.json()).then(data=>this.eyes=data).catch(()=>{})
    this.bounds=host.getBoundingClientRect()
    new ResizeObserver(()=>this.bounds=host.getBoundingClientRect()).observe(host)
    addEventListener('resize',()=>this.bounds=host.getBoundingClientRect())
    this.reset()
    if(cache){
      try{this.front.configure('idle')}catch{this.native()}
    }
  }
  video(){
    const v=document.createElement('video')
    v.muted=true
    v.playsInline=true
    v.disablePictureInPicture=true
    v.preload='auto'
    v.hidden=true
    this.host.append(v)
    v.onerror=()=>{
      if(!v.hasAttribute('src'))return
      if(v.src.endsWith('.webm')){
        this.format='mp4'
        whenIdle(()=>{
          if(!v.error||!v.dataset.clip)return
          this.load(v,v.dataset.clip,true)
          if(v===this.front)this.play()
        })
      }else this.fail()
    }
    return v
  }
  fail(){
    this.pause()
    this.failed=true
    this.ready=false
    this.output.hide()
    this.plate.hidden=false
    this.host.dataset.state='still'
  }
  reset(){
    this.pause()
    this.controller?.abort()
    this.controller=new AbortController()
    this.expanded=new Promise(resolve=>{
      this.expand=resolve
      this.controller.signal.addEventListener('abort',resolve,{once:true})
    })
    this.loading=this.warming=this.pendingClip=null
    for(const sheet of this.atlas||[])sheet.close()
    this.atlas=null
    this.interrupted=false
    this.retryAt=0
    this.output.hide()
    this.plate.hidden=false
    this.ready=this.failed=this.looking=false
    this.contact=null
    this.notice=-Infinity
    this.reading=0
    this.gaze=this.velocity=this.glow=this.nextPulse=this.cooldown=0
    this.pose=this.settle=this.action=null
    this.lingered=this.timed=this.returnLook=false
    this.pulse=this.response=this.drawAt=-Infinity
    this.host.dataset.state='still'
    for(const v of [this.front,this.next]){
      if(v instanceof Track)v.clear()
      else if(v.hasAttribute('src')){
        v.removeAttribute('src')
        delete v.dataset.clip
        v.load()
      }
    }
  }
  native(){
    const running=this.running
    this.reset()
    this.front=this.video()
    this.next=this.video()
    if(running)this.resume()
    else this.warm()
  }
  warm(full=true){
    if(full)this.expand()
    if(this.warming||this.front.dataset.clip)return
    const {signal}=this.controller
    this.warming=true
    whenIdle(()=>{
      if(signal.aborted)return
      this.load(this.front,'idle')
      if(signal.aborted)return
      this.turnSheets()
      if(this.running)this.play()
      else this.prime(this.front,signal)
    })
  }
  turnSheets(){
    if(this.loading)return
    const {signal}=this.controller
    this.loading=atlas(signal,async sheet=>{
      await this.output.initialized
      for(const frame of [0,1,2]){
        await idle()
        if(signal.aborted||this.running||this.ready)return
        this.output.prime(null,sheet,frame)
      }
      await this.expanded
      signal.throwIfAborted()
    }).then(sheets=>{
      if(signal.aborted)for(const sheet of sheets)sheet.close()
      else this.atlas=sheets
    }).catch(()=>{
      if(signal.aborted)return
      this.loading=null
      this.retryAt=performance.now()+5000
    })
  }
  async prime(v,signal){
    await this.output.initialized
    while(!signal.aborted&&!this.running&&!this.failed&&!this.ready){
      await idle()
      if(signal.aborted||this.running||this.failed||this.ready)return
      if(!ready(v)){
        await new Promise(requestAnimationFrame)
        continue
      }
      this.output.prime(v.image||v,null,0)
      if(v instanceof HTMLVideoElement){
        try{await v.play()}catch{return}
        if(!signal.aborted&&!this.running){
          v.pause()
          v.currentTime=0
        }
      }
      return
    }
  }
  load(v,kind,force=false){
    if(v.dataset.clip===kind&&!force)return
    if(v instanceof Track){
      try{v.load(kind,files[kind],kind==='idle'?this.expanded:null)}catch{this.native()}
      return
    }
    v.pause()
    v.dataset.clip=kind
    v.loop=kind==='idle'||kind==='sleep'
    v.playbackRate=1
    v.src='media/'+files[kind]+'.'+this.format
  }
  play(){
    const v=this.front
    if(!this.running||this.life?.active||!v.paused||this.failed||this.looking||this.settle||this.interrupted||!v.dataset.clip)return
    v.play().catch(e=>{
      if(e.name==='NotAllowedError'&&this.running&&v===this.front)this.fail()
    })
  }
  pause(){
    if(!document.hidden)this.life?.cancel()
    this.running=false
    this.aim()
    this.front.pause()
    this.next.pause()
  }
  resume(){
    if(this.failed)return
    this.expand()
    this.running=true
    if(!this.front.dataset.clip)this.warm()
    if(!this.front.ended)this.play()
    this.bounds=this.host.getBoundingClientRect()
    this.living??=idle().then(()=>import('./life.js')).then(({Life})=>this.life=new Life(this)).catch(()=>{})
  }
  aim(x,y,t){
    if(this.contact!==null&&t-this.contact>1000&&this.pointer&&
      (x!==this.pointer[0]||y!==this.pointer[1])&&(t-this.moved>90||t-this.contact>=1900))this.contact=null
    this.pointer=x==null?null:[x,y]
    this.moved=t??-Infinity
    if(!this.pointer||!this.stop||Math.hypot(x-this.stop[0],y-this.stop[1])>5){
      this.stop=this.pointer
      this.dwell=this.moved
    }
  }
  eyePosition(){
    if(this.life?.active)return this.life.eye
    if(!this.ready||!this.pose)return
    const s=this.pose
    const [x,y]=anchor(s,s.x,s.y)
    return [x-512,y]
  }
  puff(t){
    if(this.life?.active)return this.life.puff(t)
    if(this.front.dataset.clip!=='idle')return
    this.response=t
    this.origin=null
    this.returnLook=true
    this.dwell=t
  }
  swap(t){
    const old=this.front
    old.pause()
    this.front=this.next
    this.next=old
    this.timed=false
    this.pulse=this.drawAt=-Infinity
    this.nextPulse=0
    this.settle=null
    this.play()
  }
  prepare(kind){
    const v=this.next
    if(v.dataset.clip===kind&&v.currentTime<=.001)return ready(v)
    if(this.pendingClip!==kind){
      this.pendingClip=kind
      whenIdle(()=>{
        if(this.pendingClip!==kind)return
        this.pendingClip=null
        if(!this.running||v!==this.next)return
        if(v.dataset.clip!==kind||v.released)this.load(v,kind,true)
        else if(!v.seeking)v.currentTime=0
      })
    }
    return false
  }
  // Seek along the shorter arc only after drawing the previous seek.
  home(t){
    const v=this.front,frame=indexOf(v),end=Math.round(v.duration*24)-1
    v.pause()
    if(!this.settle){
      const to=frame<end/2?0:end
      this.settle={from:frame,to,start:t,duration:Math.max(85,Math.abs(to-frame)*4.6)}
    }
    const {to,start}=this.settle
    return frame===to&&this.pose?.frame===to&&(t-this.pulse>3650||t-start>=85)
  }
  stepHome(t){
    const {start,duration,from,to}=this.settle
    const v=this.front,p=clamp((t-start)/duration)
    const next=Math.round(from+(to-from)*(.55*p+.45*smooth(p)))
    if(next!==indexOf(v))v.currentTime=(next+.2)/24
  }
  follow(target,dt,release){
    const w=release ? .012 : .019
    const ms=Math.min(dt,50),a=this.gaze-target,b=this.velocity+w*a
    const decay=Math.exp(-w*ms)
    this.gaze=clamp(target+(a+b*ms)*decay)
    this.velocity=(this.velocity-w*b*ms)*decay
  }
  lookPose(gaze){
    const frame=Math.round(63*clamp(gaze))
    return {frame,sheet:this.atlas?.[frame>>4],eyes:this.eyes?.look[frame]||[828,211]}
  }
  advance(t,dt,rest,idle){
    const v=this.front,kind=v.dataset.clip
    if(kind==='fall'||kind==='wake'){
      const loaded=this.prepare(kind==='fall'?(rest?'sleep':'wake'):'idle')
      if(loaded&&v.ended&&this.pose?.frame===indexOf(v))this.swap(t)
      return
    }
    if(kind==='sleep'){
      if(this.prepare('wake')&&(!rest||this.settle)&&this.home(t))this.swap(t)
      return
    }
    if(!this.loading&&this.pointer&&performance.now()>=this.retryAt)this.turnSheets()
    const {left,top,width}=this.bounds
    const pointed=this.pointer&&t-this.moved<5200
    const target=pointed?clamp((this.pointer[0]-left)/(width*.40)):0
    const head=pointed&&Math.hypot(this.pointer[0]-left-width*.435,this.pointer[1]-top-width*.28)<width*.18
    const puffing=t-this.response<1650
    const stagedReady=(rest||idle>14000)&&this.prepare('fall')
    const want=this.atlas&&target>0&&!rest
    this.glow+=((want ? .38+.54*target : 0)-this.glow)*(1-Math.exp(-dt/48))
    if(this.looking){
      const release=!want
      if(release||target<.99)this.contact=null
      if(this.contact===null){
        this.follow(release?0:target,dt,release)
        this.reading*=Math.exp(-dt/70)
        if(target>=.99&&this.gaze>=62.5/63)this.contact=t
      }
      if(this.contact!==null){
        const age=t-this.contact
        const drift=age-1000
        this.reading=smooth(drift/500)
        this.gaze=1-18/63*smooth((drift-lag)/500)
        this.velocity=0
        if(head&&age>=180&&age<820&&t-this.dwell>=650&&t>=this.cooldown&&!puffing){
          this.notice=t
          this.cooldown=t+25000
        }
      }
      if(release&&this.gaze<.006&&this.pose?.kind==='look'&&this.pose.frame===0){
        this.gaze=this.velocity=this.reading=0
        this.notice=-Infinity
        this.looking=false
        this.play()
      }
      return
    }
    if(rest||want||this.settle){
      if(!this.home(t))return
      if(rest){
        if(stagedReady)this.swap(t)
      }else if(want){
        this.looking=true
        this.settle=null
        this.pulse=-Infinity
        this.nextPulse=0
        if(v.currentTime>0)v.currentTime=0
      }else if(!this.life?.waiting){
        this.settle=null
        this.play()
      }
      return
    }
    if(idle<12000){
      if(this.timed)v.playbackRate=1
      this.timed=false
    }else if(!this.timed&&idle<15000){
      const remaining=(20000-idle)/1000
      let distance=v.duration-v.currentTime
      if(distance<remaining*.55)distance+=v.duration
      v.playbackRate=distance/remaining
      this.timed=true
    }
  }
  gesture(t,action){
    const choices=['read','up']
    if(this.pointer&&this.pointer[0]>=innerWidth/2)choices.push('lean')
    const options=choices.filter(name=>name!==this.action)
    this.action=action||options[Math.floor(Math.random()*options.length)]
    this.pulse=t
    this.nextPulse=t+interval()
    this.turn=this.action==='up'?-7.6:9.2
    this.reach=this.action==='up'?[-4,-4]:[-19,7]
    if(this.action==='lean'){
      const {left,top,width}=this.bounds
      const dx=this.pointer[0]-left-.41*width,dy=this.pointer[1]-top-.275*width
      const k=32/Math.max(16,Math.hypot(dx,dy))
      this.reach=[dx*k,dy*k*.65]
      this.turn=dy<0?-5.4:5.4
    }
  }
  update(t,dt,rest,idle=0){
    if(!this.running||!ready(this.front))return
    if(this.front.planes&&!this.output.planes){this.native();return}
    // Leave time for the wake clip before the next scheduled performance.
    if(this.life&&(!this.life.last||this.life.active||this.life.due-t<14000))rest=false
    const landing=this.life?.active
    if(this.life?.update(t,dt,rest,idle))return
    if(landing)dt=0
    if(this.front instanceof Track)this.front.tick(dt)
    else if(scrolling()){
      this.interrupted=true
      this.front.pause()
    }else if(this.interrupted){
      this.interrupted=false
      if(!this.front.ended)this.play()
    }
    if(!this.interrupted)this.advance(t,dt,rest,idle)
    const v=this.front,kind=this.looking?'look':v.dataset.clip
    const look=this.looking&&this.lookPose(this.gaze)
    const frame=look?look.frame:indexOf(v)
    const since=t-this.response,exhaling=since<1650
    const noticing=this.looking&&t-this.notice<1350+lag
    const state=exhaling?'puff':noticing?'notice':kind==='fall'?'falling':kind==='wake'?'waking':kind
    if(this.host.dataset.state!==state)this.host.dataset.state=state
    if(idle<12000)this.lingered=false
    if(kind==='idle'&&!this.settle&&!rest&&!exhaling){
      if(!this.nextPulse)this.nextPulse=t+interval()
      if(this.returnLook&&t-this.pulse>=3650){
        this.returnLook=false
        this.gesture(t,'read')
      }else if(idle>=12000&&!this.lingered){
        this.lingered=true
        this.gesture(t,'linger')
      }else if(idle<9100&&t>=this.nextPulse)this.gesture(t)
    }
    const age=t-this.pulse
    const live=this.output.planes&&(t<1800||this.looking)
    const cadence=live||since<160?0:this.looking||age<3650||exhaling||this.glow>.001?16:Infinity
    if(this.ready&&!this.settle&&t-this.drawAt<cadence&&frame===this.pose?.frame&&kind===this.pose.kind)return
    this.drawAt=t
    const seconds=t/1000
    const weight=kind!=='idle'?0:this.settle?1-smooth((t-this.settle.start)/85):1
    const gazeEnd=this.action==='linger'?2085:this.action==='read'?readEnd:960
    const pulse=weight*(smooth(age/90)-smooth((age-gazeEnd)/520))
    const lead=weight*gesture(age-125,this.action)
    const trail=weight*gesture(age-250,this.action)
    const fringe=weight*gesture(age-350,this.action)
    const turn=this.turn||0
    const [lean,lift]=this.reach||[0,0]
    const settle=this.action==='read'?smooth(1+(age-readEnd)/250):0
    const kick=recoil(since)
    const accent=this.action==='linger'?.16:.56
    const reaction=1-smooth((since-85)/580)
    const [x,y,open=1]=kind==='idle'?idleEye(this.eyes?.idle,frame):
      look?look.eyes.slice(0,2):landmark(marks[kind],frame)
    const second=look&&look.eyes.slice(2)
    const attend=this.looking?smooth(frame/36):0
    const closer=attend*peek(t-this.notice),follow=attend*peek(t-this.notice-lag)
    const breath=attend*Math.sin(t*.00185)
    const sweep=attend*Math.sin((t-lag)*.00185)
    const glow=Math.min(1,open*((.40-.15*this.reading)*this.glow+accent*pulse)+reaction)
    const s={time:seconds,kind,frame,x,y,second,glow,
      breath,reading:this.reading,
      rest:kind==='sleep'?1:kind==='fall'?smooth(frame/128):kind==='wake'?1-smooth(frame/60):0,
      sheet:look?.sheet,
      correction:kind==='idle'?counterturn(frame)*weight:0,
      dx:lead*lean+9*kick-16*closer,dy:lead*lift+8*closer-1.6*breath,
      scale:1+.006*(1-Math.cos(Math.PI*seconds*.5)),
      wave:(seconds%5.6)/5.6*1.56-.28,head:turn*lead-3*kick+2.7*closer,
      neck:(.74*turn-settle)*trail-1.2*recoil(since-60)+2*follow,
      mane:(fringe-lead)*turn/6.4+.38*sweep+.8*(follow-closer),
      jet:exhaling?since/1000:-1,iris:pulse*Math.sign(turn)+attend*(1.4*this.reading-.36)}
    if(exhaling){
      const [dx,dy]=this.looking?landmark(muzzle,frame):[-64,72]
      s.mouth=anchor(s,x+dx,y+dy)
      if(!this.origin||since<240)this.origin=s.mouth
      s.origin=this.origin
    }
    this.pose=s
    if(this.output.draw(v.image||v,s)&&!this.ready){
      this.ready=true
      this.plate.hidden=true
    }
    if(this.settle&&!this.interrupted)this.stepHome(t)
  }
}
