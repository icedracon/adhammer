import {constellation} from './constellation.js'
import {ink} from './lettering.js'

const beats={
  gaze:[[36,78],[121,157]], listen:[[22,59],[100,142]], watch:[[32,69],[96,139]],
  breathe:[[24,59],[96,139]],'flight-out':[[12,51],[86,121]],'flight-back':[[23,62],[109,154]],
  wrap:[[27,65],[95,130]],unwrap:[[35,71],[113,151]],
  'lie-down':[[25,60],[83,120]],'lie-up':[[26,63],[99,144]],
  settle:[[34,69],[122,159]],dream:[[35,87],[116,159]],rise:[[16,61],[112,156]]
}
const clamp=n=>Math.min(1,Math.max(0,n))

// x and y locate the film's rest pose in the viewport. Lens width is in units of the short side.
const launch=[
 [0,.555,.53,.68,.07],[18,.729,.598,1.03,.245],[42,.818,.633,1.23,.329],
 [72,.845,.634,1.315,.295],[107,.802,.591,1.265,.202],[147,.715,.494,1.09,.103],[192,.699,.411,1.02,.16]
]
const air=[
 [0,.699,.411,1.02,.16],[30,.697,.43,1.24,.29],[58,.706,.472,1.48,.36],
 [96,.611,.55,1.44,.35],[133,.419,.475,1.35,.285],[166,.242,.351,1.35,.12],
 [185,.152,.29,1.35,.038],[211,.248,.245,1.35,.064],[245,.458,.213,1.33,.163],
 [274,.61,.32,1.4,.19],[316,.64,.355,1.22,.135],[343,.622,.395,1.1,.12],[370,.615,.417,1.03,.135]
]
const harbor=[.615,.417,1.03,.135]
const drift={
  gaze:[[0,...harbor],[68,.554,.423,1.48,.21],[117,.48,.455,1.68,.24],[192,.38,.51,1.2,.12]],
  watch:[[0,.38,.51,1.2,.12],[76,.326,.49,1.11,.15],[132,.305,.50,1.05,.125],[184,.304,.52,.94,.095]],
  settle:[[0,.304,.52,.94,.095],[113,.285,.59,.90,.16],[184,.252,.625,.93,.135]],
  dream:[[0,.252,.625,.93,.135],[103,.255,.62,.944,.12],[184,.265,.615,.955,.13]],
  rise:[[0,.265,.615,.955,.13],[72,.31,.577,.99,.16],[136,.348,.518,1.14,.23],[184,.42,.45,1.24,.17]],
  listen:[[0,.42,.45,1.24,.17],[92,.455,.403,1.41,.2],[192,.486,.377,1.31,.16]],
  wrap:[[0,.57,.464,1.29,.17],[94,.536,.446,1.21,.226],[185,.526,.451,1.1,.18]],
  unwrap:[[0,.526,.451,1.1,.18],[96,.56,.453,1.09,.176],[185,.594,.438,1.11,.20]],
  'lie-down':[[0,.342,.49,1.18,.17],[95,.407,.485,1.29,.23],[185,.52,.526,1.2,.15]],
  'lie-up':[[0,.52,.526,1.2,.15],[95,.567,.48,1.22,.21],[185,.583,.41,1.21,.16]]
}
function shot(name,frame,previous,first){
  const flying=name==='flight-out'||name==='flight-back'
  const t=name==='flight-back'?185+frame:frame
  let points=flying?air:name==='breathe'?launch:drift[name]||drift.listen
  const pose=curve(points,t)
  if(previous&&!first){
    const k=clamp(frame/(name==='flight-back'?1:flying?46:70))
    const blend=k*k*(3-2*k)
    for(let i=0;i<4;i++)pose[i]=previous[i]+(pose[i]-previous[i])*blend
  }
  return pose
}
function curve(points,t){
  const i=points.findIndex(a=>a[0]>=t)
  if(i<1)return points[i===0?0:points.length-1].slice(1)
  const b=points[i-1],c=points[i],a=points[i-2]||b,d=points[i+1]||c
  const u=(t-b[0])/(c[0]-b[0]),s=1-u
  return [1,2,3,4].map(j=>b[j]+u*u*(3-2*u)*(c[j]-b[j])+
    u*s*(c[0]-b[0])*(s*(c[j]-a[j])/(c[0]-a[0])-u*(d[j]-b[j])/(d[0]-b[0])))
}

function behaviour(){
  const after={'flight-out':'flight-back',wrap:'unwrap','lie-down':'lie-up',settle:'dream',dream:'rise'}
  const opening=['flight-out','gaze','watch','settle']
  let last='',strength=2,requested=false,remember='',stretch=false
  function next(clip){
    if(after[clip])return after[clip]
    if(requested&&clip!=='breathe'){requested=false;return 'breathe'}
    requested=false
    if(opening.length)return opening.shift()
    const choose=items=>{
      const options=items.filter(item=>item!==clip&&item!==last)
      return options[Math.floor(Math.random()*options.length)]||'watch'
    }
    let action
    if(clip==='rise'){
      strength=2
      action=choose(['listen','gaze','watch'])
    }else if(['flight-back','unwrap','lie-up'].includes(clip)){
      strength--
      action=choose(['watch','breathe','listen'])
    }else if(strength<=0){
      action='settle'
    }else if(!stretch){
      stretch=true
      action=choose(['watch','breathe','gaze'])
    }else{
      stretch=false
      action=choose(['wrap','flight-out','lie-down'].filter(k=>k!==remember))
      remember=action
    }
    last=clip
    return action
  }
  return {next,request(){requested=true}}
}

// The soundless video clock drives the lettering. No page position enters the player's state.
export function cinema(still){
  const root=document.documentElement
  const stage=document.createElement('div')
  stage.id='companion'
  stage.setAttribute('aria-hidden','true')
  document.body.append(stage)
  let mind=behaviour()
  const stopped=()=>still()||document.hidden||!!document.querySelector('dialog[open]')
  let front,next,laid=false,failed=false,lastFrame=-1,write,accent='',cue=-1,started=false
  let stale=null,waiting=false,glint,box
  function create(name){
    const v=Object.assign(document.createElement('video'),{
      muted:true,defaultMuted:true,playsInline:true,preload:'auto',disableRemotePlayback:true,
      disablePictureInPicture:true,tabIndex:-1
    })
    v.dataset.clip=name
    v.style.visibility='hidden'
    v.addEventListener('error',()=>{
      if(v!==front&&v!==next)return
      if(name==='breathe'&&!started){failed=true;root.classList.remove('has-life');return}
      if(name==='watch'){failed=true;return}
      const fallback=create('watch')
      if(v===next)next=fallback
      else {front=fallback;observe(front);sync()}
      v.remove()
    },{once:true})
    v.onloadeddata=()=>{if(v===next&&waiting)swap()}
    v.src='media/'+name+'.mp4'
    stage.append(v)
    return v
  }
  let lastPose=null,prior=null,first=true,restart=false
  const dust=constellation(still)
  function place(v,f){
    if(!box?.width)return
    const name=v.dataset.clip
    const [ax,ay,lens,strength]=lastPose=shot(name,f,prior,first)
    const {width:w,height:h}=box
    const vert=w<h
    const size=Math.min(w*(vert?1.27:1.12),h*lens,vert?w*lens:Infinity)
    const x=(vert ? .5+(ax-.5)*.88:ax)*w-size*.746
    const boost=name==='breathe'?clamp((161-f)/86)*clamp(f/19):0
    const shelf=.068+clamp((w/h-.57)*3)*.067
    const y=(vert ? ay*.88+.033+shelf*boost : ay)*h-size*.28125
    v.style.transform='translate3d('+x+'px,'+y+'px,0) scale('+(size/w)+')'
    v.style.opacity=String(clamp(strength)*(vert ? .88:1))
    dust.sample(name,f,first,x,y,size)
  }
  function replay(){
    if(stopped())return
    finish()
    const current=front
    const pending=next
    front=next=null
    for(const v of [current,pending,stale])if(v){v.pause();v.remove();v.removeAttribute('src');v.load()}
    waiting=false;stale=prior=lastPose=null;first=true;cue=lastFrame=-1
    mind=behaviour()
    restart=true
    sync()
  }
  document.getElementById('replay21').addEventListener('click',replay)
  function finish(){
    write?.(1)
    write=null
  }
  function expose(v){
    if(v!==front||v.readyState<2)return
    if(restart){restart=false;dust.replay()}
    place(v,0)
    v.style.visibility=''
    v.dataset.current=''
    stage.dataset.action=v.dataset.clip
    if(!started){started=true;root.classList.add('has-life')}
    if(stale){
      const old=stale
      stale=null
      old.remove()
      old.removeAttribute('src')
      old.load()
    }
    if(!next)next=create(mind.next(v.dataset.clip))
  }
  function frame(v,seconds){
    if(front!==v||stopped())return
    const f=Math.round(seconds*24)
    if(!v.hasAttribute('data-current'))expose(v)
    if(f===lastFrame)return
    lastFrame=f
    const clip=v.dataset.clip
    place(v,f)
    // Each of these takes reaches its counterpart at frame 184 then starts drifting again.
    if(f>=184&&(clip==='watch'||clip==='settle'||clip==='rise'||clip==='dream')){
      waiting=true
      v.pause()
      finish()
      swap()
      return
    }
    const steps=beats[clip]
    const part=steps.findIndex(([from,to])=>f>=from&&f<=to)
    if(cue!==part){finish();cue=part;accent=''}
    if(part<0)return
    const [from,to]=steps[part]
    const id=document.querySelector('.sheet.is-current')?.id||'hero'
    if(!accent){
      accent=id
      write=ink(id)
    }
    if(accent!==id){finish();return}
    write?.(clamp((f-from)/(to-from)))
  }
  function observe(v){
    function receive(_,info){
      if(v!==front||v.ended)return
      frame(v,info.mediaTime)
      v.requestVideoFrameCallback(receive)
    }
    if(v.requestVideoFrameCallback)v.requestVideoFrameCallback(receive)
    else v.ontimeupdate=()=>frame(v,v.currentTime)
    v.onplaying=()=>{if(v===front&&!v.hasAttribute('data-current'))expose(v)}
    v.onended=()=>{if(v===front){waiting=true;finish();swap()}}
  }
  function swap(){
    if(!waiting||!next||next.readyState<2||stopped())return
    waiting=false
    prior=lastPose;first=false
    stale=front
    front=next
    next=null
    lastFrame=cue=-1
    observe(front)
    expose(front)
    sync()
  }
  function sync(){
    if(failed)return
    if(stopped()){
      glint?.cancel()
      if(front&&!front.paused)front.pause()
      return
    }
    if(!front){
      front=create('breathe')
      observe(front)
    }
    if(waiting){swap();return}
    if(front.paused&&!front.ended){
      const v=front
      v.play().catch(e=>{if(v===front&&e.name!=='AbortError')stage.dataset.blocked='true'})
    }
  }
  function layout(){
    const rect=stage.getBoundingClientRect()
    if(!rect.height){
      if(matchMedia('(prefers-reduced-motion: reduce)').matches){
        front?.pause()
        dust.staticMap()
      }
      return
    }
    box={width:rect.width,height:rect.height}

    if(front)place(front,Math.max(0,lastFrame))
    if(!laid){laid=true;sync()}
  }
  new ResizeObserver(layout).observe(stage)
  addEventListener('resize',layout)
  addEventListener('ad:motion',sync)
  addEventListener('pageshow',sync)
  document.addEventListener('visibilitychange',sync)
  const modal=new MutationObserver(sync)
  document.querySelectorAll('dialog').forEach(d=>modal.observe(d,{attributeFilter:['open']}))
  function greet(){
    if(stopped())return
    sync()
    if(front&&next&&front.duration-front.currentTime>1.2&&!['flight-out','wrap','settle','dream','lie-down','breathe'].includes(front.dataset.clip)){
      const prior=next
      next=create('breathe')
      prior.remove()
      prior.removeAttribute('src')
      prior.load()
    }else mind.request()
    glint?.cancel()
    glint=stage.animate([{filter:'brightness(1)'},{filter:'brightness(1.18) sepia(.17)',offset:.32},{filter:'brightness(1)'}],{duration:940,easing:'ease-in-out'})
  }
  return {sync,greet,get ready(){return started}}
}
