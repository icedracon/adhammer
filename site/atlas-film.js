import {score} from './sound.js'
import {attention} from './glance.js'
import {valley} from './aerie.js'
import {constellation} from './particles.js'
import {ink} from './lettering.js'

const beats={
  gaze:[[36,78],[121,157]], listen:[[22,59],[100,142]], watch:[[32,69],[96,139]],
  breathe:[[24,59],[96,139]],'flight-out':[[12,51],[86,121]],'flight-back':[[23,62],[109,154]],
  wrap:[[27,65],[95,130]],unwrap:[[35,71],[113,151]],
  'lie-down':[[25,60],[83,120]],'lie-up':[[26,63],[99,144]],
  settle:[[34,69],[122,159]],dream:[[35,87],[116,159]],rise:[[16,61],[112,156]]
}
const clamp=n=>Math.min(1,Math.max(0,n))

function behaviour(){
  const after={'flight-out':'flight-back',wrap:'unwrap','lie-down':'lie-up',settle:'dream',dream:'rise'}
  const opening=['wrap','flight-out','settle','gaze','watch','lie-down']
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

// Lettering and sound follow the displayed frame, independently of scroll position.
export function cinema(still){
  const root=document.documentElement
  const stage=document.createElement('div')
  stage.id='companion'
  stage.setAttribute('aria-hidden','true')
  document.body.append(stage)
  let mind=behaviour()
  const stopped=()=>still()||root.classList.contains("entering")||document.hidden||!!document.querySelector('dialog[open]')
  let front,next,laid=false,failed=false,lastFrame=-1,write,accent='',cue=-1,started=false
  let stale=null,waiting=false,glint,box
  function create(name){
    const warm=name==='listen'&&document.getElementById('portal-film')
    const v=Object.assign(warm||document.createElement('video'),{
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
    if(warm){v.removeAttribute('id');v.hidden=false;if(v.error)v.load()}
    else v.src='media/'+name+'.mp4'
    stage.append(v)
    return v
  }
  const world=valley(stage)
  const look=attention(stage)
  let first=true,restart=false
  const dust=constellation(still)
  const intro=document.querySelector('#hero .intro')
  const map=document.getElementById('map21')
  function place(v,f){
    if(!box?.width)return
    const name=v.dataset.clip
    const [x,y,size,strength]=world.place(v,f,first)
    const w=box.width
    v.style.transform='translate3d('+x+'px,'+y+'px,0) scale('+(size/w)+')'
    v.style.opacity=String(clamp(strength))
    if(name==='flight-back'){
      const flash=clamp((f-58)/25)*clamp((137-f)/29)
      v.style.filter='brightness('+(1.11-.24*flash)+') saturate(.72)'
    }
    look(name,f,x,y,size)
    dust.sample(name,f,first,x,y,size)
  }
  function replay(){
    if(stopped())return
    finish()
    const current=front
    const pending=next
    front=next=null
    for(const v of [current,pending,stale])if(v){v.pause();v.remove();v.removeAttribute('src');v.load()}
    waiting=false;stale=null;first=true;cue=lastFrame=-1
    mind=behaviour()
    restart=true
    sync()
  }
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
    const mist=document.getElementById('passage')
    function queue(){
      if(v===front&&!next)next=create(mind.next(v.dataset.clip))
    }
    if(mist)mist.addEventListener('clear',queue,{once:true})
    else queue()
  }
  function frame(v,seconds){
    if(front!==v||stopped())return
    const f=Math.round(seconds*24)
    if(!v.hasAttribute('data-current'))expose(v)
    if(f===lastFrame)return
    lastFrame=f
    const clip=v.dataset.clip
    place(v,f)
    score(clip,f,first)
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
    first=false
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
      front=create(root.classList.contains('returning')?'listen':'breathe')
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
        world.layout({width:innerWidth,height:innerHeight,center:(intro.offsetTop+intro.offsetHeight+map.offsetTop-10)/2,limit:Math.max(160,map.offsetTop-intro.offsetTop-intro.offsetHeight-38)*1.82})
      }
      return
    }
    const upper=intro.offsetTop+intro.offsetHeight,lower=map.offsetTop
    const center=(upper+lower-10)/2
    const limit=rect.width<=670?Math.min(rect.width*1.27,Math.max(160,lower-upper-38)*1.82):rect.width*1.27
    box={width:rect.width,height:rect.height,center,limit,introBottom:upper}
    if(rect.width<=670){
      root.style.setProperty('--guardian-center',center+'px')
      root.style.setProperty('--guardian-limit',limit+'px')
    }

    world.layout(box)
    if(front)place(front,Math.max(0,lastFrame))
    if(!laid){laid=true;sync()}
  }
  const sizeObserver=new ResizeObserver(layout)
  sizeObserver.observe(stage)
  sizeObserver.observe(intro)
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
    glint=stage.animate([{filter:'brightness(1)'},{filter:'brightness(1.14)',offset:.32},{filter:'brightness(1)'}],{duration:940,easing:'ease-in-out'})
  }
  return {sync,greet,replay,get ready(){return started}}
}
