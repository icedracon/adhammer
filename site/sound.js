const toggle=document.querySelector('#sound')
const label=toggle?.querySelector('span')
const Context=window.AudioContext||window.webkitAudioContext
const root=document.documentElement
const reduce=matchMedia('(prefers-reduced-motion: reduce)')
const still=()=>root.classList.contains('paused')||reduce.matches
const parts={
 growl:[.015,3.12],breath:[3.2,2.65],wind:[6,3.14],land:[9.3,1.68],
 glass:[11.1,2.69],crack:[14,1.88],sigh:[16,2.65],ring:[18.8,2.54],
 tick:[21.5,1.17],veil:[22.8,2.07]
}
// Source frames at 24 fps. The opening film runs faster than the roaming clips.
const cues={
 arrival:[[0,'growl',.85],[57,'ring',.4,.75],[76,'breath',.93]],
 breathe:[[15,'sigh',.52,.9,.18],[17,'veil',.45,1.05,.18],[42,'glass',.21,.76,-.1]],
 wrap:[[14,'veil',.54,.8,.24],[86,'wind',.28,.78,-.22],[137,'ring',.44,1.12,.22]],
 unwrap:[[29,'glass',.28,.75,.23],[102,'veil',.52,.86,-.24]],
 'flight-out':[[11,'wind',.69,.81,.22],[83,'veil',.44,.83,-.32],[129,'wind',.24,.72,-.53]],
 'flight-back':[[24,'veil',.46,.78,-.4],[57,'wind',.83,.91],[100,'veil',.43,1.04,.4]],
 settle:[[48,'sigh',.46,.77,.22],[93,'land',.58,.9,.21],[96,'crack',.26,.73,.32]],
 dream:[[42,'sigh',.27,.61,.26]],
 rise:[[62,'growl',.32,.88,.21],[102,'crack',.31,.88,.22],[105,'veil',.53,.8,.23]],
 'lie-down':[[82,'sigh',.39,.76],[127,'land',.39,.84],[129,'crack',.19,.78]],
 'lie-up':[[56,'crack',.26,.76],[60,'veil',.37,.87]],
 gaze:[[57,'sigh',.33,.86,.19]],listen:[[67,'veil',.19,.73,.15]],watch:[[96,'sigh',.24,.83,.15]]
}
const voices=new Set()
let ctx,master,bed,samples,loading,sleepTimer
let ambienceStarted=false
let enabled=false,live=false,clip='',frame=-1,first=false,lastClick=-1
function ramp(param,to,seconds){
 const now=ctx.currentTime
 const value=param.value
 param.cancelScheduledValues(now)
 param.setValueAtTime(value,now)
 param.linearRampToValueAtTime(to,now+seconds)
}
function silence(group){
 for(const v of voices){
  if(group&&v.group!==group)continue
  ramp(v.gain,0,.055)
  v.src.stop(ctx.currentTime+.06)
  voices.delete(v)
 }
}
function play(key,level,rate=1,pan=0,group='world',offset=0){
 if(!live||!samples||document.hidden||ctx.state!=='running')return
 const [start,duration]=parts[key]
 if(offset>duration-.12)return
 const src=ctx.createBufferSource(),gain=ctx.createGain()
 src.buffer=samples
 src.playbackRate.value=rate
 const now=ctx.currentTime,end=now+(duration-offset)/rate
 gain.gain.setValueAtTime(0,now)
 gain.gain.linearRampToValueAtTime(level,now+(offset ? .045 : .006))
 gain.gain.setValueAtTime(level,end-.045)
 gain.gain.linearRampToValueAtTime(0,end)
 src.connect(gain)
 if(pan&&ctx.createStereoPanner){
  const stereo=ctx.createStereoPanner()
  stereo.pan.value=pan
  gain.connect(stereo).connect(master)
 }else gain.connect(master)
 const v={src,gain:gain.gain,group}
 voices.add(v)
 src.onended=()=>{voices.delete(v);src.disconnect();gain.disconnect()}
 src.start(now,start+offset)
 src.stop(end)
}
function room(){
 if(!bed)return
 const level=clip==='dream' ? .32 : clip==='arrival' ? .5 : clip==='rise' ? .94 : .74
 ramp(bed.gain,root.classList.contains('paused')?0:level,1.15)
}
function cuesBetween(from,to,catchUp=false){
 if(!live||still())return
 const fps=clip==='arrival'?24*1.32:24
 for(const [at,key,volume,rate=1,pan=0] of cues[clip]||[]){
  if(at>from&&at<=to){
   const elapsed=(to-at)/fps
   play(key,volume,rate,pan,'world',catchUp||elapsed>.18?elapsed*rate:0)
  }
 }
 if(first&&clip==='breathe'&&from<122&&to>=122&&!catchUp&&document.querySelector('#hero:not([data-inspecting])')?.getBoundingClientRect().bottom>innerHeight*.2){
  play('crack',.34,.92,-.08)
 }
}
export function score(name,f,opening=false){
 if(name!==clip||f<frame){
  if(name==='arrival')silence('world')
  clip=name
  first=opening
  frame=-1
  room()
 }
 cuesBetween(frame,f)
 frame=f
}
export function endIntro(skipped){
 if(skipped)silence('world')
 clip=''
 frame=-1
 room()
}
export function story(phase){
 if(!live)return
 silence('story')
 if(phase==='before')play('glass',.48,1,.13,'story')
 if(phase==='open')play('ring',.64,.82,.04,'story')
 if(phase==='closed'){
  play('crack',.37,1.1,-.12,'story')
  play('ring',.38,1.34,.12,'story')
 }
}
function init(){
 ctx=new Context()
 master=ctx.createGain()
 master.gain.value=0
 const limiter=ctx.createDynamicsCompressor()
 limiter.threshold.value=-10
 limiter.knee.value=5
 limiter.ratio.value=8
 limiter.attack.value=.004
 limiter.release.value=.23
 master.connect(limiter).connect(ctx.destination)
 bed=ctx.createGain()
 bed.gain.value=0
 bed.connect(master)
}
async function decode(name){
 const response=await fetch(new URL('./media/'+name+'.mp3',import.meta.url))
 if(!response.ok)throw Error('Missing sound')
 return ctx.decodeAudioData(await response.arrayBuffer())
}
function load(){
 if(!loading)loading=decode('frost').then(data=>{samples=data}).catch(error=>{loading=null;throw error})
 return loading
}
async function valley(){
 ambienceStarted=true
 try{
  const data=await decode('valley')
  // Crossfade inside the decoded audio so encoder padding cannot click at the seam.
  const margin=Math.round(.08*data.sampleRate)
  const fade=2*margin,end=data.length-margin
  for(let channel=0;channel<data.numberOfChannels;channel++){
   const wave=data.getChannelData(channel)
   for(let i=0;i<fade;i++){
    const angle=i*Math.PI/(2*fade)
    wave[end-fade+i]=wave[end-fade+i]*Math.cos(angle)+wave[margin+i]*Math.sin(angle)
   }
  }
  const ambience=ctx.createBufferSource()
  ambience.buffer=data
  ambience.loop=true
  ambience.loopStart=(margin+fade)/data.sampleRate
  ambience.loopEnd=end/data.sampleRate
  ambience.connect(bed)
  ambience.start(0,ambience.loopStart)
  room()
 }catch{
  // Keep interactive cues available if the ambient track could not load.
  ambienceStarted=false
 }
}
function state(text){
 toggle.setAttribute('aria-pressed',String(enabled))
 toggle.title=text
 label.textContent=text
}
function stop(){
 live=false
 if(!master)return
 silence()
 ramp(master.gain,0,.055)
 clearTimeout(sleepTimer)
 sleepTimer=setTimeout(()=>{if(!live)ctx.suspend().catch(()=>{})},95)
}
async function activate(feedback,rewind=false){
 clearTimeout(sleepTimer)
 try{
  if(!master)init()
  await Promise.all([ctx.resume(),load()])
  if(!enabled||document.hidden||live)return
  if(ctx.state!=='running')throw Error('Audio unavailable')
  live=true
  if(!ambienceStarted)valley()
  state('Sound on')
  ramp(master.gain,.83,.1)
  room()
  if(rewind&&scrollY<10&&!location.hash&&!still()){
   window.dispatchEvent(new Event('ad:sound-intro'))
  }else if(feedback||clip==='arrival'){
   if(clip!=='arrival')play('ring',.44,1,0,'ui')
   cuesBetween(-1,frame,true)
  }
 }catch{
  enabled=false
  stop()
  state('Retry sound')
 }
}
export async function openingAudio(){
 if(waiting&&ctx?.state==='running')startSound(false)
 if(!enabled||live)return
 // Bound any delay on a slow connection. Late audio catches up to the video clock.
 await Promise.race([loading?.catch(()=>{}),new Promise(resolve=>setTimeout(resolve,480))])
}
function remember(enabled){
 try{localStorage.setItem('adhammer.sound',enabled?'on':'off')}catch{}
}
let waiting=false
function startSound(feedback=false,rewind=false){
 waiting=false
 enabled=true
 state('Loading…')
 return activate(feedback,rewind)
}
function tryAutoplay(){
 if(!waiting||document.hidden)return
 try{
  if(!master)init()
  // A blocked resume may stay pending until a real gesture. Never stall the movie.
  const ready=()=>{
   if(!waiting||document.hidden||ctx.state!=='running')return
   startSound(true)
  }
  if(ctx.state==='running')ready()
  else ctx.resume().then(ready).catch(()=>{})
 }catch{
  waiting=false
  state('Retry sound')
 }
}
if(toggle&&Context){
 toggle.hidden=false
 let muted=false
 try{muted=localStorage.getItem('adhammer.sound')==='off'}catch{}
 if(!muted){
  waiting=true
  state('Play sound')
  tryAutoplay()
 }
 toggle.addEventListener('click',()=>{
  remember(!enabled)
  if(enabled){
   enabled=false
   state('Sound off')
   stop()
  }else startSound(true,waiting&&(root.classList.contains('entering')||root.classList.contains('revealing')))
 })
 document.addEventListener('click',e=>{
  if(!waiting||!e.isTrusted||e.target.closest('#sound,#pause,#skip-intro'))return
  startSound(false)
 },true)
 document.addEventListener('click',e=>{
  if(!live||ctx.currentTime-lastClick<.1)return
  const el=e.target.closest('.switch [data-scan],[data-tech],.cell')
  if(!el)return
  lastClick=ctx.currentTime
  if(el.matches('.switch [data-scan]'))story(el.dataset.scan==='after'?'closed':'before')
  else{
   silence('ui')
   play('tick',.31,el.matches('.cell')?1.18:.86,0,'ui')
  }
 })
 window.addEventListener('ad:motion',()=>{
  if(still())silence('world')
  room()
 })
 document.addEventListener('visibilitychange',()=>{
  if(document.hidden)stop()
  else if(waiting)tryAutoplay()
  else if(enabled)activate(false)
 })
 window.addEventListener('pagehide',stop)
 window.addEventListener('pageshow',e=>{if(e.persisted&&enabled&&!document.hidden)activate(false)})
}
