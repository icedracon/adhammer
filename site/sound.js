const toggle=document.querySelector('#sound')
const label=toggle?.querySelector('span')
const Context=window.AudioContext||window.webkitAudioContext
const root=document.documentElement
const reduce=matchMedia('(prefers-reduced-motion: reduce)')
const still=()=>root.classList.contains('paused')||reduce.matches
const parts={
 growl:[.015,3.12],breath:[3.2,2.65],land:[9.3,1.68],
 sigh:[16,2.65],ring:[18.8,2.54],veil:[22.8,2.07]
}
// Source frames at 24 fps. The opening film runs faster than the roaming clips.
const cues={
 arrival:[[0,'growl',.85],[57,'ring',.4,.75],[76,'breath',.93]],
 breathe:[[15,'sigh',.18,.9,.12]],
 settle:[[48,'sigh',.14,.84,.1],[93,'land',.11,.86,.12]],
 dream:[[42,'sigh',.12,.7,.08]],
 'lie-down':[[82,'sigh',.15,.86],[127,'land',.1,.9]],
 listen:[[67,'sigh',.12,.88,.12]]
}
const portalCues={
 dive:[[0,'veil',.3,1.45],[.59,'ring',.18,1.28]],
 open:[[0,'sigh',.15,.92]]
}
let portal='',portalAt=0,portalIndex=0
let nextBreath=0,nextRest=0
const voices=new Set()
let ctx,master,bed,samples,loading,sleepTimer
let ambienceStarted=false
let enabled=false,live=false,clip='',frame=-1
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
function play(key,level,rate=1,pan=0,group='world',offset=0,delay=0){
 if(!live||!samples||document.hidden||ctx.state!=='running')return
 const [start,duration]=parts[key]
 if(offset>duration-.12)return
 const src=ctx.createBufferSource(),gain=ctx.createGain()
 src.buffer=samples
 src.playbackRate.value=rate
 const now=ctx.currentTime+delay,end=now+(duration-offset)/rate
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
 const level=clip==='arrival' ? .36 : clip==='dream' ? .07 : .11
 ramp(bed.gain,still()?0:level,.8)
}
function cuesBetween(from,to,catchUp=false){
 if(!live||still()||portal)return
 const fps=clip==='arrival'?24*1.32:24
 for(const [at,key,volume,rate=1,pan=0] of cues[clip]||[]){
  if(at<=from||at>to)continue
  const elapsed=(to-at)/fps
  if(clip!=='arrival'){
   if(elapsed>.25||catchUp||document.querySelector('dialog[open]'))continue
   if(key==='land'){
    if(ctx.currentTime<nextRest)continue
    nextRest=ctx.currentTime+6
   }
   if(key==='sigh'){
    if(ctx.currentTime<nextBreath)continue
    nextBreath=ctx.currentTime+9
   }
  }
  play(key,volume,rate,pan,'world',catchUp||elapsed>.18?elapsed*rate:0)
 }
}
export function score(name,f){
 if(name!==clip||f<frame){
  if(name==='arrival')silence('world')
  clip=name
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
 if(!live||still()||portal)return
 silence('story')
 if((phase==='open'||phase==='closed')&&ctx.currentTime>=nextBreath){
  nextBreath=ctx.currentTime+9
  play('sigh',.07,1.08,0,'story')
 }
}
function portalTick(){
 const cues=portalCues[portal]
 if(!cues||!live||still())return
 const elapsed=(performance.now()-portalAt)/1000
 // Schedule both cues on the audio clock so a late frame cannot skip the chime.
 while(portalIndex<cues.length){
  const [at,key,level,rate]=cues[portalIndex++]
  play(key,level,rate,0,'portal',Math.max(0,elapsed-at)*rate,Math.max(0,at-elapsed))
 }
}
export function portalSound(phase){
 if(phase==='covered'){
  portal=phase
  if(live)ramp(master.gain,0,.15)
  return
 }
 if(!phase){
  portal=''
  if(live)ramp(master.gain,.83,.2)
  return
 }
 silence('world')
 silence('portal')
 portal=phase
 portalAt=performance.now()
 portalIndex=0
 if(phase==='open')nextBreath=(ctx?.currentTime||0)+6
 portalTick()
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
 toggle.title=text==='Sound ready'?'Sound on after first interaction. Click to mute.':text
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
async function activate(){
 clearTimeout(sleepTimer)
 try{
  if(!master)init()
  await Promise.all([ctx.resume(),load()])
  if(!enabled||document.hidden||live)return
  if(ctx.state!=='running')throw Error('Audio unavailable')
  live=true
  if(!ambienceStarted)valley()
  state('Sound on')
  ramp(master.gain,portal==='covered'?0:.83,.1)
  room()
  if(portal)portalTick()
  else if(clip==='arrival')cuesBetween(-1,frame,true)
 }catch{
  enabled=false
  stop()
  state('Retry sound')
 }
}
export async function openingAudio(){
 if(waiting&&ctx?.state==='running')startSound()
 if(!enabled||live)return
 // Bound any delay on a slow connection. Late audio catches up to the video clock.
 await Promise.race([loading?.catch(()=>{}),new Promise(resolve=>setTimeout(resolve,480))])
}
function remember(enabled){
 try{localStorage.setItem('adhammer.sound',enabled?'on':'off')}catch{}
}
let waiting=false
function startSound(){
 waiting=false
 enabled=true
 state('Loading...')
 return activate()
}
function tryAutoplay(){
 if(!waiting||document.hidden)return
 try{
  if(!master)init()
  const ready=()=>{
   if(waiting&&!document.hidden&&ctx.state==='running')startSound()
  }
  if(ctx.state==='running')ready()
  else{
   if(!navigator.connection?.saveData)load().catch(()=>{})
   ctx.resume().then(ready).catch(()=>{})
  }
 }catch{
  waiting=enabled=false
  state('Retry sound')
 }
}
function preference(){
 let muted=false
 try{muted=localStorage.getItem('adhammer.sound')==='off'}catch{}
 waiting=enabled=!muted
 if(muted){
  stop()
  state('Sound off')
 }else{
  state('Sound ready')
  tryAutoplay()
 }
}
if(toggle&&Context){
 toggle.hidden=false
 preference()
 toggle.addEventListener('click',()=>{
  remember(!enabled)
  if(enabled){
   waiting=enabled=false
   state('Sound off')
   stop()
  }else startSound()
 })
 function unlock(e){
  if(!waiting||!e.isTrusted||e.target.closest?.('#sound')||e.ctrlKey||e.altKey||e.metaKey)return
  if(e.type==='keydown'&&['Shift','Control','Meta','Alt','Escape'].includes(e.key))return
  if(e.type==='pointerdown'&&e.pointerType!=='mouse')return
  startSound()
 }
 for(const type of ['pointerdown','pointerup','touchend','keydown','click']){
  document.addEventListener(type,unlock,{capture:true,passive:true})
 }
 window.addEventListener('ad:motion',()=>{
  if(still())silence()
  room()
 })
 document.addEventListener('visibilitychange',()=>{
  if(document.hidden)stop()
  else if(waiting)tryAutoplay()
  else if(enabled)activate()
 })
 window.addEventListener('storage',e=>{if(e.key==='adhammer.sound')preference()})
 window.addEventListener('pagehide',()=>{portal='';stop()})
 window.addEventListener('pageshow',e=>{if(e.persisted)preference()})
}
