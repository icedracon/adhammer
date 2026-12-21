import {score} from '../sound.js'

const root=document.documentElement
const pause=document.querySelector('#pause')
const video=document.querySelector('video')
const reduce=matchMedia('(prefers-reduced-motion: reduce)')
const visible=()=>!document.hidden&&inView
const still=()=>reduce.matches||root.classList.contains('paused')
let inView=false
function playback(){
 if(still()||!visible()){
  video.pause()
  return
 }
 if(!video.hasAttribute('src')){
  video.src='../media/listen.mp4'
  video.loop=true
 }
 video.play().catch(()=>{})
}
function motion(){
 pause.hidden=reduce.matches
 pause.title=root.classList.contains('paused')?'Resume motion':'Pause motion'
 pause.setAttribute('aria-label',pause.title)
 playback()
 window.dispatchEvent(new Event('ad:motion'))
}
function preference(){
 try{root.classList.toggle('paused',localStorage.getItem('motion')==='paused')}catch{}
 motion()
}
pause.addEventListener('click',()=>{
 root.classList.toggle('paused')
 try{localStorage.setItem('motion',still()?'paused':'running')}catch{}
 motion()
})
video.addEventListener('timeupdate',()=>{
 if(!video.paused&&!still()&&visible())score('listen',Math.floor(video.currentTime*24))
})
window.addEventListener('pageshow',preference)
window.addEventListener('storage',e=>{if(e.key==='motion')preference()})
document.addEventListener('visibilitychange',playback)
reduce.addEventListener('change',motion)
motion()
new IntersectionObserver(([entry])=>{
 inView=entry.isIntersecting
 playback()
}).observe(document.querySelector('.astrolabe'))
function compact(){
 root.classList.toggle('reading-now',scrollY>50)
}
compact()
addEventListener('scroll',compact,{passive:true})
const links=[...document.querySelectorAll('aside a')]
if(links.length){
 const parts=links.map(link=>document.querySelector(link.hash))
 let active=-1
 function track(){
  const next=parts.reduce((current,node,i)=>node.getBoundingClientRect().top<=innerHeight*.33?i:current,0)
  if(next===active)return
  links[active]?.removeAttribute('aria-current')
  links[next].setAttribute('aria-current','location')
  active=next
 }
 addEventListener('scroll',track,{passive:true})
 addEventListener('resize',track)
 track()
}
if(!still()){
 const reveal=new IntersectionObserver(entries=>{
  for(const entry of entries){
   if(!entry.isIntersecting)continue
   reveal.unobserve(entry.target)
   if(!still())entry.target.animate([{opacity:.4,transform:'translateY(12px)'},{opacity:1,transform:'none'}],{duration:520,easing:'ease-out'})
  }
 })
 for(const el of document.querySelectorAll('.entry, .evidence, .paths'))reveal.observe(el)
 window.addEventListener('ad:motion',()=>{
  if(still())for(const node of document.querySelectorAll('.entry, .evidence, .paths'))node.getAnimations().forEach(a=>a.cancel())
 })
}
