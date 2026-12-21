const clamp=t=>Math.max(0,Math.min(1,t))
const smooth=t=>{t=clamp(t);return t*t*(3-2*t)}
const tau=2*Math.PI
function seeded(seed){
  return ()=>{seed=(seed*1664525+1013904223)>>>0;return seed/4294967296}
}
function aura(c,x,y,r,color,alpha=1){
  const fill=c.createRadialGradient(x,y,0,x,y,r)
  fill.addColorStop(0,color);fill.addColorStop(.26,color+'67');fill.addColorStop(1,color+'00')
  c.globalAlpha=alpha;c.fillStyle=fill;c.fillRect(x-r,y-r,r*2,r*2)
}
function texture(w,h,d,mid){
  const sky=document.createElement('canvas')
  sky.width=Math.ceil(w*d);sky.height=Math.ceil(h*d)
  const c=sky.getContext('2d')
  c.scale(d,d)
  const rand=seeded(591),s=Math.min(w,h)
  const noise=()=>rand()+rand()+rand()-1.5
  c.globalCompositeOperation='lighter'
  aura(c,w*.84,h*.26,s*.74,'#d39349',.064)
  aura(c,w*.14,h*.44,s*.77,'#3b90c4',.079)
  aura(c,w*.58,h*.98,s*.65,'#a95e26',.061)
  const dustScale=Math.min(1.8,w/1070)
  for(let i=0;i<1800*dustScale;i++){
    const x=rand()*w,y=rand()*h,k=rand()**5
    c.globalAlpha=(.07+k*.42)*(.36+Math.abs(x/w-.5))
    c.fillStyle=rand()>.47?'#ffd9a0':'#c2e8ff'
    const size=.48+1.15*k
    c.fillRect(x,y,size,size)
  }
  // Curved ground plane. Its threads carry no audit semantics.
  const plane=(u,v)=>mid+s*(.023+.21*Math.sin(3.87*u-.53+v*1.54)+.103*Math.sin(u*8.3+v*2.81-.3)+.21*v)
  for(let k=0;k<73;k++){
    const v=rand()*1.6-.81
    c.lineWidth=.32+rand()*.45
    c.strokeStyle=rand()>.42?'#f7c487':'#85b5cf'
    c.globalAlpha=.011+rand()*.047
    c.beginPath()
    for(let x=0;x<=w+6;x+=6)c.lineTo(x,plane(x/w,v))
    c.stroke()
  }
  for(let i=0;i<20200*dustScale;i++){
    const u=rand(),v=noise()*.3+(rand()>.81?.51:-.22)
    const x=u*w,y=plane(u,v)+noise()*s*.014
    const b=rand()**6,r=.44+b*1.2,edge=Math.pow(Math.abs(u-.5)*2,1.8)
    c.globalAlpha=(.06+.28*b)*(.29+edge)
    c.fillStyle=rand()>.22?'#e79444':'#ffedc5'
    c.fillRect(x,y,r,r)
    if(b>.97&&rand()>.74)aura(c,x,y,4+b*5,'#ff8c29',.19*edge)
  }
  c.save()
  c.translate(.5*w,.585*h)
  c.rotate(-.12)
  for(let j=0;j<8;j++){
    const r=(.479+j*.017+(j>3?.06:0))*s
    c.beginPath();c.arc(0,0,r,3.12+rand()*.76,tau-rand()*.48)
    c.globalAlpha=j===3?.205:.054;c.strokeStyle='#e7bf82';c.lineWidth=.68;c.stroke()
    if(j!==3)continue
    for(let i=0;i<260;i++){
      const a=3.36+i*.0112
      const x=Math.cos(a),y=Math.sin(a)
      const len=i%20===0?s*.013:i%5===0?5:2
      c.beginPath();c.moveTo(x*r,y*r);c.lineTo(x*(r+len),y*(r+len));c.globalAlpha=i%5===0?.32:.13;c.stroke()
      if(i%63===0){aura(c,x*r,y*r,9,'#ffb352',.46);aura(c,x*r,y*r,2,'#fff3bd',.85)}
    }
  }
  c.restore()
  return sky
}
export function constellation(still){
  const canvas=document.getElementById('atmosphere'),c=canvas.getContext('2d')
  const hero=document.getElementById('hero'),map=document.getElementById('map21')
  const links=[...map.querySelectorAll('.links21 b')]
  const stops=[...map.querySelectorAll('.waypoint')]
  const summary=hero.querySelector('.path-result'),report=document.getElementById('heroReport')
  const status=map.querySelector('.edge-state')
  const replay=document.querySelector('.case-control'),caption=replay.querySelector('small')
  const rand=seeded(473)
  const grains=Array.from({length:1850},(_,i)=>{
    const u=rand()
    const launch=17+Math.pow(rand(),.81)*40
    return {u,launch,land:Math.max(launch+12,41+u*39)+rand()*14,angle:rand()*tau,
      ring:rand()**.52,swirl:rand()*5+4,lum:rand()**2,r:rand()**4,side:i%2?-1:1}
  })
  const sparks=Array.from({length:112},()=>[rand(),rand(),rand(),rand()])
  const origins=[]
  let w,h,d,left,right,mid,sky,mode='',last,visible=true
  for(const [i,g] of [...hero.querySelectorAll('.glyph')].entries())g.style.setProperty('--order',i)
  function modeFor(name){
    if(mode===name)return
    mode=name
    map.dataset.scan=name
    const after=name==='rescan'
    status.textContent=after?'Removed':name==='original'?'AddMember':''
    report.href=after?'sample/rescan.html':'sample/original.html'
    report.firstChild.nodeValue=after?'Rescan report ':'Open report '
    summary.textContent=after?'Alice’s path is closed. IT-Ops still has access.':name==='original'?'Alice could reach Domain Admins through IT-Ops.':''
    caption.textContent=after?'Sample rescan':'Sample audit'
    map.setAttribute('aria-label',after?'Rescan. Helpdesk can no longer add members to IT-Ops. IT-Ops still belongs to Domain Admins, a critical path.':'Sample audit. Alice belongs to Helpdesk, which can add members to IT-Ops. IT-Ops belongs to Domain Admins.')
  }
  function geometry(){
    const a=canvas.getBoundingClientRect(),b=map.getBoundingClientRect()
    if(!a.width||!a.height)return
    w=a.width;h=a.height;d=Math.min(devicePixelRatio||1,1.65,2048/w,1920/h)
    left=b.left-a.left+b.width*.125;right=left+b.width*.75;mid=b.top-a.top
    canvas.width=Math.round(w*d);canvas.height=Math.round(h*d)
    sky=texture(w,h,d,mid)
    c.setTransform(d,0,0,d,0,0)
    if(still())paint(97,0,false)
    else if(last)sample(...last)
    else paint(0,0,false)
  }
  function paint(t,f,breathing){
    if(!sky||!visible||hero.inert)return
    c.globalAlpha=1;c.globalCompositeOperation='copy'
    c.drawImage(sky,0,0,w,h)
    c.globalCompositeOperation='lighter'
    const gap=(right-left)/3
    const heat=smooth((t-112)/25)
    if(t>30){
      for(let i=0;i<4;i++){
        const a=smooth((t-34-(3-i)*12)/16)*(i<2?1-.94*heat:1)
        aura(c,left+i*gap,mid,Math.min(112,gap*.46),i>=2&&heat>.45?'#ff7025':'#ffa239',.35*a)
      }
    }
    const power=breathing?smooth((f-14)/14)*smooth((84-f)/23):0
    if(power>0){
      const [x,y]=origins[f]||[w*.62,h*.34]
      const s=Math.min(w,h)
      aura(c,x,y,s*.18,'#ff8722',.43*power)
      aura(c,x,y,s*.055,'#ffab44',.72*power)
      aura(c,x,y,s*.012,'#fff6d6',.98*power)
    }
    if(breathing&&f>=17&&f<105){
      const view=Math.min(h,w)
      c.lineCap='round'
      const tip=origins[f]
      const intensity=smooth((f-16)/18)*smooth((86-f)/36)
      const length=clamp((f-16)/37)
      const dest=tip[0]-(tip[0]-left)*.93*length
      if(intensity>.01){
        const gold=c.createLinearGradient(tip[0],tip[1],dest,mid)
        gold.addColorStop(0,'#fff7c5');gold.addColorStop(.28,'#ffb12f');gold.addColorStop(.7,'#ff8524');gold.addColorStop(1,'#ff930000')
        c.strokeStyle=gold
        for(let j=0;j<19;j++){
          const r=j/18-.5,swirl=Math.sin(f*.133+r*4)
          c.lineWidth=.44+(j%4)*.32
          c.globalAlpha=intensity*(.064+.19*(1-Math.abs(r)*2))
          c.beginPath();c.moveTo(...tip)
          c.bezierCurveTo(tip[0]-view*.104,tip[1]+view*(.062+r*.056),
            tip[0]-view*.157,mid+view*(r*.22+swirl*.052),dest,mid+view*(r*.086-swirl*.018))
          c.stroke()
        }
      }
      c.fillStyle='#ffd899'
      const step=w<540?3:1
      for(let i=0;i<grains.length;i+=step){
        const p=grains[i]
        const g=(f-p.launch)/(p.land-p.launch)
        if(g<0||g>1)continue
        const start=origins[Math.round(p.launch)]||origins[f]
        const u=p.u
        const end=right-u*(right-left)
        const a=g*g*(3-2*g),body=Math.sin(g*Math.PI),swirl=p.angle+g*p.swirl
        const rad=(.012+.061*body)*view*p.ring*body
        const x=start[0]+(end-start[0])*a-view*.155*body*(1-g)+rad*Math.cos(swirl)
        const y=start[1]+(mid-start[1])*a+view*((w>h ? .076:.046)+.032*Math.sin(4*u))*body+rad*Math.sin(swirl)*.8
        const value=clamp(.5+p.lum*.9)*smooth(g/.09)*smooth((1-g)/.16)
        c.globalAlpha=value
        const size=.8+p.r*2.24
        c.fillRect(x,y,size,size*.78)
        if(p.r>.88){aura(c,x,y,7,'#ff9c29',value*.6);c.fillStyle='#ffde99'}
      }
    }
    if(t<111&&t>38){
      const q=clamp((t-40)/43)
      aura(c,right-(right-left)*q,mid,Math.min(gap*.43,75),'#ffb747',.55*smooth((92-t)/10))
    }
    if(t>109&&t<149){
      const k=smooth((t-109)/40)
      c.fillStyle='#ffc277'
      for(const [u,r,v,s] of sparks){
        const x=left+gap*(1+u)+v*15*k
        const y=mid-(v-.42)*k*Math.min(147,gap)*r
        c.globalAlpha=(1-k)*r
        c.fillRect(x,y,1.5*s+1,1.5*s+1)
      }
    }
    if(t>=132){
      const k=.5+.5*Math.cos(f*.077)
      aura(c,right-gap*.5,mid,gap*.24,'#ff6c17',.07+.12*k)
    }
  }
  function arrange(t){
    const changed=t>=122
    modeFor(changed?'rescan':t>=65?'original':'forming')
    for(let i=0;i<4;i++){
      const amount=smooth((t-34-(3-i)*12)/16)
      const data=stops[i]
      data.style.opacity=String(.24+.76*amount)
      data.style.transform=amount===1?'none':'translateY('+(5-5*amount)+'px)'
      if(i===3)break
      const progress=smooth((t-37-(2-i)*13)/18)
      const cut=i===1?smooth((t-109)/23):0
      const rightInset=cut*.5*100,leftInset=Math.max(cut*.5,1-progress)*100
      links[i].style.clipPath=progress===1&&!cut?'none':'inset(-22px '+rightInset+'% -22px '+leftInset+'%)'
    }
  }
  function sample(name,f,first,x,y,size){
    last=[name,f,first,x,y,size]
    const breath=name==='breathe'
    if(!visible||still()||hero.inert)return
    if(breath){
      const k=smooth((f-25)/37)
      const current=[x+size*(760-3*k)/1280,y+size*(284-4*k)/1280]
      origins[f]=current
      for(let i=f-1;i>=0&&!origins[i];i--)origins[i]=current
    }
    const t=first&&breath?f:170
    if(t<142||mode!=='rescan')arrange(t)
    replay.hidden=false
    if(t<155||breath&&f<110||!(f%3))paint(t,f,breath&&first)
  }
  function staticMap(){
    replay.hidden=true
    arrange(97)
    paint(97,0,false)
  }
  function reset(){
    replay.hidden=still()||!last
    if(still()){
      if(!last||!document.documentElement.classList.contains('paused')){
        staticMap()
      }
    }else if(last)sample(...last)
  }
  function replayIntro(){
    origins.length=0;last=null
    arrange(0)
    for(const el of hero.querySelectorAll('.mask>span,.glyph,.intro p,.audit-kicker,.launch')){
      for(const a of el.getAnimations())if(['focus21','settle21','etch21'].includes(a.animationName)){a.currentTime=0;a.play()}
    }
  }
  addEventListener('ad:motion',reset)
  new ResizeObserver(geometry).observe(canvas)
  new IntersectionObserver(([entry])=>{
    visible=entry.isIntersecting
    if(visible)reset()
  }).observe(hero)
  new MutationObserver(()=>{if(!hero.inert)reset()}).observe(hero,{attributeFilter:['inert']})
  geometry()
  reset()
  return {sample,replay:replayIntro,staticMap}
}
