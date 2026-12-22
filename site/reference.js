const box=el=>el.getBoundingClientRect()
function reportLink(){
  const comparison=document.querySelector('.compare')
  const marks=comparison.querySelectorAll('.sync mark')
  const bridge=document.createElement('i')
  bridge.className='bridge'
  comparison.append(bridge)
  const resize=new ResizeObserver(()=>{
    const frame=box(comparison),[a,b]=Array.from(marks,box)
    const start=a.left+a.width/2-frame.left,end=b.left+b.width/2-frame.left
    const stacked=innerWidth<=760
    Object.assign(bridge.style,{
      top:Math.round(a.bottom-frame.top+1)+'px',
      left:(stacked?-10:start)+'px',
      width:(stacked?end+10:end-start)+'px',
      height:(stacked?b.bottom-a.bottom:0)+1+'px'
    })
    bridge.style.setProperty('--first',start+10+'px')
  })
  resize.observe(comparison)
}

function sourceChain(){
  const svg=box(document.querySelector('#thread'))
  const paths=['startGold','core','endGold'].map(id=>{
    const path=document.getElementById(id),length=path.getTotalLength()
    if(!length)return null
    return Array.from({length:13},(_,i)=>{
      const p=path.getPointAtLength(length*i/12)
      return [svg.left+p.x,svg.top+p.y]
    })
  })
  if(paths.includes(null))return null
  return {paths,dots:Array.from(document.querySelectorAll('#nodes circle'),box),tags:Array.from(document.querySelectorAll('#tags span'),box)}
}

function carryChain(chain,source){
  const frame=box(chain),stops=[...chain.querySelectorAll('.stop')]
  const targets=stops.map(s=>[box(s.firstElementChild),box(s.lastElementChild)])
  const style=getComputedStyle(chain)
  const timing={duration:parseFloat(style.getPropertyValue('--carry')),easing:style.getPropertyValue('--ease-in-out'),fill:'backwards'}
  const layer=document.createElement('div')
  layer.className='flight'
  const length=64
  layer.style.setProperty('--length',length+'px')
  layer.setAttribute('aria-hidden','true')
  chain.prepend(layer)
  const animations=[]
  const tween=(element,at)=>{
    const frames=Array.from({length:13},(_,i)=>({transform:at(i/12)}))
    animations.push(element.animate(frames,timing))
  }
  const center=r=>[r.left+r.width/2,r.top+r.height/2]
  const mix=(a,b,p)=>a+(b-a)*p
  const to=targets.map(([dot])=>center(dot))
  const phone=source.dots[0].left<innerWidth*.35
  const from=source.dots.map(center)
  function bend(i,axis,p){
    if(phone)return i===0&&axis===0?innerWidth*.03*Math.sin(p*Math.PI):0
    if(i>1)return 0
    // Clear the report actions vertically before crossing their column.
    const delta=from[i][axis]-to[i][axis]
    if(axis===0)return delta*(p-p*p)*.9
    return Math.max(0,delta)*((1-p)**4-(1-p))
  }
  const translate=(x,y)=>`translate(${x}px,${y}px)`
  for(const [i,stop] of stops.entries()){
    for(const [j,origin] of [source.dots[i],source.tags[i]].entries()){
      const dest=targets[i][j],a=center(origin),b=center(dest)
      const scale=origin.width/dest.width
      tween(stop.children[j],p=>{
        const pos=from[i].map((v,k)=>mix(v,to[i][k],p)+bend(i,k,p)-b[k])
        if(j){
          const x=a[0]-from[i][0],y=a[1]-from[i][1],u=b[0]-to[i][0],v=b[1]-to[i][1]
          if(i===0){
            const turn=-.79*Math.max(dest.width,origin.width)
            pos[0]+=mix(mix(x,turn,bound(p*3)),u,bound(3*p-2))
            pos[1]+=mix(y,v,bound(p*3-1))
          }else if(phone&&i!==2){
            pos[0]+=mix(x,u,p)
            pos[1]+=mix(y,v,p)
          }else{
            const corner=i===3?.58:.33
            pos[0]+=mix(x,u,bound((p-corner)/(1-corner)))
            pos[1]+=mix(y,v,bound(p/corner))
          }
        }
        return translate(...pos)+` scale(${mix(scale,1,p)})`
      })
    }
  }
  // Each short segment shares its endpoints with its neighbours, including the four stops.
  source.paths.forEach((path,i)=>{
    function point(j,p){
      const t=j/(path.length-1)
      return [
        mix(path[j][0],mix(to[i][0],to[i+1][0],t),p)+mix(bend(i,0,p),bend(i+1,0,p),t)-frame.left,
        mix(path[j][1],to[i][1],p)+mix(bend(i,1,p),bend(i+1,1,p),t)-frame.top
      ]
    }
    for(let j=1;j<path.length;j++){
      const link=document.createElement('i')
      layer.append(link)
      tween(link,p=>{
        const [x,y]=point(j-1,p),[u,v]=point(j,p)
        return translate(x,y)+` rotate(${Math.atan2(v-y,u-x)}rad) scaleX(${(Math.hypot(u-x,v-y)+.9)/length})`
      })
    }
  })
  return ()=>{for(const a of animations)a.cancel();layer.remove()}
}

export function reference(still){
  const sheets=[...document.querySelectorAll('.sheet')]
  const pending=new Set(sheets)
  const special={fix:'.broken','cat-3':'.worked','cat-7':'.limit',report:'.excerpt:nth-child(2) mark',end:'.wordmark'}
  const anchors=new Map(sheets.map(s=>[s,s.querySelector(special[s.id]||'.remaining,nav,.worked .found,.terminal,.questions')]))
  const timers=new Map(),fix=document.getElementById('fix'),account=document.getElementById('cat-3')
  let last=scrollY, stamp=performance.now(), skip=0, rapid=0, observer,midpoint,clearChain
  reportLink()
  const switcher=document.getElementById('scan-view')
  const graph=document.getElementById('scan-path')
  const verdict=fix.querySelector('.verdict')
  const resolved=fix.querySelector('.resolved summary span')
  const actions=document.getElementById('scan-actions')
  const [rescanReport,originalReport]=actions.children
  const scans=[...switcher.querySelectorAll('button')]
  scans.forEach((button,i)=>button.addEventListener('click',()=>{
    settle(fix)
    const original=i===0
    fix.classList.toggle('original',original)
    scans.forEach(b=>b.setAttribute('aria-pressed',String(button===b)))
    verdict.removeAttribute('aria-label')
    verdict.textContent=original?'was open.':'is closed.'
    resolved.textContent=original?'4 issues resolved later':'4 issues resolved'
    const [primary,secondary]=original?[originalReport,rescanReport]:[rescanReport,originalReport]
    primary.className='primary'
    secondary.className='secondary'
    if(actions.firstElementChild!==primary)actions.prepend(primary)
    graph.setAttribute('aria-label',original?'Alice’s path before the fix':'Alice’s path after the fix')
    graph.querySelector('strong').textContent=original?'AddMember granted':'AddMember removed'
  }))
  switcher.hidden=false
  function syncMotion(){
    for(const s of pending)if(special[s.id])s.classList.toggle('waiting',!still())
  }
  syncMotion()
  document.querySelectorAll('.remaining details').forEach((d,i)=>d.style.setProperty('--i',i))
  function settle(section){
    if(!section)return
    clearTimeout(timers.get(section))
    if(section===fix&&clearChain){clearChain();clearChain=null}
    section.classList.remove('entering','carrying','waiting','primed')
    section.classList.add('settled')
    pending.delete(section)
    observer?.unobserve(section.querySelector('h2'))
    if(anchors.get(section))observer?.unobserve(anchors.get(section))
    if(section===account)midpoint?.disconnect()
  }
  function enter(sheet,carry=false){
    pending.delete(sheet)
    sheet.classList.remove('waiting','settled')
    sheet.classList.add('entering')
    const duration=carry?1160:({'cat-7':720})[sheet.id]||550
    timers.set(sheet,setTimeout(()=>settle(sheet),duration))
  }
  function navigate(){
    const target=document.getElementById(location.hash.slice(1))
    const rule=target?.closest('.check')
    if(rule)rule.open=true
    settle(target?.closest('.sheet'))
    skip=performance.now()+180
  }
  function observe(){
    observer?.disconnect()
    midpoint?.disconnect()
    const ratio=Math.min(.5,innerHeight*.49/anchors.get(account).offsetHeight)
    midpoint=new IntersectionObserver(entries=>{
      if(entries.some(e=>e.isIntersecting&&e.intersectionRatio>=ratio)&&pending.has(account)){
        midpoint.disconnect()
        if(still()||performance.now()<skip)settle(account)
        else enter(account)
      }
    },{rootMargin:'0px 0px -'+Math.round(innerHeight*.50)+'px 0px',threshold:ratio})
    observer=new IntersectionObserver(entries=>{
      for(const e of entries){
        if(!e.isIntersecting)continue
        const sheet=e.target.closest('.sheet')
        if(!pending.has(sheet))continue
        observer.unobserve(e.target)
        if(still()||performance.now()<Math.max(skip,special[sheet.id]?0:rapid)||e.boundingClientRect.top<innerHeight*.58){
          settle(sheet)
          continue
        }
        const accent=anchors.get(sheet)
        if(sheet===account){
          sheet.classList.add('primed')
          midpoint.observe(accent)
          continue
        }
        if(e.target!==accent&&accent&&accent.getBoundingClientRect().top>innerHeight*.85){
          sheet.classList.add('primed')
          observer.observe(accent)
          continue
        }
        enter(sheet)
      }
    },{rootMargin:'0px 0px -'+Math.round(innerHeight*.15)+'px 0px'})
    for(const sheet of pending){
      if(sheet===account&&sheet.classList.contains('primed'))midpoint.observe(anchors.get(sheet))
      else observer.observe(special[sheet.id]||sheet.classList.contains('primed')?anchors.get(sheet):sheet.querySelector('h2'))
    }
  }
  document.getElementById('see-fix').addEventListener('click',event=>{
    if(still()||event.button!==0||event.ctrlKey||event.metaKey||event.altKey||event.shiftKey)return
    const source=sourceChain()
    if(!source)return
    event.preventDefault()
    settle(fix)
    history.pushState(null,'','#fix')
    fix.tabIndex=-1
    fix.focus({preventScroll:true})
    fix.scrollIntoView({behavior:'instant'})
    last=scrollY
    stamp=performance.now()
    fix.classList.add('carrying')
    enter(fix,true)
    clearChain=carryChain(anchors.get(fix),source)
  })
  document.getElementById('reference').addEventListener('toggle',event=>{
    if(event.target.open)settle(event.target.closest('.sheet'))
  },true)
  if(location.hash)navigate()
  addEventListener('hashchange',navigate)
  addEventListener('popstate',navigate)
  addEventListener('focusin',e=>settle(e.target.closest('.sheet')))
  function interrupt(){
    document.querySelectorAll('.primed,.entering').forEach(settle)
  }
  addEventListener('resize',()=>{if(clearChain)settle(fix);observe()})
  const preference=()=>{interrupt();syncMotion()}
  document.getElementById('pause').addEventListener('click',preference)
  matchMedia('(prefers-reduced-motion: reduce)').addEventListener('change',preference)
  addEventListener('popstate',interrupt)
  addEventListener('scroll',()=>{
    const now=performance.now(),dy=scrollY-last
    if(dy<0||dy>Math.max(140,2.65*(now-stamp))){
      skip=now+130
      interrupt()
    }else if(dy>Math.max(50,2.65*(now-stamp))){
      rapid=now+130
      for(const sheet of document.querySelectorAll('.primed,.entering'))if(!special[sheet.id])settle(sheet)
    }
    last=scrollY
    stamp=now
  },{passive:true})
  observe()
  document.querySelectorAll('.copy').forEach(button=>{
    let timer
    button.onclick=async()=>{
      const code=button.previousElementSibling, message=button.nextElementSibling
      try{
        await navigator.clipboard.writeText(code.textContent)
        message.textContent='Copied'
      }catch{
        getSelection().selectAllChildren(code)
        message.textContent=document.execCommand('copy')?'Copied':'Select and copy'
      }
      clearTimeout(timer)
      timer=setTimeout(()=>message.textContent='',1600)
    }
  })
}

const bound=x=>Math.min(1,Math.max(0,x))
