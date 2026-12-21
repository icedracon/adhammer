const clamp=n=>Math.max(0,Math.min(1,n))

function route(dots,label,above,through,unit){
  const [a,b,c,d]=dots
  const left=label.left,right=label.right
  const end=left-Math.min((left-b.x)/2,6*unit)
  const top=label.top-7*unit
  let rise=Math.min(left-b.x,42*unit),fall=Math.min(c.x-right,42*unit)
  for(const r of above){
    if(r.right<left)rise=Math.min(rise,left-r.right)
    if(r.left>right)fall=Math.min(fall,r.left-right)
  }
  const path=document.createElementNS('http://www.w3.org/2000/svg','path')
  let line=`M${a.x} ${a.y} L${b.x} ${b.y}`
  if(through){
    line+=` L${left-rise} ${b.y} C${left-rise*.55} ${b.y} ${left-rise*.65} ${top+4*unit} ${left} ${top}`
    line+=` Q${(left+right)/2} ${top-16*unit} ${right} ${top}`
    line+=` C${right+fall*.65} ${top+4*unit} ${right+fall*.55} ${c.y} ${right+fall} ${c.y} L${c.x} ${c.y} L${d.x} ${d.y}`
  }else line+=` L${end} ${b.y}`
  path.setAttribute('d',line)
  // Sample by distance so the tight bend over a two-line label doesn't speed up.
  const length=path.getTotalLength(),steps=Math.ceil(length)
  return Array.from({length:steps+1},(_,i)=>path.getPointAtLength(i*length/steps))
}

function glow(ctx,x,y,r,alpha,hot=false){
  if(alpha<=0)return
  const g=ctx.createRadialGradient(x,y,0,x,y,r)
  g.addColorStop(0,hot?'#fff4dc':'#ffad42')
  g.addColorStop(.34,'rgba(253,139,26,.46)')
  g.addColorStop(1,'rgba(255,108,16,0)')
  ctx.globalAlpha=alpha
  ctx.fillStyle=g
  ctx.fillRect(x-r,y-r,r*2,r*2)
}

function spark(ctx,points,index,unit,ms,fade){
  const head=points[index],tail=Math.max(0,index-Math.round(172*unit))
  if(index===tail||fade<=0)return
  const light=ctx.createLinearGradient(points[tail].x,0,head.x,0)
  light.addColorStop(0,'rgba(255,160,48,0)')
  light.addColorStop(.72,'rgba(255,165,63,.5)')
  light.addColorStop(1,'#fffce9')
  ctx.strokeStyle=light
  for(let k=0;k<10;k++){
    ctx.beginPath()
    for(let i=0;i<=64;i++){
      const u=i/64,p=points[Math.round(tail+(index-tail)*u)]
      const drift=Math.sin(p.x*.038-ms*.005+k*.74)*(4.3+k*.51)
      const offset=k?unit*(1-u)*(drift+Math.cos(5*u+k)*5.2-(1-u)*8):0
      ctx.lineTo(p.x,p.y+offset)
    }
    ctx.globalAlpha=fade*(k?.32:1)
    ctx.lineWidth=k?.78:1.8
    ctx.stroke()
  }
  glow(ctx,head.x,head.y,26*unit,fade*.6)
  glow(ctx,head.x,head.y,7*unit,fade,true)
}

function smoke(ctx,{x,y},unit,out){
  const life=Math.sin(Math.PI*Math.sqrt(out))**.85
  const spread=Math.sin(Math.min(1,out*2.2)*Math.PI/2)*unit
  glow(ctx,x,y,33*unit,(1-out)**5*.82,true)
  for(const side of [-1,1]){
    const g=ctx.createLinearGradient(x,y,x-(side>0?47:96)*unit,y)
    g.addColorStop(0,'rgba(255,156,44,.09)')
    g.addColorStop(.26,'rgba(255,207,145,.155)')
    g.addColorStop(.72,'rgba(218,222,228,.07)')
    g.addColorStop(1,'rgba(190,197,207,0)')
    ctx.strokeStyle=g
    ctx.globalAlpha=life
    for(let j=0;j<22;j++){
      const seed=j/21,phase=seed*5.2,scale=spread*(.96+.08*seed)
      ctx.beginPath()
      for(let i=0;i<=48;i++){
        const k=i/48,angle=k*7.8+.44*phase-3.6*out
        const dx=-k*((side>0?42:108)+10*Math.sin(phase*.7+5*k+out*3))-out*6
        const dy=side*k*((side>0?39:34)+14*Math.sin(angle)+14*out+5*Math.sin(phase+3*k))
        ctx.lineTo(x+dx*scale,y+dy*scale)
      }
      ctx.lineWidth=.55+seed*.88
      ctx.stroke()
    }
  }
}

export function ember(still){
  const fix=document.getElementById('fix')
  const graph=fix?.querySelector('#scan-path'),switches=fix?.querySelector('#scan-view')
  if(!graph||!switches)return
  const canvas=document.createElement('canvas')
  const ctx=canvas.getContext('2d')
  if(!ctx)return
  canvas.setAttribute('aria-hidden','true')
  canvas.style.cssText='position:absolute;pointer-events:none;left:0;width:100%;mix-blend-mode:screen'
  const contrast=matchMedia('(forced-colors: active)')
  const skip=()=>still()||document.hidden||contrast.matches
  let original=fix.classList.contains('original'),frame=0
  function stop(){
    if(!frame)return
    cancelAnimationFrame(frame)
    frame=0
    canvas.remove()
  }

  function play(through){
    const box=graph.getBoundingClientRect()
    const label=graph.querySelector('strong')
    const nodes=graph.querySelectorAll('.stop i')
    if(!label||nodes.length!==4||!box.width)return
    const unit=Math.max(.55,Math.min(1.2,box.width/710))
    const margin=Math.ceil(78*unit)
    const top=box.top-margin
    const dots=Array.from(nodes,node=>{
      const r=node.getBoundingClientRect()
      return {x:r.left+r.width/2-box.left,y:r.top+r.height/2-top}
    })
    const bounds=label.getBoundingClientRect()
    const badge={left:bounds.left-box.left,right:bounds.right-box.left,top:bounds.top-top}
    if(dots[1].x>=badge.left||dots[2].x<=badge.right)return
    const width=box.width,height=margin+dots[0].y
    const clear=Array.from(graph.querySelectorAll('strong,.stop b,button,a'),el=>{
      const r=el.getBoundingClientRect()
      return {left:r.left-box.left,right:r.right-box.left,top:r.top-top,bottom:r.bottom-top,width:r.width,height:r.height}
    })
    const points=route(dots,badge,clear.filter(r=>r.bottom<dots[0].y),through,unit)
    const ratio=Math.min(2,devicePixelRatio*1.5)
    canvas.width=Math.ceil(width*ratio)
    canvas.height=Math.ceil(height*ratio)
    canvas.style.top=-margin+'px'
    canvas.style.height=height+'px'
    ctx.setTransform(canvas.width/width,0,0,canvas.height/height,0,0)
    ctx.globalCompositeOperation='lighter'
    graph.insertBefore(canvas,label)
    const start=performance.now(),duration=through?1050:530
    function draw(now){
      if(skip())return stop()
      const ms=now-start,t=clamp(ms/duration),out=clamp((ms-duration)/(through?590:1040))
      if(out>=1)return stop()
      const index=Math.round((points.length-1)*(.58*t+.42*t*t*(3-2*t)))
      const pos=points[index]
      ctx.clearRect(0,0,width,height)
      spark(ctx,points,index,unit,ms,clamp(t*9)*(1-clamp(out*3.7)))
      for(const dot of through?dots:dots.slice(0,2)){
        const near=1-clamp(Math.hypot(pos.x-dot.x,pos.y-dot.y)/(58*unit))
        glow(ctx,dot.x,dot.y,33*unit,.45*near*(1-out)**2,true)
      }
      if(!through&&out>0)smoke(ctx,pos,unit,out)
      for(const r of clear)ctx.clearRect(r.left-1,r.top-1,r.width+2,r.height+2)
      frame=requestAnimationFrame(draw)
    }
    frame=requestAnimationFrame(draw)
  }

  switches.addEventListener('click',event=>{
    if(!event.target.closest('button'))return
    stop()
    const next=fix.classList.contains('original')
    if(next===original)return
    original=next
    if(!skip())play(original)
  })
  addEventListener('resize',stop)
  addEventListener('pagehide',stop)
  document.addEventListener('visibilitychange',stop)
  document.getElementById('pause')?.addEventListener('click',stop)
  matchMedia('(prefers-reduced-motion: reduce)').addEventListener('change',stop)
  contrast.addEventListener('change',stop)
}
