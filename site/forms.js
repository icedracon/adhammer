import {create} from './volume.js'

const {PI,sin,cos,min,max,hypot,exp}=Math
const mix=(a,b,t)=>a+(b-a)*t
const smooth=v=>{const x=min(1,max(v,0));return x*x*(3-2*x)}
const bell=x=>exp(-x*x)

// Sheet order. The first knot is the eye. The renderer consumes the sampled spine tail first.
const outlines={
  fix:[[470,241],[628,186],[792,127],[985,212],[1209,285],[1148,531],[971,727],[770,849],[547,707],[367,518],[325,366],[487,305]],
  findings:[[412,358],[521,210],[763,167],[968,256],[1027,458],[905,627],[640,665],[441,546],[422,384],[608,297],[804,396],[1002,610],[1208,765],[1361,739]],
  checks:[[351,355],[563,299],[671,418],[718,638],[774,765],[862,709],[1012,427],[1174,214],[1308,189],[1344,302],[1238,399]],
  paths:[[412,248],[626,173],[990,209],[1136,342],[980,452],[603,476],[403,624],[572,744],[1052,702],[1210,768],[1094,861],[825,871]],
  infinity:[[415,338],[576,242],[838,489],[1093,713],[1260,660],[1302,472],[1203,286],[1049,293],[817,512],[525,740],[285,690],[230,487],[287,370]],
  coil:[[460,276],[696,174],[1012,208],[1168,333],[1110,511],[907,563],[742,478],[748,349],[877,301],[935,425],[814,606],[583,768],[390,747],[353,640]],
  open:[[504,421],[546,238],[815,154],[1068,252],[1143,463],[1034,685],[865,791],[573,773],[409,650],[536,552],[885,549],[1228,699],[1352,809]],
  key:[[414,241],[672,150],[936,224],[979,419],[836,527],[576,514],[471,383],[510,321],[761,462],[989,638],[1201,785],[1292,692],[1153,604]],
  arch:[[362,674],[338,514],[391,326],[576,209],[808,198],[1062,310],[1191,512],[1158,685],[1072,752],[975,740],[1054,667],[1290,743],[1388,862]],
  hourglass:[[396,239],[688,171],[1084,186],[1183,249],[1000,372],[715,542],[436,723],[424,809],[804,858],[1166,799],[1116,695],[833,509],[538,347]],
  links:[[325,332],[505,205],[749,275],[822,474],[668,636],[492,600],[508,423],[739,409],[976,622],[1216,674],[1333,501],[1244,356],[1057,334],[925,466]],
  seal:[[514,284],[747,180],[1047,223],[1207,400],[1170,632],[976,814],[706,854],[464,761],[343,580],[432,456],[668,465],[787,602],[680,693],[520,647]],
  run:[[354,458],[512,285],[838,260],[1148,376],[1286,508],[1188,611],[883,770],[612,797],[433,690],[532,526],[817,506],[1137,516],[1324,480]],
  faq:[[436,373],[590,206],[875,149],[1128,232],[1180,397],[1030,511],[795,569],[737,675],[775,791],[857,811],[880,752],[818,726],[767,803]],
  end:[[917,557],[1083,412],[1214,433],[1242,564],[1141,621],[862,634],[675,615],[607,559],[707,529],[825,596],[665,665],[474,592],[326,670],[187,649],[87,672]]
}
const count=96
const points=n=>Array.from({length:n},()=>new Float32Array(6))

function sample(keys,index){
  const curve=[],distance=[0]
  for(let i=0;i<=(keys.length-1)*14;i++){
    const q=i/14,k=Math.floor(q),u=q-k,pt=[]
    for(let j=0;j<2;j++){
      const v=x=>keys[min(keys.length-1,max(0,k+x))][j]
      const a=v(-1),b=v(0),c=v(1),z=v(2)
      pt.push(b+.5*u*(c-a+u*(2*a-5*b+4*c-z+u*(3*(b-c)+z-a))))
    }
    if(i)distance.push(distance[i-1]+hypot(pt[0]-curve[i-1][0],pt[1]-curve[i-1][1]))
    curve.push(pt)
  }
  let p=1
  return Array.from({length:count+1},(_,i)=>{
    const t=i/count,x=distance.at(-1)*t
    while(p<distance.length-1&&distance[p]<x)p++
    const w=(x-distance[p-1])/(distance[p]-distance[p-1])
    return [mix(curve[p-1][0],curve[p][0],w),mix(curve[p-1][1],curve[p][1],w),cos(t*PI*2.45+index*.3)*135]
  })
}

const beats=['seal','fall','light','rise','join','light','space','key','join','fall','light','seal','join','rise','seal']
const models=Object.values(outlines).map(sample)
const select=i=>Number.isInteger(i)?max(0,min(models.length-1,i)):0
const maxSpeed=2100
const lead=.105
const brake=.24

function plan(arcs,from,index,direction,swing){
  const beat=beats[index]
  let duration=.76
  for(let i=0;i<=count;i++){
    const lag=i/count,old=from[i],dest=models[index][i],arc=arcs[i]
    const nod=1-smooth(lag*4),center=1-Math.abs(2*lag-1)
    const order=beat==='join'?center:beat==='key'?1-center:lag
    let dx=48*sin(lag*6+index)-30*nod,dy=(lag-.4)*103+32*sin(lag*PI*2.2)
    if(beat==='rise')dy=66*lag-32*nod
    if(beat==='fall')dy=-68*center-24
    if(beat==='join')dx=(dest[0]-768)*.16
    if(beat==='space'||beat==='key')dx=(768-dest[0])*.24
    if(beat==='seal')dy+=44*cos(PI*lag)
    if(index===3)dy+=123*bell((lag-.71)/.18)
    if(index===8)dy-=154*bell((lag-.39)/.19)
    arc[0]=dx*swing
    arc[1]=dy*swing
    arc[2]=direction*108*cos(PI*lag)*swing
    arc[3]=lead+.30*order
    arc[4]=index===9?.22*nod:0
    // A common duration bounds the fastest joint without stretching the spine locally.
    const travel=hypot(dest[0]-old[0],dest[1]-old[1],dest[2]-old[2])
    const bend=PI*hypot(arc[0],arc[1],arc[2])
    duration=max(duration,1.5*(travel+bend)/maxSpeed)
  }
  return duration
}

function advance(pose,from,arcs,model,age,duration){
  // Store position and its derivative together. The residual velocity dies out before mid-turn.
  const r=max(0,1-age/brake),carry=age*r*r*r,decay=r*r*(4*r-3)
  for(let i=0;i<=count;i++){
    const q=pose[i],old=from[i],arc=arcs[i],dest=model[i]
    const span=duration+arc[4],u=min(1,max(0,(age-arc[3])/span))
    const z=u*u*(3-2*u),speed=6*u*(1-u)/span
    const mid=sin(PI*z),slope=PI*cos(PI*z)
    for(let k=0;k<3;k++){
      const delta=dest[k]-old[k],velocity=old[k+3]
      q[k]=old[k]+delta*z+arc[k]*mid+velocity*carry
      q[k+3]=(delta+arc[k]*slope)*speed+velocity*decay
    }
  }
}

export async function mount(el,ui){
  const canvas=el.querySelector('canvas')
  const controller=new AbortController()
  const main=points(count+1),thin=points(count/2+1),chains=[thin,main]
  const from=points(count+1),pose=points(count+1),arcs=points(count+1)
  const pulse=new Float32Array(count+1)
  const sections=document.querySelectorAll('.sheet')
  const head=new Float32Array(4),eye=new Float32Array(4)
  const state={chains,head,eye,bodyYaw:0,recede:0,pan:-235,safe:1024,bank:0}
  const torch={x:0,y:0,strength:0}
  const pull={age:0,power:.82,x:0,y:0,tx:.93,ty:.37}
  let index=select(ui.selected),clock=0,began=-7,last=0,id=0,swing=1,duration=.76
  let exhale=-10,nextBreath=3.2,manual=false,fadeAt=Infinity
  let lookX=0,lookY=0,neckX=0,neckY=0,wordX=0,wordY=0,measureAt=0
  let overlap=0,returning=0,flare=0,moving=false
  let engine,ready=false,aspect=1,fit=1,ratio=1,dirty=true,painted=false
  ui.eye=[0,0]

  function awaken(){
    if(!id&&ready&&ui.visible&&!document.hidden)id=requestAnimationFrame(frame)
  }
  function settle(i){
    moving=false
    for(let n=0;n<=count;n++){
      pose[n].set(models[i][n])
      pose[n].fill(0,3)
    }
  }
  function change(next){
    for(let n=0;n<=count;n++)from[n].set(pose[n])
    swing=smooth((clock-began)/(duration+lead+.3))
    duration=plan(arcs,from,next,next>=index?1:-1,swing)
    index=next
    moving=true
    began=measureAt=clock
    if(!manual&&clock<exhale+.26)fadeAt=min(fadeAt,clock)
    nextBreath=max(nextBreath,clock+duration+1.55)
  }
  function target(i,instant=false){
    const next=select(i)
    if(instant||ui.still){
      if(ui.still||next!==index){
        exhale=-10
        nextBreath=clock+3.2
        fadeAt=Infinity
      }
      began=clock-7
      index=next
      settle(index)
      torch.strength=0
      if(ui.still){
        lookX=lookY=neckX=neckY=0
        pointerAt=-10
      }
      compose(0,true)
    }else if(next!==index)change(next)
    if(!ui.visible||ui.still||document.hidden){
      cancelAnimationFrame(id)
      last=id=0
    }
    awaken()
  }
  ui.draw=target
  ui.replay=()=>{
    if(ui.still||!ui.visible||document.hidden)return
    if(clock-began>=duration+lead+.3)settle((index+models.length-1)%models.length)
    change(index)
    awaken()
  }
  function breathe(requested){
    manual=requested
    fadeAt=Infinity
    exhale=clock+1.42
    nextBreath=exhale+10.8+2.1*sin(clock*.56)+1.4*cos(clock*.31)
  }
  ui.puff=()=>{
    const busy=clock<min(fadeAt+.18,exhale+1.58)&&clock>=exhale-1.42
    if(ui.still||!ui.visible||document.hidden||busy)return
    breathe(true)
    awaken()
  }

  function inhale(age){
    if(age<=0||age>=1)return null
    if(!state.pull){
      // Detach a wisp from the nearest lower fold. Do not drag its origin with the nose.
      const x=head[0]+69,y=min(head[1]+323*fit,921)
      pull.x=x
      pull.y=y
      pull.tx=.93
      pull.ty=.37
      let distance=216*fit
      for(let n=8;n<count-14;n+=2){
        const p=main[n]
        if(p[1]<head[1]+175*fit)continue
        const d=hypot(p[0]-x,p[1]-y)
        if(d>=distance)continue
        const a=main[n-1],b=main[n+1],dx=b[0]-a[0],dy=b[1]-a[1]
        const len=hypot(dx,dy)
        if(len<1)continue
        distance=d
        pull.x=p[0]
        pull.y=p[1]
        pull.tx=dx/len
        pull.ty=dy/len
      }
    }
    pull.age=age
    return pull
  }

  let targetX=0,targetY=0,pointerAt=-10
  window.addEventListener('pointermove',event=>{
    if(event.pointerType==='touch'||!ui.visible||ui.still)return
    const r=canvas.getBoundingClientRect()
    const x=r.left+ui.eye[0]*r.width/1536,y=r.top+ui.eye[1]*r.height/1024
    targetX=Math.tanh((event.clientX-x)/175)
    targetY=Math.tanh((event.clientY-y)/156)
    pointerAt=clock
  },{passive:true})
  document.documentElement.addEventListener('pointerleave',()=>pointerAt=-10)

  function locateWord(){
    const title=sections[index]?.querySelector(index===14?'.finale strong':'h2')
    const word=title?.querySelector('.gather-word[data-cinema],.gather-word[data-beat],.verdict')||title
    const box=word?.getBoundingClientRect(),r=canvas.getBoundingClientRect()
    if(!box?.width||!r.width){
      wordX=-.85
      wordY=.45
      return
    }
    const dx=box.left+box.width*.5-r.left-ui.eye[0]*r.width/1536
    const dy=box.top+box.height*.5-r.top-ui.eye[1]*r.height/1024
    const len=max(32,hypot(dx,dy))
    wordX=dx/len
    wordY=dy/len
  }

  function compose(dt,instant=false){
    const t=clock,age=t-began,quiet=!!ui.still,beat=beats[index]
    const snap=quiet||instant
    const breath=quiet?0:(.61+.12*cos(t*.64))*sin(t*1.38+.37*sin(t*.52)+.14*sin(t*.83))
    const twist=quiet?0:.76*sin(t*.78+.29*sin(t*.39))
    const launch=quiet?0:bell((age-.43)/.24)*swing
    if(!quiet&&ui.visible&&t>=nextBreath){
      if(ui.occluded||el.hasAttribute('data-film'))nextBreath=t+1.6
      else breathe(false)
    }
    const ex=quiet?-4:t-exhale
    const air=(manual?1:.66)*(1-smooth((t-fadeAt)/.18))
    const gathering=air*smooth((ex+1.3)/.49)*(1-smooth((ex+.42)/.38))
    const release=air*smooth((ex-.1)/.46)*(1-smooth((ex-.65)/.86))
    const blink=quiet?0:smooth((age-.52)/.24)*max(0,cos(.84+t*1.26+.63*sin(t*.82)))**210
    const glance=quiet?0:smooth((age-1.3)/.8)*max(0,sin(t*.69+.45*sin(t*.31)))**4
    const attention=1-smooth((age-(index===14?1.65:.48))/.46)
    if(!quiet&&attention>0&&ui.visible&&t>=measureAt){
      locateWord()
      measureAt=t+.16
    }
    const following=1-smooth((t-pointerAt-.95)/.73)
    const aimX=mix(mix(mix(-.53,.32,glance),targetX,following),-.6,gathering)
    const aimY=mix(mix(mix(.21+.47*sin(t*.41+index*.79),.81,glance),targetY,following),.86,gathering)
    const seek=1-exp(-dt*(7+17*attention))
    lookX+=(mix(aimX,wordX,attention)-lookX)*seek
    lookY+=(mix(aimY,wordY,attention)-lookY)*seek
    const follow=1-exp(-dt*10*smooth((age-.052)/.086))
    neckX+=(lookX-neckX)*follow
    neckY+=(lookY-neckY)*follow
    if(quiet)lookX=lookY=neckX=neckY=0
    const blend=snap?1:1-exp(-dt*8*smooth((age-lead)/.23))
    const crossing=index===4||index===7||index===9||index===10||index===11
    overlap=mix(overlap,+crossing,blend)
    returning=mix(returning,+(index===9),blend)
    const soften=snap?1:1-exp(-dt*14)
    flare=mix(flare,launch,soften)
    if(moving){
      if(snap||age>=duration+lead+.30)settle(index)
      else advance(pose,from,arcs,models[index],age,duration)
    }
    for(let i=0;i<=count;i++){
      const lag=i/count,q=pose[i]
      const nod=1-smooth(lag*4)
      const s=lag*7.5-t*1.48
      const zoom=1+q[2]*.00058
      const width=(1-.78*smooth((lag-.55)/.45))*smooth(lag*7)
      const wave=quiet||age>2?0:.58*swing*bell((age-.37-.76*lag)/.23)
      pulse[i]=mix(pulse[i],wave,soften)
      const p=main[count-i]
      const x=q[0]+(quiet?0:20*sin(s)+13*sin(s*.72)*lag+12*breath*nod)+neckX*21*nod
      const y=99+q[1]*.873+(quiet?0:9*cos(2*s)+13*twist*nod+12*breath+lag*lag*34*sin(s*.7))+
        (neckY*25-32*gathering+18*release)*nod
      p[0]=768+(x-768)*min(1,1.2/aspect)
      p[1]=512+(y-512)*fit
      p[2]=q[2]
      p[3]=max(7,(128+17*cos(lag*9)+19*pulse[i]+8*breath)*width*zoom*fit)
      p[4]=lag*4.65-.037*t
      p[5]=(.76+.14*cos(lag*13)+.12*breath+.11*pulse[i])*(.81+q[2]*.00145)*smooth((1-lag)*5)*(.46+.54*smooth(lag*7))
      if(overlap>.001){
        const back=overlap*bell((x-768)/214)*bell((y-535)/198)*smooth((80-q[2])/174)
        p[3]*=1-.21*back
        p[5]*=1-.53*back
      }
      if(returning>.001){
        const returnArc=returning*smooth((lag-.68)/.18)
        p[3]*=1+.58*returnArc
        p[5]*=1+1.15*returnArc
      }
    }
    const here=main[count],towards=main[count-6]
    head[0]=here[0]
    head[1]=here[1]
    head[2]=fit*(1.06+.034*breath+.03*flare)
    const angle=Math.atan2(towards[1]-here[1],max(1,towards[0]-here[0]))
    const tilt=.09+max(-.31,min(.2,(angle+.47)*.4))+.043*twist-.13*neckY-.10*flare+.11*gathering-.095*release
    head[3]=snap?tilt:head[3]+max(-1.6*dt,min(1.6*dt,(tilt-head[3])*(1-exp(-dt*14))))
    const c=cos(head[3]),s=sin(head[3])
    // Distribute clearance for both horn tips from rims.js along the neck.
    const top=head[1]+head[2]*min(165*s-279*c,298*s-282*c)
    if(top<54){
      const gap=54-top,drop=gap<32?gap*gap/64:gap-16
      for(let j=0;j<32;j++)main[count-j][1]+=drop*(1-smooth(j/32))
      head[1]=here[1]
    }
    for(let i=0;i<thin.length;i++){
      const p=main[i*2],q=thin[i],u=i/(thin.length-1)
      q.set(p)
      q[0]+=sin(u*19+.48*t)*35
      q[1]+=cos(u*13.7-.56*t)*51*fit
      q[2]+=68
      q[3]*=.74
      q[4]+=.76
      q[5]*=.64*sin(PI*u)
    }
    eye[0]=c*lookX+s*lookY
    eye[1]=c*lookY-s*lookX
    eye[2]=max(.96*blink,.28*release)
    eye[3]=breath
    ui.eye[0]=head[0]+(4*eye[0]*c-3*eye[1]*s)*head[2]/ratio
    ui.eye[1]=head[1]+(4*eye[0]*s+3*eye[1]*c)*head[2]
    const phase=smooth((age-.19)/(duration+.24))
    const warmth=beat==='light'?.38:beat==='key'||beat==='seal'?.20:0
    if(phase>0&&phase<1&&warmth&&swing>.35){
      const fire=count*(1-phase),j=min(count-1,Math.floor(fire))
      torch.x=mix(main[j][0],main[j+1][0],fire-j)
      torch.y=mix(main[j][1],main[j+1][1],fire-j)
      torch.strength=sin(PI*phase)**2*warmth*swing
    }else torch.strength*=exp(-dt*29)
    state.torch=!quiet&&torch.strength>.002?torch:null
    pull.power=.82*air
    state.pull=air>.001?inhale((ex+1.42)/1.38):null
    state.reflection=.135+.035*breath+.17*flare+.23*gathering
    state.breath=fadeAt===Infinity?ex:-4
    state.yaw=neckX*.095
    state.bank=mix(state.bank,.075*neckY*smooth((age-.185)/.28)*flare,soften)
    state.clock=t
    state.still=quiet
    state.dt=dt
    return state
  }

  function size(){
    const w=canvas.clientWidth,h=canvas.clientHeight
    if(!w||!h)return false
    aspect=w/h/1.5
    ratio=aspect**.76
    fit=min(1,aspect*1.28)
    return true
  }
  function frame(now){
    id=0
    if(!ready||!ui.visible||document.hidden){last=0;return}
    if(dirty){
      if(!size()){last=0;return}
      engine.resize(!!ui.still)
      dirty=false
    }
    const dt=last&&now-last<250?min(.085,max(0,(now-last)/1000)):0
    last=now
    if(!ui.still)clock+=dt
    const state=compose(dt)
    if(!ui.occluded||!painted)engine.draw(state)
    if(!painted){
      canvas.classList.add('live')
      painted=true
    }
    if(!ui.still)awaken()
  }
  const bounds=new ResizeObserver(()=>{
    dirty=true
    measureAt=clock
    awaken()
  })
  function fallback(){
    ready=false
    controller.abort()
    cancelAnimationFrame(id)
    bounds.disconnect()
    canvas.classList.remove('live')
    el.dataset.loaded='poster'
  }
  canvas.addEventListener('webglcontextlost',fallback,{once:true})
  size()
  target(ui.selected,true)
  try{
    engine=await create(canvas,!!ui.still,controller.signal)
    size()
    await engine.warm(compose(0))
    controller.signal.throwIfAborted()
    ready=true
    bounds.observe(canvas)
    el.dataset.loaded='yes'
    awaken()
  }catch(error){
    fallback()
    throw error
  }
}
