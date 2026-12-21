const mix=(a,b,f)=>a+(b-a)*f
const clamp=n=>Math.max(0,Math.min(1,n))
const smooth=(a,b,t)=>{const k=clamp((t-a)/(b-a));return k*k*(3-2*k)}
const {sin,cos,PI}=Math
const rest=[[-95,843,0,12],[133,903,-15,89],[429,816,0,122],[700,904,-118,131],[939,887,-85,103],[983,771,43,104],[837,707,166,107],[1084,623,-25,148],[1305,501,-55,158],[1341,345,-40,139],[1192,226,0,111],[1012,261,0,56]]
const trace=[[-116,946,0,13],[137,829,35,96],[374,810,75,124],[557,803,50,148],[740,810,35,154],[913,713,70,171],[1076,592,88,180],[1282,487,59,166],[1390,343,0,147],[1340,207,-53,141],[1197,173,-25,121],[1044,186,0,55]]
const finish=[[535,808,0,4],[759,851,0,87],[948,832,5,103],[1101,889,31,119],[1208,821,0,97],[1135,740,60,97],[1004,696,85,97],[1143,610,26,133],[1310,467,0,127],[1322,343,-30,114],[1191,255,0,104],[1046,277,0,51]]
// Tail to throat, measured relative to the eye in the 768 px video crop.
const upright=[[130,450,5],[274,459,21],[331,387,28],[256,320,34],[55,369,48],[-67,340,55],[-97,246,63],[-22,201,67],[170,177,74],[260,83,66],[221,-9,64],[95,-42,46]]
const tucked=[[88,179,5],[121,145,24],[-35,184,34],[-162,164,46],[-180,103,44],[-100,69,50],[46,79,56],[217,89,60],[322,50,65],[318,-36,65],[226,-91,55],[91,-90,41]]
const views=[null,[920,344,1.04,.02,-.40],[614,325,.87,-.08,.025],[771,437,1.22,.075,.365]]
const home=[204,162,.63,.03,.27,0,.24]
function roam(p){return [p[0]>330?185:518,157,.6,-.21,.34,0,.2]}
function look(p){return [p[0]-40,165,.64,.14,.21,0,1]}
function lieDown(p){return [p[0]+42,174,.6,.12,.14,1,.18]}
function sleep(p){return [p[0],184,.56,-.11,.03,1,0]}
export function background(){
  let pose,from,to,action,start,span,running,landed,arrival,lookDown
  function reset(){
    pose=home.slice()
    running=landed=false
    lookDown=0
    action=roam
  }
  function begin(next,clock,duration){
    from=pose.slice()
    action=next
    to=next(from)
    span=duration
    start=clock
  }
  function update(clock,proof,result,idle,mobile){
    const asleep=idle>=20000
    if(proof){
      if(asleep&&action!==sleep)begin(sleep,clock,2.35)
      else if(!running||(!asleep&&action===sleep))begin(roam,clock,3.85)
      else if(action!==sleep&&clock>start+span+.55){
        if(action===roam)begin(look,clock,2.2)
        else if(action===look)begin(lieDown,clock,3.35)
        else begin(roam,clock,4.8)
      }
      const f=smooth(0,span,clock-start)
      for(let j=0;j<pose.length;j++)pose[j]=mix(from[j],to[j],f)
      pose[1]-=sin(PI*f)*(action===roam?10:5)
      pose[4]+=.11*sin(PI*f)
      pose[3]+=.18*sin(PI*f)
      if(action===roam){
        const glance=smooth(.1,1.26,clock-start)*(1-smooth(1.55,3.15,clock-start))
        pose[1]=mix(pose[1],163,glance)
        pose[2]=mix(pose[2],.59,glance)
        pose[3]=mix(pose[3],.62,glance)
        pose[4]=mix(pose[4],-.15,glance)
        pose[6]=mix(pose[6],.84,glance)
      }
    }
    let leadY=0
    if(result){
      if(!landed)arrival=clock
      const u=(clock-arrival)%10.5
      const down=smooth(.35,2.95,u)*(1-smooth(3.55,5.9,u))
      leadY=2.4*(smooth(.23,.59,u)*(1-smooth(3.43,3.79,u))-down)
      lookDown=down-.4*smooth(6.3,7.65,u)*(1-smooth(8.2,10.4,u))
    }else if(proof)lookDown=0
    running=proof
    landed=result
    const [x,y,size,yaw,roll,curl,attention]=pose
    const name=asleep?'sleep':result?'look':action===lieDown?'lie down':action.name
    return {x,y:y*(mobile?1.61:1),size:size*(mobile?1.43:1),yaw,roll,curl,attention,lookDown,leadY,name}
  }
  reset()
  return {reset,update}
}

export function cameraAt(cam,back,approach){
  const a=sin(PI*cam),b=sin(PI*back),c=sin(PI*approach)
  return [768-49*a-86*b+139*c,512+42*a-42*b+24*c,1+.077*a-.108*b+.166*c]
}

const array=n=>Array.from({length:n},()=>new Float32Array(6))
const knots=array(12),main=array(73),eddy=array(49),head=new Float32Array(4)
const chains=[eddy,main]
// Projected neck-to-tip guides. The free end sweeps outside the coil before settling.
const sweepKeys=[
  [355,186,456,99,572,78,692,124,819,180,950,185,1076,143,1197,90,1320,90,1450,142,1592,182,1748,162],
  [540,254,641,140,745,102,850,155,927,246,1027,283,1133,243,1214,154,1312,85,1433,79,1557,117,1688,166],
  [741,310,854,199,971,184,1058,256,1074,386,1115,491,1224,532,1335,485,1413,367,1472,228,1564,133,1690,119],
  [900,311,1057,238,1179,294,1204,428,1126,552,1040,641,1108,723,1243,753,1375,793,1510,795,1640,765,1760,682],
  [1012,292,1158,258,1300,344,1297,468,1143,605,1004,696,1125,743,1233,824,1163,928,1050,996,973,1108,988,1253]
]
function cubic(a,b,c,d,u){
  return b+.5*u*(c-a+u*(2*a-5*b+4*c-d+u*(3*(b-c)+d-a)))
}
function guide(index,start,end,time){
  const i=Math.floor(time)
  const at=k=>k===0?start:k===6?end:sweepKeys[k<1?0:k>5?4:k-1][index]
  return cubic(at(i-1),at(i),at(i+1),at(i+2),time-i)
}
function sweep(){
  for(let i=0;i<main.length;i++){
    const q=11*i/72,k=Math.min(10,Math.floor(q)),u=q-k
    const a=knots[Math.max(k-1,0)],b=knots[k],c=knots[k+1],d=knots[Math.min(11,k+2)]
    for(let j=0;j<6;j++){
      main[i][j]=cubic(a[j],b[j],c[j],d[j],u)
    }
  }
}
function depart(bend,head,arrival,curl,far){
  const open=arrival?.kind==='idle'?smooth(12,59,arrival.frame)*(1-smooth(142,190,arrival.frame)):0
  // Use the same scroll position in both directions, even after a mid-turn reversal.
  const drag=bend*(1-bend)*(1-far)
  const tip=open*(1-curl)
  const tailX=head[0]+(mix(upright[0][0],tucked[0][0],curl)+tip*204)/.77-knots[0][0]
  const tailY=head[1]+(mix(upright[0][1],tucked[0][1],curl)+tip*16)/.77-knots[0][1]
  const throat=knots[11],shoulder=knots[9]
  const dx=shoulder[0]-throat[0],dy=shoulder[1]-throat[1]
  const tx=mix(upright[9][0]-upright[11][0],tucked[9][0]-tucked[11][0],curl)
  const ty=mix(upright[9][1]-upright[11][1],tucked[9][1]-tucked[11][1],curl)
  const turn=(dy*tx-dx*ty)/Math.max(1,Math.hypot(dx,dy)*Math.hypot(tx,ty))
  for(let i=11;i>=0;i--){
    const q=knots[i],low=tucked[i],[x,y]=upright[i]
    const tail=tip*Math.max(0,1-i/2)
    const hold=.42*drag*(1-smooth(2,7,i))
    q[0]=mix(q[0],head[0]+(mix(x,low[0],curl)+tail*204)/.77,bend)-hold*tailX
    q[1]=mix(q[1],head[1]+(mix(y,low[1],curl)+tail*16)/.77,bend)-hold*tailY
    if(drag&&i>7&&i<11){
      const angle=.64*turn*drag*sin(PI*(11-i)/4)
      const c=cos(angle),s=sin(angle),u=q[0]-throat[0],v=q[1]-throat[1]
      q[0]=throat[0]+u*c-v*s
      q[1]=throat[1]+u*s+v*c
    }
  }
}
export function dragon(pose,cam,back,approach,view,mobile,bend=0,arrival){
  const {bg,clock:t,aim,eye,sleep,flight=0}=pose
  const camera=cameraAt(cam,back,approach)
  const far=back*(1-approach),preview=views[view]
  const a=sin(PI*cam),b=sin(PI*back),c=sin(PI*approach)
  const wave=eye[3],look=bg.lookDown*approach*(1-sleep)
  const follow=mix(1,.22+.78*bg.attention,far)*(1-sleep)
  const dx=aim[0]*follow-18*sleep*(1-far)-34*look
  let aimY=aim[1]
  if(bg.leadY&&!preview)aimY+=bg.leadY*(1-bend)*(1-smooth(0,.35,Math.hypot(eye[0],eye[1])))
  const dy=aimY*follow+(mix(200,143,approach)*sleep+82*look)*(1-far)+wave*(6+3*sleep)
  const nearX=mix(mobile?797:959,mobile?774:972,cam)
  const nearY=mix(mobile?328:284,mobile?295:263,cam)
  const endX=mobile?797:947,endY=mobile?328:288
  const x=mix(mix(nearX,bg.x,back),endX,approach)+dx-133*a+34*b+93*c
  const y=mix(mix(nearY,bg.y,back),endY,approach)+dy+98*a-45*b+162*c
  const scale=mix(mix(mobile?1.04:1,bg.size,back),mobile?1.04:.96,approach)
  const k=camera[2]*(1-.00038*(122*a+74*b+266*c))
  const bank=smooth(.03,.29,flight)*(1-smooth(.35,.68,flight))
  const surge=smooth(.11,.40,flight)*(1-smooth(.43,.79,flight))
  head[0]=768+(x-camera[0])*k+surge*99
  head[1]=512+(y-camera[1])*k+bank*34
  head[2]=scale*k*(1+.045*a+.155*c)
  head[3]=mix(.18*cam*(1-approach),bg.roll,far)+aim[2]*follow*(1-.72*far)-.15*sleep*(1-far)-.2*look-.19*a+.25*b-.28*c
  head[3]=mix(head[3],-.17+.4*aim[2]*follow,bank)
  let yaw=pose.yaw*follow+bg.yaw*far*(1-bank)-.28*a-.24*b+.32*c-.22*look+.38*bank
  if(preview){head.set(preview.slice(0,4));yaw=preview[4]}
  const curl=arrival?.rest||0
  if(bend){
    head[0]=mix(head[0],924,bend)
    head[1]=mix(head[1],302+282*curl,bend)
    head[2]=mix(head[2],.96,bend)
    head[3]=mix(head[3],.04+.11*curl-(arrival?.head||0)*PI/180,bend)
    yaw*=1-bend
  }
  const twitch=(.5+.5*sin(t*.43))**26*sin(t*3.3)
  const time=6*clamp((flight-.08)/.78)
  const guided=flight>0&&time<6
  const shoulder=mobile?smooth(.22,.72,flight):0,tip=mobile?smooth(.61,.84,flight):0
  const open=smooth(.08,.42,flight)*(1-smooth(.65,.88,flight))
  for(let i=0;i<12;i++){
    const lag=(11-i)/11,neck=smooth(.64,1,1-lag)
    const f=cam-.21*a*lag,g=back-.24*b*lag,j=flight?smooth(.045+.32*lag,.83+.03*lag,flight):0
    const arc=sin(PI*f),out=sin(PI*g)
    const s=rest[i],r=trace[i],e=mobile?rest[i]:finish[i]
    const phi=lag*10.7-t*.75,theta=lag*6.4
    const h=mobile?1.55:1
    const farX=bg.x+mix(53+lag*(1480-.56*(bg.x-204)),84+235*sin(theta)+532*lag,bg.curl)
    const farY=bg.y+h*mix(-30-74*sin(11.9*lag)+16*sin(phi)*sin(PI*lag),-30-62*sin(2*theta)+13*sin(phi),bg.curl)
    const farZ=-500+147*sin(phi)
    const farR=bg.size*(96+37*sin(PI*lag))*smooth(0,.2,1-lag)
    const blend=(v,m)=>mix(mix(mix(s[m],r[m],f),v,g),e[m],j)
    const z=blend(farZ,2)+arc*126+out*70+sin(PI*j)*282
    const ripple=sin(t*.86-lag*12)*(6+6*lag)*(1-.48*far)+lag**5*twitch*sleep*27
    const q=knots[i],zoom=camera[2]*(1-.00038*(z+500*g*(1-j)))
    if(guided){
      const index=2*(11-i),start=1-.00038*(farZ+500),end=1-.00038*e[2]
      const ox=(bg.x-204)*(1-.56*lag),oy=bg.y-162
      const ex=e[0]-finish[i][0],ey=e[1]-finish[i][1]
      const base=Math.max(-155,ex)
      q[0]=guide(index,(farX-768)*start+768-ox,(e[0]-768)*end+768-ex,time)+
        ox*far+base*shoulder+(ex-base)*tip+neck*dx
      q[1]=guide(index+1,(farY-512)*start+512-oy,(e[1]-512)*end+512-ey,time)+
        oy*far+ey*shoulder+ripple+neck*dy
    }else{
      const px=blend(farX,0)+neck*dx-127*arc+out*(35+286*sin(PI*lag))
      const py=blend(farY,1)+neck*dy+arc*(95-142*lag)+out*(-23+49*lag-74*sin(10.9*lag))+ripple
      q[0]=768+(px-camera[0])*zoom
      q[1]=512+(py-camera[1])*zoom
    }
    q[2]=z
    q[3]=blend(farR,3)*zoom
    q[4]=3.4*(1-lag)
    q[5]=smooth(0,.15,1-lag)*mix(1,.84,far)*(1-.51*neck)
    const taper=open*smooth(.24,.66,lag)
    q[3]*=1-.29*taper
    q[5]*=1-.38*taper
    if(bend){
      q[2]*=1-bend
      q[3]=mix(q[3],mix(upright[i][2],tucked[i][2],curl)/.77,bend)
      q[5]=mix(q[5],mix(.42,.99,smooth(0,4,i))*(1-.35*neck),bend)
    }
    if(preview){
      const u=(s[0]-959)*cos(yaw)+(s[2]+63)*sin(yaw),v=s[1]-284
      q[0]=head[0]+head[2]*(u*cos(head[3])-v*sin(head[3]))
      q[1]=head[1]+head[2]*(u*sin(head[3])+v*cos(head[3]))
      q[2]=head[2]*(s[2]*cos(yaw)-(s[0]-959)*sin(yaw))
      q[3]=head[2]*s[3]
    }
  }
  if(bend&&!preview)depart(bend,head,arrival,curl,far)
  sweep()
  for(let i=0;i<eddy.length;i++){
    const v=i/48,src=main[i],dst=eddy[i]
    dst[0]=src[0]+(26+18*sin(11*v+t*.4))*sin(PI*v)
    dst[1]=src[1]+(64*cos(11*v+t*.45)+43)*sin(PI*v)*(1-far)
    dst[2]=src[2]+60
    dst[3]=src[3]*.81
    dst[4]=src[4]+.69
    dst[5]=src[5]*.65*sin(v*PI)*(1-far)*(1-.9*open)*(1-bend)
  }
  return {head,yaw:mix(yaw,-.12,bank),bodyYaw:yaw,chains,bank:.28*a-.42*b+.61*c,pan:768-camera[0]}
}
