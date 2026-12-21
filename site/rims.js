const lines=[
  [.56,[-37,-24,23],[-18,-103,53],[15,-170,69],[47,-194,76],[98,-205,76],[138,-228,65],[159,-256,54],[165,-279,42]],
  [.28,[-36,-77,45],[5,-126,57],[48,-173,67],[95,-188,78],[138,-218,65],[161,-253,54]],
  [.62,[-16,-30,-51],[61,-124,-60],[112,-188,-75],[155,-202,-77],[215,-208,-76],[264,-223,-69],[290,-247,-62],[298,-282,-51]],
  [.32,[31,-62,-59],[108,-154,-71],[157,-181,-79],[228,-193,-75],[280,-220,-68],[298,-272,-51]],
  [.42,[-54,27,-46],[-29,-7,-65],[6,-34,-76],[40,-70,-74],[107,-102,-67]],
  [.27,[-28,15,-66],[6,-21,-73],[69,-48,-73],[135,-89,-72]],
  [.33,[-76,99,-23],[-36,81,-32],[23,34,-55],[73,18,-69],[127,-16,-81]],
  [.31,[-87,106,-19],[-46,90,-29],[21,52,-42],[61,41,-37],[112,51,-43]],
  [.42,[-61,8,-12],[-55,-24,-25],[-52,-67,-23],[-29,-120,-28]],
  [.34,[-47,-25,3],[-18,-72,16],[9,-130,24],[32,-146,40]],
  [.46,[-83,111,-18],[-103,95,-15],[-104,79,-15],[-90,69,-16],[-72,50,-30],[-55,17,-45]],
  [.33,[-97,93,-20],[-94,80,-24],[-86,74,-24],[-80,75,-24],[-86,87,-23]],
  [.3,[-92,106,-17],[-78,127,-24],[-54,142,-29]],
  [.24,[-79,106,-19],[-62,122,-28],[-31,135,-30]],
  [.22,[-55,63,-27],[-15,29,-58],[54,3,-67],[115,-24,-75],[186,-82,-82]],
  [.24,[2,-32,-53],[48,-92,-74],[104,-127,-82],[149,-161,-68]],
  [.24,[-42,-22,-26],[-14,-95,-38],[21,-157,-50],[21,-201,-61]],
  [.2,[33,-95,-48],[88,-133,-61],[113,-158,-68],[169,-170,-73],[209,-159,-75]],
  [.15,[-28,58,-40],[41,19,-65],[162,-15,-61],[227,-83,-68],[286,-62,-45]]
]
function curve([alpha,...p]){
  return Array.from({length:49},(_,i)=>{
    const t=i/48*(p.length-1)
    const j=Math.min(p.length-2,Math.floor(t)),u=t-j
    const a=p[Math.max(0,j-1)],b=p[j],c=p[j+1],d=p[Math.min(p.length-1,j+2)]
    const point=b.map((x,k)=>x+.5*u*(c[k]-a[k]+u*(2*a[k]-5*x+4*c[k]-d[k]+u*(3*(x-c[k])+d[k]-a[k]))))
    return [...point,alpha*Math.sin(i*Math.PI/48)**.56]
  })
}
const glints=lines.map(curve)
export function rims(pair,head,ratio,yaw,t,far){
  const [x,y,k,a]=head
  const co=Math.cos(a),si=Math.sin(a),cs=Math.cos(yaw),sn=Math.sin(yaw)
  for(let j=0;j<glints.length;j++){
    const line=glints[j]
    for(let i=0;i<line.length;i++){
      const [u,v,z,amount]=line[i],prior=line[Math.max(0,i-1)],next=line[Math.min(i+1,48)]
      const wave=Math.sin(.39*i+j*1.86+t*.57)
      const tx=(next[0]-prior[0])*cs+(next[2]-prior[2])*sn,ty=next[1]-prior[1]
      const norm=1/Math.max(.001,Math.hypot(tx,ty))
      const px=u*cs+(z+63)*sn
      const width=3.4+.79*wave
      const lum=amount*(.71+.20*wave+.09*Math.sin(i*.7-j+t*.6))*(1.-.35*far)
      for(let side=-1;side<=1;side+=2){
        const d=side*width+wave*(j>13?2.3:.82)
        const l=px-ty*norm*d,m=v+tx*norm*d
        pair(x+(co*l-si*m)*k/ratio,y+(si*l+co*m)*k,side,lum,0,0,0)
      }
    }
  }
}

export function wisps(pair,chains,t,yaw,far){
  for(let j=0;j<18;j++){
    const main=j>=6,chain=chains[main?1:0]
    const base=main?(j-6)*5.2:j*6.4
    const phi=j*2.4+t*.14+yaw
    const end=Math.min(base+17,chain.length-1)
    for(let i=0;i<=40;i++){
      const f=i/40,h=base+(end-base)*f,k=Math.min(Math.floor(h),chain.length-2)
      const a=chain[k],b=chain[k+1],u=h-k
      const before=chain[Math.max(0,k-1)],after=chain[Math.min(chain.length-1,k+2)]
      const dx=(b[0]-before[0])*(1-u)+(after[0]-a[0])*u
      const dy=(b[1]-before[1])*(1-u)+(after[1]-a[1])*u
      const n=1/Math.max(.1,Math.hypot(dx,dy))
      const x=a[0]+(b[0]-a[0])*u,y=a[1]+(b[1]-a[1])*u,r=a[3]+u*(b[3]-a[3])
      const m=a[4]+u*(b[4]-a[4])-.024*t
      const theta=phi+4.25*f+.34*Math.sin(m*13+j)
      const fold=.11*Math.sin(m*12+j*5)+.043*Math.cos(m*19+j)+.018*Math.sin(m*47+j)
      const kx=r*((.48+fold)*Math.cos(theta)+fold)
      const width=4.2+2.1*Math.sin(m*25+j)
      const lum=.178*Math.sin(Math.PI*f)**2*(.6+.4*Math.cos(3*theta))*(1-.67*far)
      for(let sign=-1;sign<=1;sign+=2){
        const d=kx+width*sign
        pair(x-d*dy*n,y+d*dx*n,sign,lum,0,0,0)
      }
    }
  }
}
