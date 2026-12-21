const {sin,cos,min,max,hypot,abs,floor}=Math
const smooth=(a,b,x)=>{const v=max(0,min(1,(x-a)/(b-a)));return v*v*(3-2*v)}
const segments=96
const ribbons=Array.from({length:3},()=>Array.from({length:segments+1},()=>new Float32Array(6)))
const streams=[
  {side:-1,start:.047,reach:.61,shed:.26,end:.85,density:.53},
  {side:1,start:.134,reach:.71,shed:.47,end:.96,density:.43},
  {side:0,start:.008,reach:.52,shed:.39,end:1,density:.84}
]

// Sample in moving smoke coordinates so small folds travel with the plume.
const knots=[-.24,.68,.17,-.91,.42,.76,-.47,-.08,.94,-.62,.12,-.73,.53,.03,.81,-.38]
function drift(s){
  const i=floor(s),f=s-i,a=knots[i&15]
  return a+(knots[(i+1)&15]-a)*f*f*(3-2*f)
}

export function intake(pull,head,yaw,ratio,strip,strips){
  const {age,x,y,tx,ty,power}=pull
  const [hx,hy,k,theta]=head,c=cos(theta),s=sin(theta)
  const travel=age*(.83+.24*age)
  for(let strand=0;strand<ribbons.length;strand++){
    const pts=ribbons[strand]
    const {side,start,reach,shed,end,density}=streams[strand]
    const front=smooth(start,reach,age),release=smooth(shed,end,age)
    const px=-88*cos(yaw)+(38+side*8)*sin(yaw),py=79+side*3
    const mx=hx+(px*c-py*s)*k/ratio,my=hy+(px*s+py*c)*k
    const dx=mx-x,dy=my-y,len=max(hypot(dx,dy),1),nx=-dy/len,ny=dx/len
    // Fade the edges with the volume before a short strip collapses at the nose.
    const fade=power*density*smooth(start,start+.18,age)*(1-smooth(end-.24,end,age))*smooth(0,26,len*(front-release))
    const radius=min(len*.16,67)*k**.18
    const bend=min(k,len/260),lateral=nx*tx+ny*ty
    for(let i=0;i<=segments;i++){
      const a=i/segments
      const u=release+(front-release)*a,v=1-u
      const band=4*u*v,parcel=u-travel
      const gust=drift(4.6+parcel*2.9),fold=drift(1.7+parcel*6.1)
      const billow=drift(5.2*strand+parcel*4.7)
      const grain=drift(2.7*strand+parcel*10.3+age*.75)
      const spread=side*radius*v*(.48+.78*v+.28*billow)
      const root=spread*v*v
      const sweep=radius*band*(-.24+.29*gust+.095*fold)+(spread-root)*lateral
      const taper=smooth(0,.32,a)*(1-smooth(.79,1,a))
      const mist=side ? .28+.72*smooth(-.04,.88,.5+.5*billow+.18*grain) : .89+.15*grain
      const q=pts[i]
      q[0]=x+dx*u+tx*root+nx*sweep-92*bend*u*u*v
      q[1]=y+dy*u+ty*root+ny*sweep+38*bend*u*u*v
      q[2]=radius*band*(side*.53+.36*billow+.14*fold)
      q[3]=max(4,k*(10+v*(side?57:81))*(1+.22*billow+.08*grain))
      q[4]=strand*.68+parcel*.79+.022*fold
      q[5]=fade*taper*(.63+.37*band)*mist
    }
    strips.push(strip(pts,strand*.74+age*(.94+side*.31)))
  }
  const glint=ribbons[2][Math.round(segments*(.19+.59*smooth(.11,.86,age)))]
  return {x:glint[0],y:glint[1],strength:power*.93*smooth(.01,.29,age)*(1-smooth(.64,.98,age))}
}

export function intakeEdges(pair,pull){
  const {age}=pull
  for(let n=0;n<15;n++){
    const line=ribbons[n%3],seed=n*.618034%1
    const center=.12+seed*.74+(age-.5)*(.36+.17*(n%4))
    const extent=.21+.24*(n*.414214%1)
    const side=n%2?1:-1
    for(let j=0;j<=48;j++){
      const i=j*2,u=j/48,q=line[i],a=line[max(0,i-2)],b=line[min(segments,i+2)]
      const dx=b[0]-a[0],dy=b[1]-a[1],norm=1/max(.1,hypot(dx,dy))
      const curl=drift(q[4]*6.3+n*3.73),fine=drift(q[4]*16.2+n*.79+age*.65)
      const d=side*q[3]*(.18+.39*seed+.13*curl+.046*fine)
      const tip=1-smooth(.02,extent,abs(u-center))
      const w=(n%4?2.3:3.9)*(.43+.57*tip)*(1+.2*curl)
      const glow=q[5]*tip*(.23+.095*curl+.052*fine)
      for(let sign=-1;sign<=1;sign+=2){
        const r=d+w*sign
        pair(q[0]-dy*norm*r,q[1]+dx*norm*r,sign,glow,0,0,0)
      }
    }
  }
}
