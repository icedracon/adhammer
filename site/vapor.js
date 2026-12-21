const vertex=`#version 300 es
out vec2 uv;
void main(){
  vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);
  uv=vec2(p.x,1.-p.y);
  gl_Position=vec4(2.*p-1.,0.,1.);
}`

import {idle} from './idle.js'
const fragment=`#version 300 es
precision highp float;
in vec2 uv;
out vec4 color;
uniform sampler2D frame,grain;
uniform sampler2D luma,chromaB,chromaR;
uniform bool planar,smallVideo;
uniform vec4 eye,pose;
uniform vec3 gesture,jet;
uniform vec2 otherEye,drift;
uniform float iris,breath,reading;
uniform float correction;
const vec2 size=vec2(1280.,720.);

float noise(vec2 p){
  return texture(grain,p/128.).r;
}
float vapor(vec2 p){
  return .53*noise(p)+.28*noise(2.13*p)+.13*noise(4.3*p)+.06*noise(9.2*p);
}
vec3 smoke(sampler2D tex,vec2 p){
  vec3 c;
  if(planar){
    // Limited-range SMPTE 170M with a shared crop.
    vec2 uv=(p-vec2(448.,0.))/vec2(832.,720.);
    float y=(texture(luma,uv).r-16./255.)*(255./219.);
    float b=(texture(chromaB,uv).r-128./255.)*(255./224.);
    float r=(texture(chromaR,uv).r-128./255.)*(255./224.);
    c=clamp(y+vec3(1.402*r,-.344136*b-.714136*r,1.772*b),0.,1.);
  }else if(smallVideo){
    vec2 uv=(p-vec2(464.,0.))*vec2(544./816.,480./720.);
    c=texture(tex,min(uv,vec2(543.5,479.5))/size).rgb;
  }else c=texture(tex,p/size).rgb;
  c=max(vec3(0.),c-.004);
  return c*smoothstep(.0,.028,c.g);
}
vec2 turn(vec2 p,float angle){
  float c=cos(angle),s=sin(angle);
  return mat2(c,s,-s,c)*p;
}
float exhale(vec2 pixel){
  float t=jet.z-.036;
  if(t<=0.)return 0.;
  float age=t;
  if(age>=1.6)return 0.;
  vec2 delta=pixel-jet.xy;
  if(delta.x>20.||delta.x< -345.||abs(delta.y)>220.)return 0.;
  vec2 p=vec2(-delta.x,delta.y);
  float travel=1.-exp(-4.3*age);
  float front=170.*travel;
  float radius=(10.+64.*sqrt(age)+16.*age);
  float along=clamp(p.x/max(front,1.),0.,1.);
  p+=vec2(drift.x,-drift.y)*smoothstep(.0,.85,along);
  p.y-=.34*p.x-68.*age*age*along;
  vec2 q=(p-vec2(front,0.))/radius;
  // Paired rolls at the advancing edge pull the shear layer back over itself.
  vec2 fineFlow=q*1.68+vec2(.65,.53)*age;
  vec2 eddy=vec2(vapor(fineFlow+43.),vapor(fineFlow-8.))-.5;
  q+=eddy*(.25+.56*age);
  vec2 a=q-vec2(.12,-.58),b=q-vec2(-.21,.56);
  q+=turn(a,2.65*travel*exp(-3.8*dot(a,a)))-a
    +turn(b,-2.18*travel*exp(-3.6*dot(b,b)))-b;
  vec2 flow=q*1.86+vec2(.54,-.31)*age;
  vec2 bend=vec2(vapor(flow),vapor(flow+23.))-.5;
  float n=vapor(2.4*flow+3.8*bend+age);
  float fine=vapor(5.4*flow+6.*bend+n*1.9-age);
  float span=length(q+1.35*bend)+.93*(n-.5)+.34*(fine-.5);
  float cloud=1.-smoothstep(.13,1.16,span);
  float rim=exp(-12.*abs(span-.93))*(.25+n);
  float width=(7.+.145*max(0.,p.x));
  float stream=(1.-smoothstep(.1,1.36,abs(p.y/width+1.4*bend.x)+.56*(n-.5)))*
    (1.-smoothstep(.62,1.13,p.x/max(front,1.)))*smoothstep(-5.,5.,p.x)*
    (1.-smoothstep(.22,.54,age-.0013*p.x));
  float density=(max(cloud,.76*stream)+.38*rim)*(.11+1.06*n+.49*fine-.16*q.y);
  float dissolve=1.-smoothstep(.47,1.6,age+.75*(.5-fine+eddy.x)*travel);
  return clamp(density,0.,.96)*dissolve*smoothstep(0.,.026,t)*smoothstep(-7.,3.,p.x);
}
vec2 attentive(vec2 p){
  vec2 pivot=vec2(1020.,231.);
  float skull=1.-smoothstep(915.,1160.,p.x+.22*(p.y-212.));
  float mask=1.-smoothstep(343.,492.,p.y);
  float angle=radians(mix(gesture.y,gesture.x,skull))*mask;
  vec2 q=turn(p-pivot,angle)+pivot;
  float fringe=smoothstep(911.,1110.,p.x)*(1.-smoothstep(98.,254.,p.y));
  float whisker=smoothstep(862.,985.,p.x)*(1.-smoothstep(16.,88.,abs(p.y-257.)));
  q.y+=gesture.z*(fringe*15.+whisker*10.);
  q-=pose.xy*mask*skull;
  if(breath!=0.){
    vec2 throat=(q-vec2(1040.,238.))/vec2(156.,153.);
    q.y+=3.6*breath*(1.-smoothstep(.04,1.,dot(throat,throat)));
  }
  vec2 local=q-eye.xy;
  float face=1.-smoothstep(105.,292.,length(local));
  return eye.xy+turn(local,radians(correction)*face);
}
vec3 glint(vec3 rgb,vec2 q,vec2 center){
  vec2 e=(q-center-vec2(-5.*iris,3.*iris))/vec2(19.,14.);
  float r2=dot(e,e);
  return mix(rgb,vec3(1.),eye.z*(.16*exp(-r2*.7)+.72*exp(-r2*4.)));
}
void main(){
  vec2 pixel=uv*vec2(768.,720.)+vec2(512.,0.);
  vec2 pivot=vec2(1020.,336.);
  vec2 p=pivot+(pixel-pivot)/pose.z;
  vec2 q=attentive(p);
  vec2 sampleAt=q;
  if(reading>0.){
    vec2 d=q-eye.xy,f=q-otherEye;
    float lids=1.-smoothstep(42.,580.,min(dot(d,d),dot(f,f)));
    sampleAt+=vec2(3.5,-1.6)*lids*reading;
  }
  vec3 rgb=smoke(frame,sampleAt);
  vec2 st=q/size;
  float spine=st.y-.085*sin(9.6*st.y+1.1)*(st.x-.74)*5.;
  float wave=1.-smoothstep(.015,.24,abs(spine-pose.w));
  rgb*=mix(.93+wave*.24,.74+.08*wave,eye.w);
  rgb=glint(rgb,q,eye.xy);
  if(otherEye.x>0.)rgb=glint(rgb,q,otherEye);
  if(jet.z>0.)rgb+=(1.-rgb)*exhale(pixel);
  float soft=smoothstep(.0,.13,uv.x)*smoothstep(.0,.038,1.-uv.x)*
    smoothstep(.0,.026,min(uv.y,1.-uv.y));
  color=vec4(soft*rgb,1.);
}`

async function webgl(canvas,gl){
  const parallel=gl.getExtension('KHR_parallel_shader_compile')
  const program=gl.createProgram()
  for(const [type,src] of [[gl.VERTEX_SHADER,vertex],[gl.FRAGMENT_SHADER,fragment]]){
    const shader=gl.createShader(type)
    gl.shaderSource(shader,src)
    gl.compileShader(shader)
    gl.attachShader(program,shader)
    gl.deleteShader(shader)
  }
  gl.linkProgram(program)
  // The initial context and a synchronous link check can together block the handoff.
  gl.flush()
  do{
    await new Promise(requestAnimationFrame)
    if(gl.isContextLost())throw Error('Video context lost during setup')
  }while(parallel&&!gl.getProgramParameter(program,parallel.COMPLETION_STATUS_KHR))
  await idle()
  if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(program))
  gl.useProgram(program)
  const uniform=name=>gl.getUniformLocation(program,name)
  const otherEye=uniform('otherEye'),eye=uniform('eye'),pose=uniform('pose')
  const gesture=uniform('gesture'),iris=uniform('iris')
  const breath=uniform('breath'),reading=uniform('reading')
  const correction=uniform('correction')
  const jet=uniform('jet'),drift=uniform('drift')
  const planar=uniform('planar'),smallVideo=uniform('smallVideo')
  const planes=[[832,720,0],[416,360,832*720],[416,360,832*720+416*360]]
  for(const unit of [4,3,2,1,0]){
    gl.activeTexture(gl.TEXTURE0+unit)
    gl.bindTexture(gl.TEXTURE_2D,gl.createTexture())
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR)
    if(unit>=2){
      const [w,h]=planes[unit-2]
      for(const axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE)
      gl.texStorage2D(gl.TEXTURE_2D,1,gl.R8,w,h)
      gl.uniform1i(uniform(['luma','chromaB','chromaR'][unit-2]),unit)
    }else if(unit===1){
      const data=new Uint8Array(128*128)
      let seed=23
      for(let i=0;i<data.length;i++){
        seed=(Math.imul(seed,1664525)+1013904223)>>>0
        data[i]=seed>>>24
      }
      gl.texImage2D(gl.TEXTURE_2D,0,gl.R8,128,128,0,gl.RED,gl.UNSIGNED_BYTE,data)
      gl.uniform1i(uniform('grain'),unit)
    }else{
      for(const axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE)
      gl.texStorage2D(gl.TEXTURE_2D,1,gl.RGBA8,1280,720)
    }
  }
  let source,previous
  return (video,s)=>{
    const image=s.sheet||video
    if(image!==source||s.frame!==previous){
      const yuv=image instanceof Uint8Array
      gl.uniform1i(planar,+yuv)
      gl.uniform1i(smallVideo,+(image.videoHeight===480))
      if(yuv){
        for(let i=0;i<planes.length;i++){
          const [w,h,offset]=planes[i]
          gl.activeTexture(gl.TEXTURE2+i)
          gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,w,h,gl.RED,gl.UNSIGNED_BYTE,image,offset)
        }
        gl.activeTexture(gl.TEXTURE0)
      }else if(s.sheet){
        gl.pixelStorei(gl.UNPACK_SKIP_PIXELS,2+(s.frame%4)*772)
        gl.pixelStorei(gl.UNPACK_SKIP_ROWS,2+((s.frame>>2)%4)*724)
        gl.texSubImage2D(gl.TEXTURE_2D,0,512,0,768,720,gl.RGBA,gl.UNSIGNED_BYTE,image)
        gl.pixelStorei(gl.UNPACK_SKIP_PIXELS,0)
        gl.pixelStorei(gl.UNPACK_SKIP_ROWS,0)
      }else gl.texSubImage2D(gl.TEXTURE_2D,0,video.videoHeight===480?0:1280-(video.videoWidth||video.displayWidth),0,gl.RGBA,gl.UNSIGNED_BYTE,video)
      source=image
      previous=s.frame
    }
    gl.viewport(0,0,canvas.width,canvas.height)
    gl.uniform3f(gesture,s.head,s.neck,s.mane)
    gl.uniform3f(jet,s.mouth?.[0]||0,s.mouth?.[1]||0,s.jet)
    if(s.mouth)gl.uniform2f(drift,s.origin[0]-s.mouth[0],s.origin[1]-s.mouth[1])
    gl.uniform1f(correction,s.correction)
    gl.uniform1f(iris,s.iris)
    gl.uniform1f(breath,s.breath||0)
    gl.uniform1f(reading,s.reading||0)
    gl.uniform2f(otherEye,s.second?.[0]||0,s.second?.[1]||0)
    gl.uniform4f(eye,s.x,s.y,s.glow,s.rest)
    gl.uniform4f(pose,s.dx,s.dy,s.scale,s.wave)
    gl.drawArrays(gl.TRIANGLES,0,3)
  }
}

function flat(canvas){
  const ctx=canvas.getContext('2d',{alpha:false})
  const overlay=document.createElement('canvas'),part=overlay.getContext('2d')
  function plume(s,k){
    const age=s.jet-.036
    if(age<=0||age>=1.6)return
    const travel=1-Math.exp(-4.3*age)
    const alpha=Math.min(1,age/.026,1.6-age)
    ctx.save()
    ctx.setTransform(k,0,0,k,-512*k,0)
    ctx.globalCompositeOperation='screen'
    for(let i=0;i<36;i++){
      const u=Math.min(1,i/12),r=(7+u*(9+34*Math.sqrt(age)))
      const d=170*u*travel,spread=i<12?0:r*(.16+.61*Math.sin(7*i))
      const x=s.mouth[0]+u*(s.origin[0]-s.mouth[0])-d+spread*Math.cos(2*i+age)
      const y=s.mouth[1]+u*(s.origin[1]-s.mouth[1]-74*age*age)+.35*d+spread*Math.sin(2*i+age)
      const puff=ctx.createRadialGradient(x,y,0,x,y,r)
      puff.addColorStop(0,'white')
      puff.addColorStop(1,'transparent')
      ctx.globalAlpha=alpha*(i<12?.38*Math.max(0,1-2*age):.18)
      ctx.fillStyle=puff
      ctx.fillRect(x-r,y-r,2*r,2*r)
    }
    ctx.restore()
  }
  function clear(){
    if(overlay.width!==canvas.width||overlay.height!==canvas.height){
      overlay.width=canvas.width
      overlay.height=canvas.height
    }
    part.resetTransform()
    part.fillStyle='black'
    part.fillRect(0,0,overlay.width,overlay.height)
  }
  function paint(ctx,video,s){
    if(s.sheet)ctx.drawImage(s.sheet,2+(s.frame%4)*772,2+((s.frame>>2)%4)*724,768,720,512,0,768,720)
    else if(video.videoHeight===480)ctx.drawImage(video,464,0,816,720)
    else ctx.drawImage(video,1280-(video.videoWidth||video.displayWidth),0)
  }
  function region(video,s,x,y,w,h,dx,dy,angle){
    clear()
    part.save()
    part.setTransform(ctx.getTransform())
    part.save()
    part.translate(1020,231)
    part.rotate(-angle*Math.PI/180)
    part.translate(dx-1020,dy-231)
    paint(part,video,s)
    part.restore()
    part.translate(x,y)
    part.scale(w,h)
    const mask=part.createRadialGradient(0,0,.56,0,0,1)
    mask.addColorStop(0,'black')
    mask.addColorStop(1,'transparent')
    part.globalCompositeOperation='destination-in'
    part.fillStyle=mask
    part.fillRect(-1,-1,2,2)
    part.restore()
    ctx.save()
    ctx.resetTransform()
    ctx.globalAlpha=1
    ctx.drawImage(overlay,0,0)
    ctx.restore()
  }
  return (video,s)=>{
    ctx.resetTransform()
    ctx.fillStyle='black'
    ctx.fillRect(0,0,canvas.width,canvas.height)
    const k=canvas.width/768
    ctx.setTransform(k*s.scale,0,0,k*s.scale,k*(1020*(1-s.scale)-512),k*336*(1-s.scale))
    ctx.globalAlpha=1-.25*s.rest
    paint(ctx,video,s)
    if(s.breath)region(video,s,1040,238,156,153,0,-3.6*s.breath,s.neck)
    if(Math.abs(s.head)+Math.abs(s.dx)+Math.abs(s.dy)>.01){
      region(video,s,1060,143,220,249,0,-13*s.mane,s.neck)
      region(video,s,818,164,292,256,s.dx,s.dy,s.head)
    }
    ctx.globalAlpha=1
    ctx.globalCompositeOperation='lighter'
    const wave=ctx.createLinearGradient(0,s.wave*720-170,0,s.wave*720+170)
    wave.addColorStop(0,'#0003')
    wave.addColorStop(.5,'transparent')
    wave.addColorStop(1,'#0003')
    ctx.save()
    ctx.fillStyle=wave
    ctx.globalCompositeOperation='multiply'
    ctx.fillRect(0,0,1280,720)
    ctx.restore()
    if(s.glow)for(const [x,y] of s.second?.length?[[s.x,s.y],s.second]:[[s.x,s.y]]){
      ctx.save()
      ctx.translate(1020,231)
      ctx.rotate(-s.head*Math.PI/180)
      ctx.translate(s.dx-1020-5*s.iris,s.dy-231+3*s.iris)
      const light=ctx.createRadialGradient(x,y,0,x,y,24)
      light.addColorStop(0,'rgba(255,255,255,'+s.glow+')')
      light.addColorStop(1,'transparent')
      ctx.fillStyle=light
      ctx.fillRect(x-52,y-52,104,104)
      ctx.restore()
    }
    ctx.globalCompositeOperation='source-over'
    if(s.mouth)plume(s,k)
  }
}

export function renderer(host){
  let canvas=document.createElement('canvas'),draw
  const gl=canvas.getContext('webgl2',{antialias:false,alpha:false,depth:false,stencil:false,powerPreference:'default'})
  function fallback(){
    if(!gl||gl.canvas!==canvas)return
    const replacement=document.createElement('canvas')
    replacement.hidden=canvas.hidden
    canvas.replaceWith(replacement)
    canvas=replacement
    draw=flat(canvas)
    resize()
  }
  if(!gl)draw=flat(canvas)
  else canvas.addEventListener('webglcontextlost',async e=>{e.preventDefault();await idle();fallback()})
  const initialized=gl?webgl(canvas,gl).then(render=>{
      if(canvas===gl.canvas)draw=render
    }).catch(async()=>{await idle();fallback()}):Promise.resolve()
  function resize(){
    const w=Math.max(1,Math.min(768,Math.round(host.clientWidth*devicePixelRatio)))
    if(canvas.width===w&&canvas.height===Math.round(w*15/16))return
    canvas.width=w
    canvas.height=Math.round(canvas.width*15/16)
  }
  resize()
  new ResizeObserver(resize).observe(host)
  host.append(canvas)
  return {
    initialized,
    prime(image,sheet,frame){
      if(!draw||!this.planes&&image instanceof Uint8Array)return
      draw(image,{sheet,frame,x:828,y:211,head:0,neck:0,mane:0,jet:-1,correction:0,iris:0,
        glow:0,rest:0,dx:0,dy:0,scale:1,wave:0})
      if(this.planes)gl.flush()
    },
    get planes(){return !!gl&&canvas===gl.canvas},
    draw(v,s){
      if(!draw||!this.planes&&v instanceof Uint8Array)return false
      draw(v,s)
      if(canvas.hidden)canvas.hidden=false
      return true
    },
    snapshot(target,v,s){
      if(!draw||!s||!this.planes&&v instanceof Uint8Array)return
      draw(v,s)
      target.width=canvas.width
      target.height=canvas.height
      target.getContext('2d').drawImage(canvas,0,0)
    },
    hide:()=>canvas.hidden=true
  }
}
