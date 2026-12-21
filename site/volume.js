import {intake,intakeEdges} from './inlet.js'
import {rims,wisps} from './rims.js'
const vertex=`#version 300 es
precision highp float;
out vec2 uv;
void main(){
  vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);
  uv=p;
  gl_Position=vec4(2.*p-1.,0.,1.);
}`
const spine=`#version 300 es
precision highp float;
layout(location=0) in vec2 point;
layout(location=1) in vec4 basis;
layout(location=2) in vec2 weight;
out vec4 frame;
out vec2 strength;
void main(){
  frame=basis;
  strength=weight;
  gl_Position=vec4(point*vec2(2./1536.,-2./1024.)+vec2(-1.,1.),0.,1.);
}`
const resolve=`#version 300 es
precision highp float;
in vec2 uv;
out vec4 color;
uniform sampler2D scene,blue,history;
uniform float memory,drift;
uniform vec2 crop;
uniform vec2 inv;
uniform vec4 air;
uniform vec4 reflection;
uniform vec3 torch;
uniform vec4 tags[4];
float bell(float x){return exp2(-1.4427*x*x);}
void main(){
  vec2 p=vec2(uv.x,1.-uv.y)*vec2(1536.,1024.);
  float t=air.x,retreat=air.y;
  float fan=(p.x-378.-.71*p.y-air.z)/(1.+.0017*p.y);
  float rays=0.;
  if(abs(fan-168.)<490.){
    float src=fan+sin(fan*.025+t*.12)*7.;
    float ray=.095+.027*cos(.039*src-t*.08)+.019*sin(.07*src+t*.08)+.012*sin(.173*src)+.013*sin(.111*fan);
    rays=bell((fan-168.)/177.)*ray*1.8*exp2(-.008*p.y);
  }
  float d=texelFetch(blue,ivec2(gl_FragCoord.xy)&63,0).r-.5;
  color=vec4(mix(.022,.02745,drift)+vec3(.983,.991,1.)*rays*(1.-drift)+d*.007,1.);
  vec2 dx=vec2(inv.x,0.),dy=vec2(0.,inv.y);
  vec2 pos=uv*crop;
  float c=texture(scene,pos).r;
  float prev=texture(history,pos).r;
  if(c==0.&&prev==0.)return;
  vec4 adjacent=vec4(texture(scene,pos-dx).r,texture(scene,pos+dx).r,texture(scene,pos-dy).r,texture(scene,pos+dy).r);
  float avg=dot(adjacent,vec4(.25));
  vec2 lo=min(adjacent.xy,adjacent.zw), hi=max(adjacent.xy,adjacent.zw);
  prev=clamp(prev,min(c,min(lo.x,lo.y)),max(c,max(hi.x,hi.y)));
  float broad=.25*(texture(scene,pos-5.*dx).r+texture(scene,pos+5.*dx).r+texture(scene,pos-5.*dy).r+texture(scene,pos+5.*dy).r);
  float sharpen=mix(c,prev,memory)+(avg-broad)*mix(.64,.16,retreat)+(c-avg)*mix(.42,-.45,retreat);
  float density=pow(max(.0,sharpen),1.23);
  float haze=1.-smoothstep(air.w-46.,air.w,p.y)*smoothstep(.76,1.,retreat);
  for(int i=0;i<4;i++){
    vec4 tag=tags[i];
    vec2 delta=(vec2(uv.x,1.-uv.y)-tag.xy)*tag.zw;
    if(tag.z>0.)haze*=.18+.82*smoothstep(.055,1.,dot(delta,delta));
  }
  vec3 smoke=vec3(.983,.991,1.)*density;
  if(torch.z>0.){
    float warmth=bell(length(p-torch.xy)/82.)*torch.z;
    smoke+=vec3(1.,.43,.065)*warmth*min(.53,1.72*density);
  }
  if(reflection.w>0.){
    vec2 delta=(p-reflection.xy)/max(.38,reflection.z);
    float h=delta.y+.52*delta.x-6.;
    float shine=bell(h/3.5)*bell((delta.x-4.)/18.);
    float corona=bell(length(delta)/43.);
    smoke+=vec3(1.,.49,.07)*reflection.w*(shine*.82+corona*.33);
    smoke.gb*=1.-reflection.w*shine*vec2(.29,.74);
  }
  color.rgb+=smoke*haze;
}`
async function read(url,signal,format){
  const response=await fetch(url,{signal})
  if(!response.ok)throw new Error(url)
  if(format==='text')return response.text()
  return new Uint8Array(await response.arrayBuffer())
}
import {idle,scrolling} from './idle.js'
async function readVolume(url,signal){
  if(!window.DecompressionStream)return read(url,signal)
  try{
    const response=await fetch(url+'.bin',{priority:'low',signal})
    if(!response.ok)throw Error(url)
    if(scrolling())await idle()
    const stream=response.body.pipeThrough(new DecompressionStream('gzip'))
    const data=new Uint8Array(await new Response(stream).arrayBuffer())
    // Restore the byte deltas across the contiguous R8 volume.
    if(scrolling())await idle()
    signal.throwIfAborted()
    for(let i=1;i<data.length;i++)data[i]+=data[i-1]
    return data
  }catch{signal.throwIfAborted();return read(url,signal)}
}
export async function create(canvas,initialStill,signal) {
  // Geometry is resolved offscreen. Only a single full-screen triangle hits this buffer.
  const g=canvas.getContext('webgl2',{alpha:false,antialias:false,depth:false,stencil:false,powerPreference:'default'})
  if(!g)throw new Error('WebGL2 unavailable')
  const resources=await Promise.allSettled([
    read('smoke.glsl',signal,'text'),readVolume('assets/head.r8',signal),readVolume('assets/tube.r8',signal),read('assets/jitter.bin',signal)
  ])
  signal.throwIfAborted()
  const [fragment,skull,tube,jitter]=resources.map(result=>{
    if(result.status==='rejected')throw result.reason
    return result.value
  })
  const release=[]
  function own(kind){
    const resource=g['create'+kind]()
    release.push(()=>g['delete'+kind](resource))
    return resource
  }
  let fence
  signal.addEventListener('abort',()=>{
    if(g.isContextLost())return
    if(fence)g.deleteSync(fence)
    g.useProgram(null)
    for(const dispose of release.reverse())dispose()
  },{once:true})
  function shader(type,code){
    const s=g.createShader(type)
    g.shaderSource(s,code)
    g.compileShader(s)
    return s
  }
  const programs=[[spine,fragment],[vertex,resolve]].map(([vert,frag])=>{
    const id=own('Program'),vs=shader(g.VERTEX_SHADER,vert),fs=shader(g.FRAGMENT_SHADER,frag)
    g.attachShader(id,vs)
    g.attachShader(id,fs)
    g.deleteShader(fs)
    g.deleteShader(vs)
    g.linkProgram(id)
    return {id,fs,vs}
  })
  const ext=g.getExtension('KHR_parallel_shader_compile')
  if(ext)while(programs.some(p=>!g.getProgramParameter(p.id,ext.COMPLETION_STATUS_KHR))){
    if(g.isContextLost())throw new Error('Lost context')
    await new Promise(requestAnimationFrame)
    signal.throwIfAborted()
  }
  if(scrolling())await idle()
  signal.throwIfAborted()
  for(const p of programs){
    if(!g.getProgramParameter(p.id,g.LINK_STATUS))
      throw new Error(g.getShaderInfoLog(p.fs)||g.getShaderInfoLog(p.vs)||g.getProgramInfoLog(p.id))
    p.uniform={}
    for(let i=0;i<g.getProgramParameter(p.id,g.ACTIVE_UNIFORMS);i++){
      const name=g.getActiveUniform(p.id,i).name
      p.uniform[name]=g.getUniformLocation(p.id,name)
    }
  }
  const [march,up]=programs
  function texture(slot,type=g.TEXTURE_2D) {
    const tex=own('Texture')
    g.activeTexture(g.TEXTURE0+slot)
    g.bindTexture(type,tex)
    for(let dir of [g.TEXTURE_WRAP_S,g.TEXTURE_WRAP_T])g.texParameteri(type,dir,g.CLAMP_TO_EDGE)
    g.texParameteri(type,g.TEXTURE_MIN_FILTER,g.LINEAR)
    g.texParameteri(type,g.TEXTURE_MAG_FILTER,g.LINEAR)
    return tex
  }
  function volume(slot,w,h,d,data){
    if(w*h*d!==data.length)throw new Error('Incorrect volume size')
    texture(slot,g.TEXTURE_3D)
    g.texParameteri(g.TEXTURE_3D,g.TEXTURE_WRAP_R,g.CLAMP_TO_EDGE)
    if(data===tube)g.texParameteri(g.TEXTURE_3D,g.TEXTURE_WRAP_S,g.REPEAT)
    g.texImage3D(g.TEXTURE_3D,0,g.R8,w,h,d,0,g.RED,g.UNSIGNED_BYTE,data)
  }
  volume(0,260,208,40,skull)
  volume(1,176,68,68,tube)
  texture(2)
  g.texImage2D(g.TEXTURE_2D,0,g.R8,64,64,0,g.RED,g.UNSIGNED_BYTE,jitter)
  for(const p of programs){
    g.useProgram(p.id)
    g.uniform1i(p.uniform.blue,2)
  }
  g.uniform1i(up.uniform.scene,3)
  g.uniform1i(up.uniform.history,4)
  const targets=[3,4].map(slot=>({tex:texture(slot),fb:own('Framebuffer')}))
  const vao=own('VertexArray'),mesh=own('Buffer')
  g.bindVertexArray(vao)
  g.bindBuffer(g.ARRAY_BUFFER,mesh)
  for(const [index,n,offset] of [[0,2,0],[1,4,8],[2,2,24]]){
    g.enableVertexAttribArray(index)
    g.vertexAttribPointer(index,n,g.FLOAT,false,32,offset)
  }
  g.blendFunc(g.ONE,g.ONE_MINUS_SRC_ALPHA)
  let width,height,aspect,staticMode,frame=0
  let level=0,windowMs=0,overruns=0,total=0,steady=0
  const factors=[1,.84,.65]
  function adapt(delta){
    if(delta<=0||delta>.25)return
    if(delta>.032&&level<2&&total>=4){
      level=2
      frame=windowMs=overruns=total=steady=0
      return
    }
    windowMs+=delta
    total++
    if(delta>.019)overruns++
    if(windowMs<.42)return
    const ratio=overruns/total
    steady=ratio<.015?steady+1:0
    const next=ratio>.03?Math.min(2,level+1):steady>=10?Math.max(0,level-1):level
    if(next!==level){level=next;frame=steady=0}
    windowMs=overruns=total=0
  }
  function resize(still=false){
    const native=Math.min(Math.max(devicePixelRatio,canvas.clientWidth<700?2:1),2,1920/canvas.clientWidth,1350/canvas.clientHeight)
    const pixels=canvas.clientWidth*canvas.clientHeight*native*native
    const scale=still?native:native*Math.max(.8,Math.min(1,Math.sqrt(1620000/pixels)))
    const w=Math.max(1,Math.round(canvas.clientWidth*scale)),h=Math.max(1,Math.round(canvas.clientHeight*scale))
    if(staticMode===still&&canvas.width===w&&canvas.height===h)return
    staticMode=still
    if(canvas.width!==w)canvas.width=w
    if(canvas.height!==h)canvas.height=h
    const quality=still?1:.88*native/scale
    width=Math.ceil(canvas.width*quality)
    height=Math.ceil(canvas.height*quality)
    aspect=canvas.width/canvas.height/1.5
    frame=level=windowMs=overruns=total=steady=0
    targets.forEach(({tex,fb},i)=>{
      g.activeTexture(g.TEXTURE3+i)
      g.bindTexture(g.TEXTURE_2D,tex)
      g.texImage2D(g.TEXTURE_2D,0,g.R8,width,height,0,g.RED,g.UNSIGNED_BYTE,null)
      g.bindFramebuffer(g.FRAMEBUFFER,fb)
      g.framebufferTexture2D(g.FRAMEBUFFER,g.COLOR_ATTACHMENT0,g.TEXTURE_2D,tex,0)
      if(g.checkFramebufferStatus(g.FRAMEBUFFER)!==g.FRAMEBUFFER_COMPLETE)throw new Error('Offscreen buffer incomplete')
    })
  }
  resize(initialStill)
  const data=new Float32Array(65536),blank=new Float32Array(16)
  g.bufferData(g.ARRAY_BUFFER,data.byteLength,g.DYNAMIC_DRAW)
  let i
  function pair(x,y,s,v,roll,slope,alpha,offset=0){
    data[i++]=x;data[i++]=y
    data[i++]=s;data[i++]=v;data[i++]=roll;data[i++]=slope
    data[i++]=alpha;data[i++]=offset
  }
  function strip(points,spin){
    const start=i/8
    const stride=4
    for(let j=0;j<points.length;j+=stride){
      const [x,y,z,r,s,a]=points[j]
      const prev=points[Math.max(0,j-stride)],next=points[Math.min(j+stride,points.length-1)]
      const dx=next[0]-prev[0],dy=next[1]-prev[1],dz=next[2]-prev[2]
      const len=Math.hypot(dx,dy)
      if(len<1||a<.001)continue
      const ds=next[4]-prev[4],tangent=ds*len/(len*len+dz*dz)
      const slope=ds*r*dz/(len*len+dz*dz)
      const roll=spin+.29*Math.sin(s*4.7)+.22*dz/Math.hypot(len,dz)
      const nx=-dy/len,ny=dx/len
      const half=Math.max(.62*r,len*.68)
      const weight=a*.72*len/half
      const span=half*tangent
      for(const u of [-1,1])for(const v of [-1,1]){
        pair(x+ny*half*u+nx*r*v,y-nx*half*u+ny*r*v,s+u*span,v,roll,slope,weight,u)
      }
      data.copyWithin(i+8,i-8,i)
      data.copyWithin(i,i-16,i-8)
      data.copyWithin(i-8,i-24,i-16)
      i+=16
    }
    return [start,i/8-start]
  }
  const breathCloud=Array.from({length:65},()=>new Float32Array(6))
  function exhale(age,side,x,y,k,theta,ratio){
    const phase=(age-.26)/1.32
    const f=1-(1-phase)**1.52
    const fade=1-phase**2.65
    const co=Math.cos(theta),si=Math.sin(theta)
    for(let i=0;i<=64;i++){
      const u=i/64
      const s=f*u+Math.max(0,phase-.52)*(1-u)
      const angle=10*s-4.2*phase+side*.91
      const wave=Math.sin(angle)*s
      const a=-91-152*s-44*wave+side*(3+29*s), b=79+247*s-102*s**3+side*(3+27*s)+49*Math.cos(angle)*s**2
      const q=breathCloud[i]
      q[0]=x+(co*a-si*b)*k/ratio
      q[1]=y+(si*a+co*b)*k
      q[2]=32*wave
      q[3]=k*(12+s*83)*(1+wave*.23)
      q[4]=side*.32+s*.94-phase*.5
      q[5]=fade*Math.sin(u*Math.PI)**.58*Math.min(1,f*5)*1.14
    }
    return strip(breathCloud,side*1.5+age)
  }
  function draw({chains,breath,pull,torch,reflection=0,head,yaw,bodyYaw,eye,clock,recede,still,pan,safe,dt,masks,bank,bend=0}){
    if(still!==staticMode)resize(still)
    if(!still)adapt(dt)
    i=0
    const strips=chains.map((chain,j)=>strip(chain,bodyYaw+bank+.85*j))
    const [hx,hy,size,theta]=head,cos=Math.cos(theta),sin=Math.sin(theta)
    const ratio=Math.pow(aspect,.76)
    if(pull)torch=intake(pull,head,yaw,ratio,strip,strips)
    if(breath>.26&&breath<1.58)for(const side of [-1,1])
      strips.push(exhale(breath,side,hx,hy,size,theta,ratio))
    const start=i/8
    for(let y of [-311,189])for(let x of [-164,460]){
      const proj=x*Math.cos(yaw)
      const l=proj+(x<0?Math.min(-73*Math.sin(yaw),199*Math.sin(yaw)):Math.max(-73*Math.sin(yaw),199*Math.sin(yaw)))
      const dx=size*(cos*l-sin*y),dy=size*(cos*y+sin*l)
      pair(hx+dx/ratio,hy+dy,hx+dx,hy+dy,0,0,0)
    }
    rims(pair,head,ratio,yaw,clock,recede)
    wisps(pair,chains,clock,bodyYaw,recede)
    if(pull)intakeEdges(pair,pull)
    g.bindVertexArray(vao)
    g.bufferSubData(g.ARRAY_BUFFER,0,data,0,i)
    const parity=frame%2
    g.bindFramebuffer(g.FRAMEBUFFER,targets[parity].fb)
    const w=Math.ceil(width*factors[level]),h=Math.ceil(height*factors[level])
    g.viewport(0,0,w,h)
    g.clear(g.COLOR_BUFFER_BIT)
    g.useProgram(march.id)
    const u=march.uniform
    g.uniform4fv(u.head,head)
    g.uniform4fv(u.eye,eye)
    g.uniform2f(u.yaw,Math.cos(yaw),Math.sin(yaw))
    g.uniform4f(u.motion,clock,recede,still?0:parity-.5,0)
    g.enable(g.BLEND)
    g.uniform1i(u.face,0)
    g.uniform1i(u.rim,0)
    g.uniform1i(u.volume,1)
    g.uniform1i(u.steps,still?64:22-3*level-Math.round(recede*5))
    for(const [from,n] of strips)g.drawArrays(g.TRIANGLES,from,n)
    g.uniform1i(u.face,1)
    g.uniform1i(u.volume,0)
    g.uniform1i(u.steps,still?88:42-4*level)
    g.drawArrays(g.TRIANGLE_STRIP,start,4)
    g.uniform1i(u.rim,1)
    g.drawArrays(g.TRIANGLE_STRIP,start+4,i/8-start-4)
    g.disable(g.BLEND)
    g.bindVertexArray(null)
    g.bindFramebuffer(g.FRAMEBUFFER,null)
    g.viewport(0,0,canvas.width,canvas.height)
    g.useProgram(up.id)
    g.uniform1i(up.uniform.scene,3+parity)
    g.uniform1i(up.uniform.history,4-parity)
    g.uniform1f(up.uniform.memory,still||!frame?0:.36)
    g.uniform1f(up.uniform.drift,Math.min(1,bend*2.5))
    g.uniform2f(up.uniform.crop,w/width,h/height)
    g.uniform2f(up.uniform.inv,1/width,1/height)
    g.uniform4f(up.uniform.air,clock,recede,pan,safe)
    g.uniform4f(up.uniform.reflection,hx,hy,size,reflection)
    g.uniform3f(up.uniform.torch,torch?.x||0,torch?.y||0,torch?.strength||0)
    g.uniform4fv(up.uniform['tags[0]'],masks||blank)
    g.drawArrays(g.TRIANGLES,0,3)
    frame++
  }
  async function warm(input){
    draw(input)
    draw(input)
    fence=g.fenceSync(g.SYNC_GPU_COMMANDS_COMPLETE,0)
    g.flush()
    while(!g.isContextLost()){
      await new Promise(requestAnimationFrame)
      signal.throwIfAborted()
      const status=g.clientWaitSync(fence,0,0)
      if(status===g.WAIT_FAILED)throw new Error('Could not warm up the smoke pass')
      if(status!==g.TIMEOUT_EXPIRED){
        g.deleteSync(fence)
        fence=null
        frame=0
        return
      }
    }
    throw new Error('Lost context while warming up')
  }
  return {draw,resize,warm,get scale(){return (width*factors[level]/canvas.width).toFixed(2)}}
}
