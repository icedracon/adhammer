const vertex=`#version 300 es
out vec2 uv;
void main(){
  vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);
  uv=vec2(p.x,1.-p.y);
  gl_Position=vec4(2.*p-1.,0.,1.);
}`
const fragment=`#version 300 es
precision highp float;
in vec2 uv;
out vec4 color;
uniform sampler2D plate,grain,look,perch;
uniform vec4 motion;
uniform vec4 stage,treatment,gesture;
uniform vec4 breath,gaze;
uniform float turn;
uniform vec3 haze;
uniform vec2 head;
uniform vec4 bounds,repair;
uniform float bridge;
const vec2 size=vec2(1280.,720.);
float n(vec2 p){return texture(grain,p/128.).r-.5;}
float vapor(vec2 p){return n(p)*.58+n(p*2.13)*.28+n(p*4.3)*.14;}
float sampleY(vec2 p){
  return texture(plate,p/size).r;
}
float around(vec2 p, float r){
  vec2 d=vec2(.78,1.)*r;
  return .25*(sampleY(p+d)+sampleY(p-d)+sampleY(p+vec2(d.x,-d.y))+sampleY(p+vec2(-d.x,d.y)));
}
float softKnee(float l){
  float x=max(0.,l-.46);
  return min(.46,l)+.29*(1.-exp(-x/.29));
}
float zone(vec2 p,vec2 center,vec2 radius){
  vec2 v=(p-center)/radius;
  return 1.-smoothstep(.08,1.,dot(v,v));
}
vec2 rest(vec2 p,float t,float hold){
  float lie=max(treatment.z,motion.z),rise=breath.x,settle=breath.y;
  vec2 q=p;
  if(lie>.5){
    float ribs=zone(p,vec2(660.,433.),vec2(235.,129.))*(1.-smoothstep(732.,815.,p.x));
    float throat=zone(p,vec2(1134.,428.),vec2(149.,123.));
    float tip=zone(p,vec2(425.,454.),vec2(97.,66.));
    float pinned=smoothstep(0.,74.,516.-p.y);
    q.y+=pinned*(rise*(14.*ribs+10.*throat)+settle*8.*tip);
    q.x+=pinned*(7.*ribs-6.*throat)*rise;
  }else{
    float coil=zone(p,vec2(890.,512.),vec2(168.,137.));
    float chest=zone(p,vec2(975.,273.),vec2(147.,146.));
    q+=rise*(coil*vec2(-8.,14.)+chest*vec2(-6.,10.));
    vec2 pivot=vec2(940.,172.);
    float skull=zone(p,head,vec2(197.,143.));
    float a=breath.z*skull;
    vec2 v=q-pivot;
    q=pivot+mat2(cos(a),sin(a),-sin(a),cos(a))*v;
    q.x-=breath.w*skull;
  }
  float mane=zone(p,head+vec2(165.,-77.),vec2(196.,106.))*smoothstep(18.,124.,p.x-head.x);
  q+=mane*vec2(-7.*settle+3.5*hold*sin(t+p.y*.06),11.*settle+3.*hold*sin(.78*t+p.x*.029));
  return q;
}
void main(){
  vec2 p=uv*size;
  float t=gesture.x,hold=gesture.y,blink=gesture.z;
  bool breathing=hold+breath.x+breath.y>0.;
  vec2 q=breathing?rest(p,t,hold):p;
  float face=1.-smoothstep(75.,188.,length(p-head));
  if(motion.x>0.){
    float coil=smoothstep(280.,440.,p.y)*(1.-smoothstep(645.,695.,p.y));
    q.y-=motion.x*(8.*face+coil*(656.-p.y)*(.06/.94));
  }
  if(motion.w>0.){
    float trail=smoothstep(30.,282.,p.x-head.x);
    q.y+=motion.w*trail*8.*sin(.031*(p.x-head.x)-3.2*t);
  }
  if(treatment.x>0.){
    float fold=(1.-haze.y)*smoothstep(-41.,51.,p.y-head.y);
    float opening=treatment.x*smoothstep(46.-48.*fold,348.-53.*fold,p.x-head.x);
    q-=opening*vec2(81.+16.*fold,26.*smoothstep(287.,450.,p.y));
  }
  q-=gaze.xy*zone(q,head,vec2(34.,26.));
  vec2 d=q-head;
  d.y+=mix(.48,.33,treatment.z)*d.x;
  float lid=1.-smoothstep(.4,1.,length(d/vec2(28.,18.)));
  q.y+=lid*blink*d.y*2.9;
  float loops=treatment.y*(1.-face);
  if(loops>0.){
    vec2 a=q*.022+vec2(t*.5,t*.26);
    q+=loops*vec2(vapor(a),vapor(a+63.))*32.;
  }
  float region=1.-smoothstep(.48,1.16,length((p-bounds.xy)/bounds.zw));
  float tip=repair.x*region,knot=repair.y*region;
  if(tip+knot>0.){
    vec2 v=q*vec2(.019,.041)+vec2(-.64,1.14)*t;
    q+=(tip+.47*knot)*vec2(vapor(v),vapor(v+46.))*vec2(42.,70.);
  }
  float l=sampleY(q);
  if(motion.y>0.)l=mix(l,texture(perch,q/size).r,motion.y);
  if(turn>0.){
    vec2 eye=q-head;
    vec2 pos=(eye*vec2(1.,1.12)+vec2(128.,144.))/256.;
    l=mix(l,texture(look,pos).r,turn*zone(eye,vec2(0.),vec2(96.,91.)));
  }
  if(tip+knot>0.){
    float air=vapor(q*vec2(.011,.092)+vec2(-.88,.85)*t);
    float mist=.45*around(q,5.)+.55*around(q,11.);
    l=mix(l,(.16*l+.84*mist)*(.43+.46*air),tip);
    float spill=around(q-vec2(25.,air*33.),13.);
    l=mix(l,min(.47,.16*l+.32*mist+.24*spill),knot);
  }
  if(repair.w>0.){
    float neck=1.-smoothstep(.44,1.,length((p-vec2(909.,351.))/vec2(294.,175.)));
    float veil=around(q,9.);
    l+=repair.w*neck*(1.-smoothstep(.24,.76,l))*(.61*l+.39*veil);
  }
  if(loops>0.){
    float mist=.46*around(q,4.)+.54*around(q,8.);
    float strands=vapor(q*vec2(.012,.081)+vec2(.44*t,.29*t)+3.*vapor(q*.02));
    l=mix(l,mist*(.63+.67*strands),loops*.96);
  }
  if(bridge>0.){
    vec2 a=(p-vec2(803.,444.))/vec2(131.,80.);
    float m=bridge*(1.-smoothstep(.44,1.,length(a)));
    if(m>0.){
      float f=vapor(p*vec2(.017,.071)+vec2(.44,.63)*t);
      vec2 u=q+vec2(0.,f*21.);
      float dilation=max(around(u,8.),max(sampleY(u-vec2(19.,-5.)),sampleY(u+vec2(21.,-5.))));
      float band=a.y+.19*a.x+.28*f;
      float core=(.108+.12*f)*exp(-18.*band*band);
      l+=m*(1.-smoothstep(.08,.46,l))*(core+.55*dilation+.38*around(u,16.));
    }
  }
  if(treatment.x>0.){
    float local=around(q,11.);
    float mid=around(q,3.);
    float detail=.19*(l-local)+.24*(l-mid);
    vec2 flow=q*vec2(.015,.038)+vec2(-.7,.47)*t;
    float w=vapor(flow);
    float fibres=vapor(flow*vec2(1.8,3.5)+w*4.);
    float dense=smoothstep(.2,.92,local);
    float smoke=mix(l,mid,.28)*(1.-.55*dense)+detail+dense*(.24*w+.16*fibres);
    float taper=smoothstep(-.92,.9,(q.x-bounds.x)/bounds.z);
    float fine=clamp((l-mid)*.48,-.06,.06)*dense;
    float brow=zone(p,head,vec2(150.,150.));
    float profile=softKnee(max(0.,l*l+.65*(l-mid)+.25*(l-local)));
    float bank=mix(clamp(softKnee(max(0.,smoke))+fine,0.,.81),profile,brow);
    float folds=zone(q,head+vec2(144.,83.),vec2(234.,139.))*smoothstep(0.,58.,q.x-head.x);
    if(folds>0.){
      vec2 along=vec2(1.+3.*w,4.+2.*fibres);
      float hazeNeck=.2*(l+sampleY(q-along)+sampleY(q+along)+sampleY(q-2.*along)+sampleY(q+2.*along));
      float air=vapor(q*vec2(.052,.014)+vec2(-.57,.41)*t+w*2.);
      float strand=mix(.16,.62,smoothstep(-.21,.28,air+.31*fibres));
      bank=mix(bank,hazeNeck*strand,folds*.92);
    }
    l=mix(l,bank*(.76+.24*brow),treatment.x);
    l*=1.-repair.z*region*(1.-brow)*(.26+.41*taper);
  }
  if(hold>0.){
    l*=1.+.135*breath.x*(1.-face)-.82*blink*lid-.13*gesture.w*hold;
    l*=1.-.46*treatment.z*hold*lid;
    float wisp=zone(p,head+vec2(180.,-114.),vec2(194.,138.));
    wisp+=treatment.z>.5?zone(p,vec2(673.,377.),vec2(203.,126.)):
      zone(p,vec2(936.,429.),vec2(126.,126.));
    if(wisp>0.){
      vec2 v=q*vec2(.028,.011)+vec2(-.28,.85)*t;
      float roll=vapor(v);
      float fibre=vapor(v*vec2(3.6,1.6)+roll*3.);
      vec2 lift=vec2(42.*roll+24.*fibre,44.+39.*roll+22.*sin(t+q.x*.019));
      float strand=smoothstep(-.22,.29,roll+fibre);
      l+=hold*wisp*(.19+.15*breath.y)*strand*sampleY(q+lift)*(1.-l);
    }
  }
  float first=zone(p,head,vec2(128.,131.));
  float throat=.35*(1.-smoothstep(201.,435.,p.x-head.x));
  float reveal=stage.w*mix(max(first,throat),1.,haze.y);
  if(haze.y<1.)reveal=max(reveal,throat*min(.89,16.*stage.w));
  l*=reveal;
  if(haze.z>0.){
    vec2 r=(p-head-vec2(-59.,54.))+vec2(173.*haze.z,45.*haze.z*haze.z);
    float b=vapor(r*.046+vec2(t,haze.z));
    l+=smoothstep(0.,.12,haze.z)*(1.-smoothstep(.3,1.2,haze.z))*
      exp(-pow(max(0.,length(r)/(15.+66.*haze.z)+.8*b),2.))*(.5+.78*b);
  }
  float edge=smoothstep(0.,mix(24.,184.,treatment.w),min(p.x,1280.-p.x))*smoothstep(0.,16.,min(p.y,720.-p.y));
  float light=max(0.,l-.006)*edge;
  float veil=motion.z*14.*vapor(p*.035+vec2(.43*t,-.31*t));
  float open=smoothstep(stage.x,stage.x+stage.y,p.x+veil);
  open=max(open,1.-smoothstep(haze.x-54.,haze.x,p.y));
  float width=mix(45.,stage.y,motion.z);
  open=max(open,treatment.z*smoothstep(stage.z+22.5-.5*width,stage.z+22.5+.5*width,p.y+veil));
  float dim=.217*(1.-exp(-light*2.4));
  vec3 rgb=vec3(mix(dim,light,open));
  float glint=mix(.14*gaze.z,.40,gaze.w)*(1.-blink)*exp(-dot(d,d)/107.);
  color=vec4(mix(rgb,vec3(1.),glint),1.);
}`

export async function depth(canvas){
  const gl=canvas.getContext('webgl2')
  if(!gl)return flat(canvas)
  const ext=gl.getExtension('KHR_parallel_shader_compile')
  const program=gl.createProgram()
  for(const [type,src] of [[gl.VERTEX_SHADER,vertex],[gl.FRAGMENT_SHADER,fragment]]){
    const shader=gl.createShader(type)
    gl.shaderSource(shader,src)
    gl.compileShader(shader)
    gl.attachShader(program,shader)
    gl.deleteShader(shader)
  }
  gl.linkProgram(program)
  gl.flush()
  while(ext&&!gl.getProgramParameter(program,ext.COMPLETION_STATUS_KHR)){
    if(gl.isContextLost())throw Error('Context lost')
    await new Promise(requestAnimationFrame)
  }
  if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(program))
  const home=gl.getParameter(gl.CURRENT_PROGRAM)
  const loc=name=>gl.getUniformLocation(program,name)
  const stage=loc('stage'),treatment=loc('treatment'),gesture=loc('gesture'),motion=loc('motion')
  const head=loc('head'),haze=loc('haze'),plate=loc('plate')
  const bounds=loc('bounds'),repair=loc('repair'),bridge=loc('bridge')
  const breath=loc('breath'),gaze=loc('gaze'),turn=loc('turn')
  gl.useProgram(program)
  gl.uniform1i(loc('grain'),1)
  gl.uniform1i(loc('perch'),5)
  gl.uniform1i(loc('look'),7)
  for(const unit of [5,6,7]){
    gl.activeTexture(gl.TEXTURE0+unit)
    gl.bindTexture(gl.TEXTURE_2D,gl.createTexture())
    gl.texStorage2D(gl.TEXTURE_2D,1,gl.RGBA8,unit===7?256:1280,unit===7?256:720)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR)
    for(const axis of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,axis,gl.CLAMP_TO_EDGE)
  }
  gl.activeTexture(gl.TEXTURE0)
  gl.useProgram(home)
  function upload(image,part){
    gl.activeTexture(gl.TEXTURE5+part)
    gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,gl.RGBA,gl.UNSIGNED_BYTE,image)
    gl.activeTexture(gl.TEXTURE0)
  }
  let lastLook
  function draw(image,s){
    gl.useProgram(program)
    if(image)upload(image,s.part)
    gl.uniform1i(plate,5+s.part)
    gl.uniform4f(bounds,...s.mask)
    gl.uniform4f(repair,s.fin,s.hot,s.end,s.neck)
    gl.uniform1f(bridge,s.bridge)
    gl.viewport(0,0,canvas.width,canvas.height)
    gl.uniform4f(stage,s.boundary,s.feather,s.clear,s.light)
    gl.uniform4f(treatment,s.bank,s.loops,s.floor,s.fade)
    gl.uniform4f(gesture,s.phase,s.breathe,s.blink,s.asleep)
    gl.uniform4f(motion,s.coil,s.splice,s.wake,s.drift)
    gl.uniform4f(breath,s.rise||0,s.mane||0,s.tilt||0,s.lean||0)
    gl.uniform4f(gaze,s.irisX||0,s.irisY||0,s.read||0,s.attend||0)
    const look=s.look
    if(look?.sheet&&lastLook!==look.frame){
      const {sheet,frame,eyes:[x,y]}=look
      gl.activeTexture(gl.TEXTURE7)
      gl.pixelStorei(gl.UNPACK_SKIP_PIXELS,2+(frame%4)*772+x-512-128)
      gl.pixelStorei(gl.UNPACK_SKIP_ROWS,2+((frame>>2)%4)*724+y-144)
      gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,256,256,gl.RGBA,gl.UNSIGNED_BYTE,sheet)
      gl.pixelStorei(gl.UNPACK_SKIP_PIXELS,0)
      gl.pixelStorei(gl.UNPACK_SKIP_ROWS,0)
      gl.activeTexture(gl.TEXTURE0)
      lastLook=frame
    }
    gl.uniform1f(turn,look?.sheet ? .68*s.attend*Math.min(1,look.frame/6) : 0)
    gl.uniform2f(head,...s.head)
    gl.uniform3f(haze,s.ceiling,s.body,s.puff)
    gl.drawArrays(gl.TRIANGLES,0,3)
    gl.useProgram(home)
  }
  draw.prime=upload
  return draw
}

function flat(canvas){
  const ctx=canvas.getContext('2d')
  const still=document.createElement('canvas')
  still.width=1280
  still.height=720
  const frame=still.getContext('2d')
  const perch=document.createElement('canvas')
  perch.width=1280
  perch.height=720
  const previous=perch.getContext('2d')
  const patch=document.createElement('canvas')
  patch.width=470
  patch.height=290
  const local=patch.getContext('2d')
  function region(x,y,w,h,dx,dy,tilt=0,opacity=1){
    local.clearRect(0,0,w,h)
    local.save()
    local.translate(w/2+dx,h/2+dy)
    local.rotate(-tilt)
    local.drawImage(still,-x,-y)
    local.restore()
    local.save()
    local.scale(w,h)
    local.globalCompositeOperation='destination-in'
    const mask=local.createRadialGradient(.5,.5,.2,.5,.5,.5)
    mask.addColorStop(0,'black')
    mask.addColorStop(1,'transparent')
    local.fillStyle=mask
    local.fillRect(0,0,1,1)
    local.restore()
    ctx.globalAlpha=opacity
    ctx.drawImage(patch,0,0,w,h,x-w/2,y-h/2,w,h)
  }
  return (image,s)=>{
    if(image){
      if(s.splice===.75)previous.drawImage(still,0,0)
      frame.drawImage(image,0,0,1280,720)
      if(s.splice){
        frame.globalAlpha=s.splice
        frame.drawImage(perch,0,0)
        frame.globalAlpha=1
      }
    }
    ctx.fillStyle='black'
    ctx.fillRect(0,0,canvas.width,canvas.height)
    ctx.save()
    ctx.scale(canvas.width/1280,canvas.height/720)
    const density=Math.max(.30,s.body)
    ctx.globalAlpha=s.light*.18*density
    ctx.drawImage(still,0,0)
    ctx.beginPath()
    ctx.rect(s.boundary,0,1280,720)
    if(s.ceiling>0)ctx.rect(0,0,1280,s.ceiling)
    ctx.clip()
    ctx.globalAlpha=s.light*density*(1-.55*s.bank-.3*s.loops)
    ctx.drawImage(still,0,0)
    const [x,y]=s.head
    if(s.body<1||s.bank)region(x,y,256,262,0,0,0,s.light)
    if(s.coil){
      region(905,495,464,280,0,10*s.coil)
      region(x,y,300,240,0,8*s.coil)
    }
    if(s.breathe||s.rise||s.mane){
      if(s.floor||s.wake)region(660,422,460,198,-6*s.rise,-14*s.rise)
      else{
        region(890,512,314,254,8*s.rise,-14*s.rise)
        region(x,y,350,254,s.lean,112*s.tilt,s.tilt)
      }
      region(x+164,y-79,350,196,6*s.mane,-11*s.mane)
      if(s.blink||s.read){
        ctx.translate(x+(s.lean||0),y+112*(s.tilt||0))
        ctx.rotate(-.4)
        ctx.globalAlpha=s.blink||.14*s.read+.26*(s.attend||0)
        ctx.fillStyle=s.blink?'#101010':'#fff'
        ctx.beginPath()
        ctx.ellipse(s.irisX||0,s.irisY||0,13,6,0,0,Math.PI*2)
        ctx.fill()
      }
    }
    ctx.restore()
  }
}
