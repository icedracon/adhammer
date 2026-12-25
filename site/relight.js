/* A lamp held near the wall. relief.webp holds how far each point stands out from the concrete, taken from the 3D model of the wall. */
window.relight=async(canvas,img,src,opt={})=>{
const gl=canvas.getContext('webgl2',{alpha:true,premultipliedAlpha:true,antialias:false,powerPreference:'low-power'});if(!gl)return null
const V=`#version 300 es
out vec2 uv;void main(){vec2 p=vec2((gl_VertexID<<1)&2,gl_VertexID&2);uv=vec2(p.x,1.-p.y);gl_Position=vec4(2.*p-1.,0,1);}`
const F=`#version 300 es
precision highp float;in vec2 uv;out vec4 o;uniform sampler2D photo,relief;uniform vec2 at;uniform float power,reach,floorRow,low;uniform vec3 tint;
const float R=31.;const vec3 C=vec3(-2.4,8.5,.75);const mat3 M=mat3(.99151,-.13,0.,-.04006,-.30552,.95134,-.12367,-.94327,-.30813);
float H(vec2 p){return max(low,textureLod(relief,p,0.).r*5.-3.);}
vec2 wall(vec2 p){vec3 d=M*vec3((p.x-.5)*2.16867,((.5-p.y)/1.6+.082)*2.16867,-1.);float q=R-.9,a=dot(d.xy,d.xy),b=dot(d.xy,C.xy);
  vec3 x=C+d*(-b+sqrt(b*b-a*(dot(C.xy,C.xy)-q*q)))/a;return vec2(atan(x.x,x.y)*R,x.z);}
float luma(vec2 p,float l){return dot(textureLod(photo,p,l).rgb,vec3(.3,.6,.1));}
void main(){
  vec2 s=wall(uv),l=wall(at);float h=H(uv),top=4.6;
  vec3 L=vec3(l-s,top-h);float far=length(L.xy);
  vec3 c=texture(photo,uv).rgb;float y=dot(c,vec3(.3,.6,.1)),hot=smoothstep(.06,.3,c.r-c.b);
  if(uv.y>floorRow+.0015){
    float gap=max(0.,l.y)/14.,k=exp(-pow((uv.x-at.x)/.03,2.))*exp(-(uv.y-floorRow)*9.)*(1.-.8*gap)*power;
    o=vec4(tint*.42*(1.-exp(-k*(.03+y*.9))),0.);return;}
  if(far>reach){o=vec4(0);return;}
  vec2 e=vec2(1./1200.,1./750.);vec2 ds=(wall(uv+vec2(e.x,0.))-wall(uv-vec2(e.x,0.))),dz=(wall(uv+vec2(0.,e.y))-wall(uv-vec2(0.,e.y)));
  float hu=H(uv+vec2(e.x,0.))-H(uv-vec2(e.x,0.)),hv=H(uv+vec2(0.,e.y))-H(uv-vec2(0.,e.y));
  float gu=luma(uv+vec2(e.x,0.),1.)-luma(uv-vec2(e.x,0.),1.),gv=luma(uv+vec2(0.,e.y),1.)-luma(uv-vec2(0.,e.y),1.);
  float D=ds.x*dz.y-ds.y*dz.x,g=.10*(1.-hot);hu=clamp(hu,-.5,.5)+gu*g;hv=clamp(hv,-.5,.5)+gv*g;
  vec2 slope=vec2(hu*dz.y-hv*ds.y,hv*ds.x-hu*dz.x)/D;
  vec3 n=normalize(vec3(-slope,1.)),d=normalize(L);float lit=max(0.,dot(n,d));
  float j=fract(52.9829189*fract(dot(gl_FragCoord.xy,vec2(.06711056,.00583715)))),open=1.;
  vec2 way=at-uv;float run=min(1.,3.4/max(far,.01));
  for(int i=0;i<22;i++){float t=(float(i)+j)/22.;t=t*t*run+.004;float over=H(uv+way*t)-(h+(top-h)*t);open=min(open,1.-smoothstep(.03,.10+.9*t,over));}
  float fall=1./(1.+dot(L,L)*.045),edge=1.-smoothstep(reach*.42,reach,far);
  float local=luma(uv,5.5);vec3 stone=c/(local*.75+.05);stone=mix(stone,vec3(dot(stone,vec3(.33))),.25)*.36;stone=min(stone,vec3(.9));
  vec3 r=normalize(vec3(-n.xy*2.*dot(n,d)*-1.,0.)+vec3(0,0,1));float sheen=pow(max(0.,dot(n,normalize(d+vec3(0.,-.35,1.)))),46.)*.16*smoothstep(.02,.25,y);
  vec3 a=tint*(stone*lit+sheen)*open*fall*edge*power*(1.-.75*hot);
  a=1.-exp(-a);o=vec4(a+(j-.5)/255.,0.);
}`
const sh=(t,s)=>{const x=gl.createShader(t);gl.shaderSource(x,s);gl.compileShader(x);return x}
const p=gl.createProgram();gl.attachShader(p,sh(gl.VERTEX_SHADER,V));gl.attachShader(p,sh(gl.FRAGMENT_SHADER,F));gl.linkProgram(p)
if(!gl.getProgramParameter(p,gl.LINK_STATUS)){console.warn(gl.getProgramInfoLog(p)||[...gl.getAttachedShaders(p)].map(s=>gl.getShaderInfoLog(s)).join('\n'));return null}
const pic=async u=>{const i=new Image;i.src=u;await i.decode();return createImageBitmap(i,{colorSpaceConversion:'none',premultiplyAlpha:'none'})}
let a,b;try{if(!img.complete)await new Promise(r=>img.addEventListener('load',r,{once:true}));[a,b]=await Promise.all([createImageBitmap(img,{resizeWidth:Math.min(opt.photo||1600,img.naturalWidth),resizeHeight:Math.round(Math.min(opt.photo||1600,img.naturalWidth)*.625),resizeQuality:'high'}),pic(src)])}catch{return null}
const tex=(n,i,mip)=>{gl.activeTexture(gl.TEXTURE0+n);gl.bindTexture(gl.TEXTURE_2D,gl.createTexture());gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA8,gl.RGBA,gl.UNSIGNED_BYTE,i);for(const k of[gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])gl.texParameteri(gl.TEXTURE_2D,k,gl.CLAMP_TO_EDGE);if(mip)gl.generateMipmap(gl.TEXTURE_2D);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,mip?gl.LINEAR_MIPMAP_LINEAR:gl.LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);i.close()}
tex(0,a,true);tex(1,b,false);gl.useProgram(p);const u=n=>gl.getUniformLocation(p,n),at=u('at'),pw=u('power')
gl.uniform1i(u('photo'),0);gl.uniform1i(u('relief'),1);gl.uniform1f(u('reach'),opt.reach||8.5);gl.uniform1f(u('floorRow'),.891);gl.uniform1f(u('low'),opt.shut?.5:-3.);gl.uniform3fv(u('tint'),opt.tint||[1,.92,.78]);gl.disable(gl.BLEND)
let cap=opt.width||1920,slow=0,count=0;const fit=()=>{const w=Math.min(cap,Math.round(canvas.offsetWidth*Math.min(devicePixelRatio,1.5)));if(w&&canvas.width!==w){canvas.width=w;canvas.height=Math.round(w*.625)}}
const gain=opt.power||4.2;let x=.5,y=.5,tx=x,ty=y,f=0,tf=0,on=false,lost=false,last=0
canvas.addEventListener('webglcontextlost',()=>{lost=true;canvas.remove()})
const draw=now=>{const k=1-Math.exp(-Math.min(50,now-last||16)/90);if(last&&now-last<400){count++;if(now-last>30)slow++;if(count===24){if(slow>12){if(cap<=700){lost=true;canvas.remove();return}cap=Math.max(700,Math.min(cap,canvas.width)*.6);fit()}count=slow=0}}
  last=now;x+=(tx-x)*k;y+=(ty-y)*k;f+=(tf-f)*k
  if(tf===0&&f<.004)f=0
  gl.viewport(0,0,canvas.width,canvas.height);gl.uniform2f(at,x,y);gl.uniform1f(pw,f*gain);gl.drawArrays(gl.TRIANGLES,0,3)
  if(!lost&&(Math.abs(tx-x)+Math.abs(ty-y)>.0004||Math.abs(tf-f)>.004))requestAnimationFrame(draw);else on=false}
const wake=()=>{if(!on&&!lost){on=true;last=0;requestAnimationFrame(draw)}}
fit();addEventListener('resize',()=>{fit();wake()});draw(0)
return{move(px,py){if(f===0&&tf===0){x=px;y=py}tx=px;ty=py;tf=1;wake()},off(){tf=0;wake()}}}
