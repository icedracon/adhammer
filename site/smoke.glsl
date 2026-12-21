#version 300 es
precision highp float;
precision highp sampler3D;
in vec4 frame;
in vec2 strength;
out vec4 color;
uniform sampler3D volume;
uniform sampler2D blue;
uniform int steps;
uniform vec4 head,eye;
uniform vec4 motion;
uniform vec2 yaw;
uniform bool face,rim;

float sat(float a){return clamp(a,0.,1.);}
float bell(float x){return exp2(-1.4427*x*x);}
mat2 rotate(float a){return mat2(cos(a),-sin(a),sin(a),cos(a));}
vec3 unturn(vec3 p){return vec3(yaw.x*p.x-yaw.y*p.z,p.y,yaw.y*p.x+yaw.x*p.z);}
float pearl(vec2 p){
  vec2 q=rotate(-.585)*(p-eye.xy*vec2(4.,3.));
  float lid=1.-eye.z;
  float x=abs(q.x)/22.;
  float cut=abs(q.y+2.*(x*x-.3))/max(.12,8.7*lid)+x*x*.78+x*.23;
  float closed=eye.z*.18*bell(q.x/18.)*bell((q.y+3.*x*x-1.)/1.6);
  return closed+(1.-smoothstep(.68,1.23,cut))*min(lid*5.,1.)+
    lid*(.56*bell(length(q*vec2(.73,1.))/20.)+.16*bell(length(q)/39.));
}
void main(){
  if(rim){
    color=vec4(vec3(frame.y*(.79*bell(frame.x*3.6)+.16*bell(frame.x*1.5))),0.);
    return;
  }
  float t=motion.x;
  float bn=texelFetch(blue,ivec2(gl_FragCoord.xy)&63,0).r;
  float seed=.5+(bn-.5)*.36;
  float stride, gain, light, glow=0.;
  vec3 origin,dir;
  if(face){
    vec2 local=rotate(head.w)*(frame.xy-head.xy)/head.z;
    vec3 p=unturn(vec3(local,0.))+vec3(0.,0.,-63.);
    glow=pearl(local);
    vec3 ray=vec3(-yaw.y,0.,yaw.x);
    vec3 extent=vec3(624.,500.,272.);
    vec3 o=(p+vec3(164.,311.,136.))/extent;
    vec3 dr=ray/extent;
    vec2 inv=1./(dr.xz+vec2(1e-9));
    vec2 a=-o.xz*inv,b=(1.-o.xz)*inv;
    float nearZ=max(min(a.x,b.x),min(a.y,b.y));
    float farZ=min(max(a.x,b.x),max(a.y,b.y));
    if(farZ<=nearZ||o.y<=0.||o.y>=1.)discard;
    if(o.y>.655&&min(o.x+nearZ*dr.x,o.x+farZ*dr.x)>.69)discard;
    stride=(farZ-nearZ)/float(steps);
    origin=o+nearZ*dr;
    dir=dr*stride;
    float fringe=smoothstep(105.,355.,length(local));
    origin.y+=fringe*(.014*sin(p.x*.018+t*.81)+.007*sin(p.y*.041-p.x*.012+t*.53));
    origin.x+=fringe*.008*sin(p.y*.022-t*.82);
    gain=stride*.016;
    light=1.35-.22*motion.y;
  }else{
    seed=.5+motion.z*.5+(bn-.5)*.32;
    float s=frame.x;
    float envelope=1.-smoothstep(.03,1.,abs(strength.y));
    float crossAxis=frame.y*(1.-.05*eye.w)+.041*sin(s*9.-t*.8)+.034*sin(s*18.+t*.45);
    crossAxis+=.017*sin(48.*s+12.*crossAxis+t*.8)+.005*sin(97.*s-33.*crossAxis-t*.35);
    vec2 flow=vec2(17.*(s-.024*t),8.*crossAxis+1.3*sin(s*6.+t*.25));
    vec2 curl=sin(flow)*cos(flow.yx);
    s+=.007*curl.x;
    crossAxis-=.031*curl.y;
    if(abs(crossAxis)>=1.||strength.x*envelope<.001)discard;
    float roll=frame.z+.16*sin(s*4.+t*.52)+.075*t;
    vec2 across=vec2(cos(roll),sin(roll)), depth=vec2(-across.y,across.x);
    float halfSpan=sqrt(1.-crossAxis*crossAxis);
    stride=2.*halfSpan/float(steps);
    vec3 axis=vec3(frame.w,depth*.5);
    origin=vec3(s-.024*t,.5+across*crossAxis*.5)-halfSpan*axis;
    dir=axis*stride;
    gain=stride*strength.x*envelope*2.0;
    light=(1.21-.23*motion.y)*(.92+.18*crossAxis+.075*eye.w+.1*sin(s*8.-t*.89));
  }
  vec3 coord=origin+seed*dir;
  float scattering=0.,tr=1.,last=0.;
  for(int i=0;i<96;i++){
    if(i>=steps)break;
    float rho=textureLod(volume,coord,0.).r;
    rho*=rho;
    float tau=rho*gain;
    float alpha=1.-exp2(-1.4427*tau);
    float shadow=1./(1.+.76*last+.4*rho);
    float powder=1.-.34*exp2(-rho*12.);
    float bounce=.32*(1.-tr)+.19*rho;
    scattering+=tr*alpha*(shadow*powder+bounce);
    tr*=1.-alpha;
    last=mix(last,rho,.62);
    coord+=dir;
  }
  float value=scattering*light+glow*(1.-.27*motion.y);
  if(face){
    vec2 q=rotate(head.w)*(frame.xy-head.xy)/head.z;
    float socket=bell(length(q*vec2(.76,1.))/37.);
    value-=scattering*light*socket*.77;
    tr*=1.-socket;
  }
  color=vec4(vec3(value),1.-tr);
}
