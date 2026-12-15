export const paper = `#version 300 es
precision highp float;
uniform vec2 size;
uniform vec2 sun;
out vec4 color;
float noise(vec2 p) {
  vec3 q=fract(p.xyx*vec3(.1031,.1030,.0973));
  q+=dot(q,q.yzx+33.33);
  return fract((q.x+q.y)*q.z);
}
void main(){
  vec2 p=gl_FragCoord.xy;
  vec2 uv=p/size;
  float grain=noise(p)-.5;
  float wash=.014*sin(uv.y*8.+uv.x*4.)-.064*length(uv-.5);
  float r=length((uv-sun)*size)/min(size.x,size.y);
  vec3 paper=vec3(.983,.973,.947)+wash;
  float disc=1.-smoothstep(.037,.039,r+.0008*grain);
  vec3 vermilion=mix(vec3(.87,.194,.081),vec3(.99,.33,.13),.44+grain*.36+(uv.y-sun.y)*6.);
  color=vec4(mix(paper,vermilion,disc)+.045*grain+.013*(noise(floor(p*.45))-.5),1.);
}`

export const flight = `#version 300 es
precision highp float;
layout(location=0) in vec4 anatomy;
layout(location=1) in vec4 pigment;
layout(location=2) in vec3 position;
layout(location=3) in vec3 velocity;

uniform vec2 view;
uniform vec4 clock; // global seconds, cycle seconds, integration step, scale
uniform vec4 touch; // world x,y, strength, camera turn
uniform float seed;
uniform float span;
uniform float count;
out vec3 nextPosition;
out vec3 nextVelocity;
out vec4 ink;

mat2 turn(float a){
  return mat2(cos(a),sin(a),-sin(a),cos(a));
}
vec3 hash(float x){
  vec3 v=fract(x*vec3(.1031,.11369,.13787));
  v+=dot(v,v.yzx+19.19);
  return fract((v.xxy+v.yzz)*v.zyx);
}

// Fold a long ribbon into a chain of vortices. Its parameterisation
// stays identical across species so there is no reset between birds.
vec3 wind(vec3 n,float time) {
  float a=6.28318*float(gl_VertexID)/count+.007*(n.x-.5);
  float f=n.y*2.-1.;
  float thickness=.018+.32*pow(abs(f),7.);
  vec3 p=vec3(5.65*sin(a+time*.161), f*thickness, (n.z-.5)*.136+.44*sin(9.*a+time*.37));
  p.y+=1.17*sin(p.x*.73-time*.37)+.33*sin(p.x*1.6+time*.42);
  p.yz=turn(p.x*1.36+time*.81)*p.yz;
  p.xy+=vec2(.8*cos(p.x*1.29+time*.35),.67*sin(p.x*1.28+time*.25));
  for(int i=0;i<3;i++){
    float s=float(i)+1.;
    p+=.54/s*sin(p.yzx*(1.9*s)+p.zxy*.57+time*.34+s*2.);
  }
  return p;
}

vec3 bird(float time){
  vec3 p=anatomy.xyz;
  float side=anatomy.w;
  float reach=abs(p.y)/span;
  float phase=time*1.28+seed;
  if(side!=0.){
    float bend=sin(phase-1.11*reach);
    p.yz=turn(side*bend*.31)*p.yz;
    p.x-=reach*reach*.158*bend;
  }
  p.yz=turn(.08*sin(time*.47+seed))*p.yz;
  p.xz=turn(.17+.16*sin(time*.38)+touch.w)*p.xz;
  p.xy=turn(.33+.105*cos(time*.44+seed))*p.xy;
  p.xy+=vec2(.34+.083*sin(time*.54),.065*sin(time*.71));
  return p;
}

void main(){
  float time=clock.x, cycle=clock.y, dt=clock.z;
  float id=float(gl_VertexID);
  vec3 n=hash(id+1.), m=hash(id+736.31);
  vec3 b=bird(time);
  vec3 flow=wind(n,time);
  float delay=clamp(.52-.136*anatomy.x+.09*anatomy.z+.065*(m.x-.5),0.,1.);
  float gather=smoothstep(.1+delay*1.42,2.88+delay*1.6,cycle);
  float release=smoothstep(8.7+delay*2.27,11.86+delay*2.23,cycle);
  float free=1.-gather*(1.-release);
  // A small number of specks never quite settle onto the plumage.
  float drift=pow(m.y,58.);
  free=max(free,drift*.86);
  vec3 aim=mix(b,flow,free);
  float phase=2.*time+n.z*6.28;
  float curl=free*(1.-free);
  aim.yz=turn(curl*(3.+2.*sin(id/count*24.+time)))*aim.yz;
  aim.xy+=curl*vec2(sin(aim.y*1.6+time),cos(aim.x*2.1+time))*.94;
  aim+=vec3(cos(phase),sin(phase),sin(phase*1.6))*(.003+.043*drift+.018*free);
  aim.x-=drift*.79;

  // Analytic critically damped spring, preserving the momentum of each
  // grain as the attractor passes from the air to the wing and back.
  float stiffness=mix(21.,4.2,free)*(.84+.31*m.z);
  vec3 delta=position-aim;
  vec3 impulse=velocity+delta*stiffness;
  float decay=exp(-stiffness*dt);
  nextPosition=aim+(delta+impulse*dt)*decay;
  nextVelocity=(velocity-impulse*stiffness*dt)*decay;
  if(dt==0.) {nextPosition=aim; nextVelocity=vec3(0.);}
  vec2 offset=nextPosition.xy-touch.xy;
  float force=exp(-dot(offset,offset)*2.1)*touch.z;
  nextVelocity.xy+=force*dt*vec2(offset.x-offset.y,offset.y+offset.x)*490.;

  float depth=1.+(.04+.12*free)*nextPosition.z;
  gl_Position=vec4(nextPosition.xy*view*depth,nextPosition.z*.08,1.);
  float blot=pow(m.z,17.);
  float diameter=(.85+.69*n.z+blot*2.6)*clock.w*depth*(1.+free*.19*nextPosition.z);
  gl_PointSize=clamp(diameter,1.,10.);
  vec3 dye=mix(pigment.rgb,vec3(.077,.092,.128),smoothstep(.07,.87,free));
  float density=mix(.9,.26,free)*(.51+.49*m.x);
  float bristle=abs(pigment.a);
  density*=mix(.58*(1.-smoothstep(.38,1.08,bristle))+.041,1.,free);
  density*=1.-.84*drift;
  ink=vec4(dye,density*min(1.,diameter*diameter));
}`

export const grain = `#version 300 es
precision highp float;
in vec4 ink;
out vec4 color;
void main(){
  float r=length(gl_PointCoord-.5);
  color=vec4(ink.rgb,ink.a*(1.-smoothstep(.19,.5,r)));
}`
