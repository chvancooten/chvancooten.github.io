// The air and paper share the same wetting front. Pigment arrives in
// three dimensions, pools along the rim, then soaks into the fibres.
const capillary = `
uniform vec2 view;
uniform vec4 clock;
uniform vec4 touch;
uniform vec2 source;
uniform float offset;
uniform sampler2D schedule;
uniform vec3 trail[8];
float fibre(vec2 p) {
  vec3 q=fract(p.xyx*vec3(.1031,.1030,.0973));
  q+=dot(q,q.yzx+33.33);
  return fract((q.x+q.y)*q.z);
}
float field(vec2 p){
  vec2 i=floor(p), f=fract(p);
  f=f*f*(3.-2.*f);
  return mix(mix(fibre(i),fibre(i+vec2(1,0)),f.x),
             mix(fibre(i+vec2(0,1)),fibre(i+1.),f.x),f.y);
}
float arrival(vec2 p,float dark){
  float radius=distance(p,source);
  float tooth=field(p*2.35)+.5*field(p*7.7)+.21*field(p*21.);
  return clamp(.21*radius+.39*(tooth-.85)+.136*(.5-dark),0.,1.);
}
float stroke(vec2 p,float dark){
  vec2 uneven=vec2(field(p*4.3),field(p.yx*6.2))-.5;
  float t=textureLod(schedule,(p+.146*uneven)*vec2(1.,-1.)/5.45+.5,0.).r*255./31.;
  float tooth=field(p*5.)+.52*field(p*22.)+.21*field(p*57.);
  return t+.34*(tooth-.85)+.17*(.4-dark);
}
float lift(vec2 p){
  if(touch.z<.002) return 0.;
  float raised=0.;
  for(int i=0;i<8;i++){
    vec2 d=p-trail[i].xy;
    raised=max(raised,trail[i].z*max(0.,1.-dot(d,d)*1.46));
  }
  return raised*raised;
}
`

export const paper = `#version 300 es
precision highp float;
uniform vec2 size;
uniform vec2 sun;
uniform sampler2D washMap;
uniform sampler2D fibres;
out vec4 color;
${capillary}
void main(){
  vec2 p=gl_FragCoord.xy;
  vec2 uv=p/size;
  float grain=fibre(p)-.5;
  float wash=.014*sin(uv.y*8.+uv.x*4.)-.064*length(uv-.5);
  float r=length((uv-sun)*size)/min(size.x,size.y);
  vec2 sheet=p/max(768.,min(size.x,size.y)*.65);
  float thread=texture(fibres,sheet).r-.5;
  float pulp=texture(fibres,sheet.yx*.57).r-.5;
  float cloudy=.025*(field(sheet*5.2)-.5)+.013*(field(sheet*26.)-.5);
  vec3 paper=vec3(.982,.944,.865)+wash+cloudy+thread*.54+pulp*.28;
  float disc=1.-smoothstep(.037,.039,r+.0008*grain);
  vec3 vermilion=mix(vec3(.87,.194,.081),vec3(.99,.33,.13),.44+grain*.36+(uv.y-sun.y)*6.);
  vec3 page=mix(paper,vermilion,disc);
  vec2 world=(uv*2.-1.-vec2(0.,offset))/view;
  vec2 st=world*vec2(1.,-1.)/5.45+.5;
  float cycle=clock.y;
  if(max(abs(st.x-.5),abs(st.y-.5))<.5 && cycle>.65 && cycle<27.5){
    vec3 paint=textureLod(washMap,st,0.).rgb;
    float dark=1.-dot(paint,vec3(.33333));
    float wet=cycle<12. ? (cycle-stroke(world,dark))*.84 :
              (26.35-cycle)*.56-arrival(world,dark);
    wet-=.12*(field(world*83.)-.5)+grain*.045;
    float brush=lift(world);
    float edge=field(world*15.)*.42+field(world*49.)*.24;
    float loosen=smoothstep(.03,.61,brush*(.6+edge));
    float emerge=smoothstep(-.17,.23,wet);
    float rim=exp(-abs(wet)*19.);
    float spread=1.-smoothstep(.0,.54,wet);
    vec3 pool=textureLod(washMap,st,3.8).rgb;
    vec3 pigment=mix(paint,pool,.68*spread);
    pigment=clamp(pigment+.012,0.,1.);
    // A brush leaves a wet, darker meniscus before the colour returns.
    float amount=emerge*(1.-loosen);
    pigment*=1.-.34*sin(loosen*3.14159)*(1.-pool);
    page*=mix(vec3(1.),pigment,amount);
    page*=1.-rim*(1.-pool)*.34;
  }
  color=vec4(page+.039*grain+.013*(fibre(floor(p*.45))-.5),1.);
}`

export const flight = `#version 300 es
precision highp float;
layout(location=0) in vec4 anatomy;
layout(location=1) in vec4 pigment;
layout(location=2) in vec3 position;
layout(location=3) in vec3 velocity;

${capillary}
uniform float count;
uniform vec2 label;
uniform float species;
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
vec3 wind(vec3 n,float time,float index) {
  float a=6.28318*index/count+.007*(n.x-.5);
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

// Each knot of ink in the airborne ribbon is a little bird made of
// the same grains that land on the paper. Keep wingbeats in phase
// within a knot, but let neighbouring birds wheel independently.
vec3 flock(float id,vec3 n,float time,float air){
  float group=floor(id/288.);
  if(mod(group,4.)>0.) return wind(n,time,id);
  vec3 q=hash(group+47.);
  vec3 p=wind(q,time,group*288.);
  p+=vec3(.39,.65,.78)*(q-.5);
  float span=.08+.15*pow(q.x,3.);
  float beat=sin(time*(3.7+q.z*1.6)+group);
  float u=n.x*2.-1.;
  float sweep=species<.5?.92:species<1.5?.44:.28;
  vec3 wing=vec3(-sweep*u*u,abs(u)*beat*.85+.28*sin(abs(u)*3.14),u);
  wing.x+=n.y*(species<.5?.14:.24)*(1.-u*u);
  if(n.z<.24){
    wing=vec3(u*.48,.035*n.y,.08*n.y);
    if(u<-.44 && species<.5) wing.z+=sign(n.y-.5)*.24*(-u-.44);
  }
  wing.yz=turn(.77+.47*sin(group+time))*wing.yz;
  wing.xy=turn(.51*sin(time*.78+group))*wing.xy;
  return p+span*wing+(.48*(1.-air)+.003)*(n-.5);
}

void main(){
  float time=clock.x, cycle=clock.y, dt=clock.z;
  float id=float(gl_VertexID);
  vec3 n=hash(id+1.), m=hash(id+736.31);
  vec3 b=anatomy.xyz;
  bool writing=anatomy.w<0.;
  if(writing) b.xy=b.xy*vec2(label.x,-label.x)+vec2(0.,label.y);
  float delay=writing?1.:arrival(b.xy,anatomy.w);
  float deposit=writing?1.32:stroke(b.xy,anatomy.w);
  float gather=smoothstep(deposit-1.83-.25*n.y,deposit+.14,cycle);
  float depart=writing?23.48+.65*pigment.w:24.27+(1.-delay)*1.79;
  float release=smoothstep(depart,depart+2.86,cycle);
  float air=1.-gather*(1.-release);
  vec3 flow=flock(id,n,time,air);
  float drift=writing?0.:pow(m.y,38.);
  float brush=writing?0.:lift(b.xy);
  // A few motes lift off each wing even while the ink is still.
  float gust=pow(max(0.,sin(time*1.72-dot(b.xy,vec2(.66,.96)))),3.);
  float spray=writing?0.:pow(n.z,12.)*gust*smoothstep(.3,1.,delay);
  float free=max(air,drift*.86);
  b.z*=free;
  b.xz=turn(touch.w*free)*b.xz;
  flow.xz=turn(touch.w)*flow.xz;
  vec3 aim=mix(b,flow,free);
  // Incoming streams curl towards the active brush tip. The loose
  // grains touch down just before the darker pool wets the fibres.
  if(cycle<12.){
    float curl=free*(1.-free);
    aim.xy+=curl*vec2(-1.6+.7*sin(id/count*24.),1.8*cos(time+b.x));
    aim.z+=curl*4.;
  }
  float phase=2.*time+n.z*6.28;
  float curl=cycle<12.?0.:free*(1.-free);
  aim.yz=turn(curl*(3.+2.*sin(id/count*24.+time)))*aim.yz;
  aim.xy+=curl*vec2(sin(aim.y*1.6+time),cos(aim.x*2.1+time))*.94;
  aim+=vec3(cos(phase),sin(phase),sin(phase*1.6))*(.003+.043*drift*(1.-air)+.001*free);
  aim.x-=drift*.79*(1.-air);
  float up=(1.-air)*(spray+brush*(.38+.62*m.y));
  float theta=4.*up+time*1.7+6.283*n.y;
  aim+=up*vec3(.39*cos(theta)-.14,.42*sin(theta)+.19,1.+n.x*1.85);

  // Analytic critically damped spring, preserving the momentum of each
  // grain as the attractor passes from the air to the wing and back.
  float stiffness=mix(21.*(.84+.31*m.z),6.2,free);
  vec3 delta=position-aim;
  vec3 impulse=velocity+delta*stiffness;
  float decay=exp(-stiffness*dt);
  nextPosition=aim+(delta+impulse*dt)*decay;
  nextVelocity=(velocity-impulse*stiffness*dt)*decay;
  if(dt==0.) {nextPosition=aim; nextVelocity=vec3(0.);}
  vec2 radial=nextPosition.xy-touch.xy;
  float force=touch.z*exp(-dot(radial,radial)*3.9);
  nextVelocity.xy+=force*dt*vec2(radial.x-radial.y,radial.y+radial.x)*520.;

  float depth=max(.45,1.+.13*nextPosition.z);
  gl_Position=vec4(nextPosition.xy*view*depth+vec2(0.,offset),nextPosition.z*.08,1.);
  float blot=pow(m.z,17.);
  float focus=1.+.32*max(0.,nextPosition.z-.75);
  float diameter=(.85+.69*n.z+blot*2.6)*clock.w*depth*focus;
  gl_PointSize=clamp(diameter,1.,10.);
  vec3 dye=mix(pigment.rgb,vec3(.077,.092,.128),smoothstep(.22,.96,free));
  float airborne=smoothstep(.0,.085,free);
  float sheen=min(1.,brush*2.+spray*1.4);
  float density=mix(.53,.32,free)*(.48+.52*m.x);
  if(cycle<12.){
    // Leave the unspent ink in the flock, not over the dry strokes.
    density*=1.-.56*smoothstep(.15,.95,free)*smoothstep(1.,6.,cycle);
    density*=1.-.31*sin(free*3.14159);
    float landing=cycle-deposit;
    density*=1.+.65*exp(-landing*landing*12.);
  }
  density*=max(.052+.948*airborne,sheen);
  density*=(1.-.73*drift)/focus;
  if(writing){
    density*=cycle<12.?1.-gather:smoothstep(depart,depart+.72,cycle);
  }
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
