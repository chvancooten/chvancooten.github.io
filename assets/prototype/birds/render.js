import {sculpt} from './sculpt.js'

// Sample each triangle in proportion to its area, so fine detail like
// the iris doesn't outshine an entire wing when rendered as starlight.
function stardust(mesh){
  const points=[]
  for(let i=0;i<mesh.length;i+=30){
    const a=mesh.subarray(i,i+10)
    const b=a.map((v,k)=>mesh[i+10+k]-v)
    const c=a.map((v,k)=>mesh[i+20+k]-v)
    const area=Math.hypot(b[1]*c[2]-b[2]*c[1],b[2]*c[0]-b[0]*c[2],b[0]*c[1]-b[1]*c[0])/2
    for(let n=Math.floor(area*680+Math.random());n>0;n--){
      const u=Math.sqrt(Math.random()),v=Math.random()
      for(let k=0;k<10;k++) points.push(a[k]+u*(b[k]*v+c[k]*(1-v)))
    }
  }
  return new Float32Array(points)
}

export function renderer(canvas) {
  const gl=canvas.getContext('webgl2',{alpha:true,antialias:true})
  const program=gl.createProgram()
  function shader(type,source){
    const sh=gl.createShader(type)
    gl.shaderSource(sh,'#version 300 es\n'+source)
    gl.compileShader(sh)
    if(!gl.getShaderParameter(sh,gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(sh))
    gl.attachShader(program,sh)
  }
  shader(gl.VERTEX_SHADER,`
    layout(location=0) in vec3 position;
    layout(location=1) in vec3 normal;
    layout(location=2) in vec3 paint;
    layout(location=3) in float wing;
    uniform vec4 frame, angles, effect;
    out vec3 tint;
    mat2 turn(float a){return mat2(cos(a),sin(a),-sin(a),cos(a));}
    vec3 rotate(vec3 p){
      p.yz=turn(-wing*angles.x)*p.yz;
      p.xz=turn(-angles.y)*p.xz;
      p.yz=turn(angles.z)*p.yz;
      p.xy=turn(angles.w)*p.xy;
      return p;
    }
    void main(){
      // Let the outer flight feathers lag the shoulder on each stroke.
      vec3 local=position;
      float bend=effect.y*smoothstep(.72,2.7,abs(local.z));
      local.yz=turn(wing*bend)*local.yz;
      vec3 p=rotate(local);
      vec3 n=rotate(normal);
      if(n.z<0.) n=-n;
      float sun=max(0.,dot(n,normalize(vec3(-.6,.8,.42))));
      tint=paint*(vec3(.69,.75,.84)+vec3(.50,.45,.32)*sun);
      tint+=vec3(.12,.10,.08)*pow(1.-abs(n.z),4.);
      float seed=float(gl_VertexID);
      float noise=fract(sin(seed*34.74)*4558.);
      if(effect.x>0.){
        float h=angles.x+noise*6.28;
        p+=vec3(sin(h),cos(h),sin(h*2.))*(.012+noise*.021);
        tint=mix(vec3(.09,.34,.76),vec3(.59,1.,1.),noise);
        if(wing!=0.) tint*=.34+.48*smoothstep(.5,2.3,abs(position.z));
        else tint*=1.6;
        if(paint.r>paint.g*1.1) tint=vec3(1.,.51,.22);
        gl_PointSize=effect.z*(.5+noise*1.45);
      }
      float disperse=effect.w;
      if(disperse>0.){
        p.xy=turn(disperse*noise*1.8)*p.xy;
        p+=disperse*vec3(sin(seed*2.31),cos(seed*1.41),cos(seed*.76))*noise;
      }
      gl_Position=vec4(frame.xy+frame.zw*p.xy*(1.+p.z*.044),-p.z*.12,1.);
    }`)
  shader(gl.FRAGMENT_SHADER,`
    precision highp float;
    in vec3 tint;
    uniform vec4 effect;
    out vec4 color;
    void main(){
      if(effect.x>0.){
        float k=max(0.,1.-length(gl_PointCoord-.5)*2.);
        color=vec4(tint*k*.39,k);
      }else color=vec4(tint,1.);
    }`)
  gl.linkProgram(program)
  gl.useProgram(program)
  const birds=[0,1,2].map(id=>{
    const mesh=sculpt(id), vao=gl.createVertexArray()
    gl.bindVertexArray(vao)
    gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer())
    const dots=stardust(mesh)
    gl.bufferData(gl.ARRAY_BUFFER,mesh.byteLength+dots.byteLength,gl.STATIC_DRAW)
    gl.bufferSubData(gl.ARRAY_BUFFER,0,mesh)
    gl.bufferSubData(gl.ARRAY_BUFFER,mesh.byteLength,dots)
    for(let i=0;i<4;i++){
      gl.enableVertexAttribArray(i)
      gl.vertexAttribPointer(i,i===3?1:3,gl.FLOAT,false,40,i*12)
    }
    return {vao,count:mesh.length/10,dots:dots.length/10}
  })
  const loc=name=>gl.getUniformLocation(program,name)
  const frame=loc('frame'),angles=loc('angles'),effect=loc('effect')
  gl.blendFunc(gl.ONE,gl.ONE)
  return (id,x,y,unit,flap,yaw,pitch,roll,night,bend,scatter)=>{
    gl.viewport(0,0,canvas.width,canvas.height)
    gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT)
    gl.uniform4f(frame,2*x-1,1-2*y,2*unit/innerWidth,2*unit/innerHeight)
    gl.uniform4f(angles,flap,yaw,pitch,roll)
    gl.uniform4f(effect,+night,bend,canvas.width/innerWidth*Math.max(1.35,Math.min(innerWidth/460,2)),scatter)
    if(night){
      gl.enable(gl.BLEND)
      gl.disable(gl.DEPTH_TEST)
    }else{
      gl.disable(gl.BLEND)
      gl.enable(gl.DEPTH_TEST)
    }
    gl.bindVertexArray(birds[id].vao)
    if(night) gl.drawArrays(gl.POINTS,birds[id].count,birds[id].dots)
    else gl.drawArrays(gl.TRIANGLES,0,birds[id].count)
  }
}
