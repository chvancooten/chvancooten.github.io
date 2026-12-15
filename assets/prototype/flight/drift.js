import {printBird} from './forms.js'
import {paper,flight,grain} from './ink.js'

const canvas=document.querySelector('canvas')
const gl=canvas.getContext('webgl2',{alpha:false,antialias:false})
if(!gl) document.querySelector('p').hidden=false
else start()

function start(){
  const reduced=matchMedia('(prefers-reduced-motion: reduce)')
  const count=innerWidth<700?68000:121000
  const elementary=`#version 300 es
    void main(){
      vec2 p=vec2(gl_VertexID==1?3.:-1.,gl_VertexID==2?3.:-1.);
      gl_Position=vec4(p,0.,1.);
    }`
  function program(vertex,fragment,outputs=[]){
    const p=gl.createProgram()
    for(const [type,source] of [[gl.VERTEX_SHADER,vertex],[gl.FRAGMENT_SHADER,fragment]]){
      const shader=gl.createShader(type)
      gl.shaderSource(shader,source)
      gl.compileShader(shader)
      if(!gl.getShaderParameter(shader,gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(shader))
      gl.attachShader(p,shader)
    }
    if(outputs.length) gl.transformFeedbackVaryings(p,outputs,gl.INTERLEAVED_ATTRIBS)
    gl.linkProgram(p)
    if(!gl.getProgramParameter(p,gl.LINK_STATUS)) throw Error(gl.getProgramInfoLog(p))
    return p
  }
  const canvasProgram=program(elementary,paper)
  const simulation=program(flight,grain,['nextPosition','nextVelocity'])
  const uniform=name=>gl.getUniformLocation(simulation,name)
  const view=uniform('view'),clock=uniform('clock'),touch=uniform('touch')
  gl.useProgram(simulation)
  gl.uniform1f(uniform('count'),count)
  const stock=gl.createBuffer()
  const buffers=[0,1].map(()=>{
    const buffer=gl.createBuffer()
    gl.bindBuffer(gl.ARRAY_BUFFER,buffer)
    gl.bufferData(gl.ARRAY_BUFFER,count*24,gl.DYNAMIC_COPY)
    return buffer
  })
  const inputs=buffers.map(buffer=>{
    const vao=gl.createVertexArray()
    gl.bindVertexArray(vao)
    for(let i=0;i<4;i++){
      const n=i<2?4:3
      gl.bindBuffer(gl.ARRAY_BUFFER,i<2?stock:buffer)
      gl.enableVertexAttribArray(i)
      gl.vertexAttribPointer(i,n,gl.FLOAT,false,n*8,n*4*(i%2))
    }
    gl.bindVertexArray(null)
    return vao
  })
  gl.bindBuffer(gl.ARRAY_BUFFER,null)
  gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA)

  // Sample the next two brush drawings in small batches between frames.
  const studies=[0,1,2].map(i=>printBird(i,count))
  function prepare(i){
    const step=studies[i].next()
    if(step.done) studies[i]=step.value
  }
  let id=-1, front=0, worldX,worldY,density
  let time=Math.random()*100,cycle=reduced.matches?6:1.55
  let paused=reduced.matches,last,dirty=true
  let x=0,y=0,strength=0,pressure=0,turn=0,angle=0
  function changeBird(){
    id=id<0?Math.floor(Math.random()*3):(id+1+Math.floor(Math.random()*2))%3
    while(!(studies[id] instanceof Float32Array)) prepare(id)
    const data=studies[id]
    const name=['Barn swallow','Common kingfisher','Northern lapwing'][id]
    document.title=name+' — Drift'
    gl.bindBuffer(gl.ARRAY_BUFFER,stock)
    gl.bufferData(gl.ARRAY_BUFFER,data,gl.STATIC_DRAW)
    gl.bindBuffer(gl.ARRAY_BUFFER,null)
    gl.useProgram(simulation)
    gl.uniform1f(uniform('seed'),Math.random()*6.28)
    gl.uniform1f(uniform('span'),[2.61,2.09,2.74][id])
  }
  function resize(){
    const rect=canvas.getBoundingClientRect()
    const ratio=Math.min(devicePixelRatio,2,2400/Math.max(rect.width,rect.height))
    canvas.width=Math.round(rect.width*ratio)
    canvas.height=Math.round(rect.height*ratio)
    gl.viewport(0,0,canvas.width,canvas.height)
    const unit=Math.min(canvas.width/7.62,canvas.height/8.2)
    worldX=canvas.width/(2*unit)
    worldY=canvas.height/(2*unit)
    density=(unit/129)*Math.sqrt(121000/count)
    gl.useProgram(canvasProgram)
    gl.uniform2f(gl.getUniformLocation(canvasProgram,'size'),canvas.width,canvas.height)
    gl.uniform2f(gl.getUniformLocation(canvasProgram,'sun'),.5+2.1/worldX/2,.5+1.95/worldY/2)
    dirty=true
  }
  function frame(now){
    requestAnimationFrame(frame)
    const elapsed=last==null?0:Math.min((now-last)/1000,.065)
    last=now
    const pending=studies.findIndex(s=>!(s instanceof Float32Array))
    if(pending>=0) prepare(pending)
    if(paused&&!dirty) return
    const dt=paused?0:elapsed
    time+=dt
    cycle+=dt
    if(cycle>=15){
      cycle-=15
      changeBird()
    }
    const a=1-Math.exp(-dt*5)
    angle+=(turn-angle)*a
    strength+=(pressure-strength)*a
    pressure*=Math.exp(-dt*3)
    gl.useProgram(canvasProgram)
    gl.disable(gl.BLEND)
    gl.drawArrays(gl.TRIANGLES,0,3)
    gl.useProgram(simulation)
    gl.enable(gl.BLEND)
    gl.uniform2f(view,1/worldX,1/worldY)
    gl.uniform4f(clock,time,cycle,dt,density)
    gl.uniform4f(touch,x,y,strength,angle)
    gl.bindVertexArray(inputs[front])
    gl.bindBufferBase(gl.TRANSFORM_FEEDBACK_BUFFER,0,buffers[1-front])
    gl.beginTransformFeedback(gl.POINTS)
    gl.drawArrays(gl.POINTS,0,count)
    gl.endTransformFeedback()
    gl.bindBufferBase(gl.TRANSFORM_FEEDBACK_BUFFER,0,null)
    gl.bindVertexArray(null)
    front=1-front
    dirty=false
  }

  let down
  function disturb(e){
    x=(2*e.clientX/canvas.clientWidth-1)*worldX
    y=(1-2*e.clientY/canvas.clientHeight)*worldY
    turn=x/worldX*.39
    pressure=1
  }
  canvas.onpointermove=disturb
  canvas.onpointerdown=e=>{
    down=e
    disturb(e)
    canvas.setPointerCapture(e.pointerId)
  }
  canvas.onpointerup=e=>{
    if(down && Math.hypot(down.clientX-e.clientX,down.clientY-e.clientY)<8){
      if(paused){changeBird(); dirty=true}
      else if(cycle>4.5 && cycle<9.2) cycle=9.2
    }
    down=null
  }
  canvas.onpointerleave=()=>turn=0
  canvas.onpointercancel=()=>down=null
  addEventListener('keydown',e=>{
    if(e.code==='Space'&&!e.repeat){
      e.preventDefault()
      paused=!paused
    }
  })
  reduced.onchange=()=>{
    paused=reduced.matches
    if(paused){cycle=6;dirty=true}
  }
  addEventListener('resize',resize)
  changeBird()
  resize()
  requestAnimationFrame(frame)
}
