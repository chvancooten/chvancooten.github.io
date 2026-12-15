import {washi} from './washi.js'
import {pen,inscription} from './quill.js'
import {brushMap} from './brush.js'
import {printBird} from './forms.js'
import {paper,flight,grain} from './ink.js'

const canvas=document.querySelector('canvas')
const gl=canvas.getContext('webgl2',{alpha:false,antialias:false})
function showStill(){
  const image=new Image()
  image.alt='A kingfisher diving in washes of turquoise and orange ink'
  image.src='kingfisher.png'
  document.body.replaceChildren(image)
}
if(!gl) showStill()
else {
  canvas.addEventListener('webglcontextlost',showStill,{once:true})
  start().catch(showStill)
}

async function start(){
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
  gl.useProgram(canvasProgram)
  washi(gl)
  gl.uniform1i(gl.getUniformLocation(canvasProgram,'fibres'),2)
  const simulation=program(flight,grain,['nextPosition','nextVelocity'])
  const uniform=name=>gl.getUniformLocation(simulation,name)
  const passes=[canvasProgram,simulation].map(program=>({
    program, view:gl.getUniformLocation(program,'view'),
    clock:gl.getUniformLocation(program,'clock'),
    touch:gl.getUniformLocation(program,'touch'),
    trail:gl.getUniformLocation(program,'trail[0]'),
    source:gl.getUniformLocation(program,'source'),
    offset:gl.getUniformLocation(program,'offset')
  }))
  for(const {program} of passes){
    gl.useProgram(program)
    gl.uniform1i(gl.getUniformLocation(program,'schedule'),1)
  }
  const label=uniform('label')
  const species=uniform('species')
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

  const art=[
    ['swallow','Barn swallow',1.22,.42],
    ['kingfisher','Common kingfisher',.41,-.04],
    ['lapwing','Northern lapwing',.34,.5]
  ]
  const latin=['Hirundo rustica','Alcedo atthis','Vanellus vanellus']
  const notes=latin.map(inscription)
  const write=pen()
  const still=20, duration=30
  let scale,baseline,offset,previous
  let id=Math.floor(Math.random()*3), front=0, worldX,worldY,density
  let time=Math.random()*100,cycle=reduced.matches?still:.27
  let paused=reduced.matches,last,dirty=true
  let x=0,y=0,strength=0,pressure=0,turn=0,angle=0
  const trail=new Float32Array(24)
  let requested=false
  const studies=[]
  async function load(i){
    const image=new Image()
    image.src=new URL(art[i][0]+'.png',import.meta.url)
    await image.decode()
    const texture=gl.createTexture()
    gl.bindTexture(gl.TEXTURE_2D,texture)
    gl.texImage2D(gl.TEXTURE_2D,0,gl.RGB,gl.RGB,gl.UNSIGNED_BYTE,image)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE)
    gl.generateMipmap(gl.TEXTURE_2D)
    gl.bindTexture(gl.TEXTURE_2D,studies[id]?.texture??null)
    // Spread sampling work across frames while the current painting plays.
    const brush=brushMap(i)
    let result=brush.next()
    while(!result.done){
      if(i!==id && !paused) await new Promise(requestAnimationFrame)
      result=brush.next()
    }
    const schedule=gl.createTexture()
    gl.activeTexture(gl.TEXTURE1)
    gl.bindTexture(gl.TEXTURE_2D,schedule)
    const {size,map}=result.value
    gl.texImage2D(gl.TEXTURE_2D,0,gl.R8,size,size,0,gl.RED,gl.UNSIGNED_BYTE,map)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE)
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE)
    gl.bindTexture(gl.TEXTURE_2D,studies[id]?.schedule??null)
    gl.activeTexture(gl.TEXTURE0)
    const sampler=printBird(image,count,notes[i],result.value)
    let step=sampler.next()
    while(!step.done){
      if(i!==id && !paused) await new Promise(requestAnimationFrame)
      step=sampler.next()
    }
    studies[i]={texture,schedule,data:step.value}
    if(requested && paused && i!==id){
      requested=false
      changeBird()
      dirty=true
    }
  }
  function changeBird(){
    const available=art.map((_,i)=>i).filter(i=>i!==id && studies[i])
    previous=id
    if(available.length) id=available[Math.floor(Math.random()*available.length)]
    const {texture,schedule,data}=studies[id]
    canvas.setAttribute('aria-label','Heard today: '+latin[id]+'. Move through the ink, tap to release, or press Space to pause.')
    gl.activeTexture(gl.TEXTURE1)
    gl.bindTexture(gl.TEXTURE_2D,schedule)
    gl.activeTexture(gl.TEXTURE0)
    document.title=art[id][1]+' — Drift'
    gl.bindTexture(gl.TEXTURE_2D,texture)
    gl.bindBuffer(gl.ARRAY_BUFFER,stock)
    gl.bufferData(gl.ARRAY_BUFFER,data,gl.STATIC_DRAW)
    gl.bindBuffer(gl.ARRAY_BUFFER,null)
  }
  function resize(){
    const rect=canvas.getBoundingClientRect()
    const ratio=Math.min(devicePixelRatio,2,2400/Math.max(rect.width,rect.height))
    canvas.width=Math.round(rect.width*ratio)
    canvas.height=Math.round(rect.height*ratio)
    gl.viewport(0,0,canvas.width,canvas.height)
    const unit=Math.min(canvas.width/7.62,canvas.height/8.95)
    worldX=canvas.width/(2*unit)
    worldY=canvas.height/(2*unit)
    offset=Math.min(.207,.93/worldY)
    scale=Math.min(rect.width/320,rect.height/660,1.72)
    baseline=rect.height*.5+unit/ratio*2.88
    density=(unit/129)*Math.sqrt(121000/count)
    gl.useProgram(canvasProgram)
    gl.uniform2f(gl.getUniformLocation(canvasProgram,'size'),canvas.width,canvas.height)
    gl.uniform2f(gl.getUniformLocation(canvasProgram,'sun'),.5+2.8/worldX/2,.5+1.63/worldY/2+offset/2)
    dirty=true
  }
  function frame(now){
    requestAnimationFrame(frame)
    const elapsed=last==null?0:Math.min((now-last)/1000,.065)
    last=now
    if(paused&&!dirty) return
    const dt=paused?0:elapsed
    time+=dt
    cycle+=dt
    if(cycle>=duration){
      cycle-=duration
      changeBird()
    }
    const a=1-Math.exp(-dt*5)
    angle+=(turn-angle)*a
    strength+=(pressure-strength)*a
    pressure*=Math.exp(-dt*3)
    for(let i=2;i<trail.length;i+=3) trail[i]*=Math.exp(-dt*1.79)
    for(const pass of passes){
      gl.useProgram(pass.program)
      gl.uniform1f(pass.offset,offset)
      gl.uniform2f(pass.view,1/worldX,1/worldY)
      gl.uniform4f(pass.clock,time,cycle,dt,density)
      gl.uniform4f(pass.touch,x,y,strength,angle)
      gl.uniform3fv(pass.trail,trail)
      gl.uniform2f(pass.source,art[id][2],art[id][3])
      if(pass.program===canvasProgram){
        gl.disable(gl.BLEND)
        gl.drawArrays(gl.TRIANGLES,0,3)
      }
    }
    gl.uniform2f(label,scale*2*worldX/canvas.clientWidth,(1-2*baseline/canvas.clientHeight-offset)*worldY)
    gl.uniform1f(species,cycle<9?previous:id)
    gl.enable(gl.BLEND)
    gl.bindVertexArray(inputs[front])
    gl.bindBufferBase(gl.TRANSFORM_FEEDBACK_BUFFER,0,buffers[1-front])
    gl.beginTransformFeedback(gl.POINTS)
    gl.drawArrays(gl.POINTS,0,count)
    gl.endTransformFeedback()
    gl.bindBufferBase(gl.TRANSFORM_FEEDBACK_BUFFER,0,null)
    gl.bindVertexArray(null)
    write(notes[id],cycle,scale,baseline)
    front=1-front
    dirty=false
  }

  await load(id)
  let down
  function disturb(e){
    x=(2*e.clientX/canvas.clientWidth-1)*worldX
    y=(1-offset-2*e.clientY/canvas.clientHeight)*worldY
    turn=x/worldX*.39
    if(Math.hypot(trail[0]-x,trail[1]-y)>.16) trail.copyWithin(3,0,21)
    trail.set([x,y,1])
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
      if(paused){
        down=null
        if(!studies.some((s,i)=>s && i!==id)){
          requested=true
          return
        }
        cycle=still
        changeBird()
        dirty=true
      }
      else if(cycle>17.92 && cycle<23.55) cycle=23.55
    }
    down=null
  }
  canvas.onpointerleave=()=>turn=0
  canvas.onpointercancel=()=>down=null
  addEventListener('keydown',e=>{
    if(e.code==='Space'&&!e.repeat){
      e.preventDefault()
      requested=false
      paused=!paused
    }
  })
  reduced.onchange=()=>{
    paused=reduced.matches
    if(paused){cycle=still;dirty=true}
  }
  addEventListener('resize',resize)
  changeBird()
  resize()
  for(let i=0;i<art.length;i++) if(i!==id) load(i)
  requestAnimationFrame(frame)
}
