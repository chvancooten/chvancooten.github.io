const {PI,sin,cos,floor}=Math
let seed
function random(){
  seed=(Math.imul(seed,1664525)+1013904223)>>>0
  return seed/4294967296
}

export function paint(ctx,w,h,mode,id,tall){
  seed=578
  ctx.clearRect(0,0,w,h)
  if(mode==='B') return
  function dot(x,y,r,color) {
    ctx.fillStyle=color
    ctx.beginPath()
    ctx.arc(x,y,r,0,PI*2)
    ctx.fill()
  }
  function gradient(g,...colors){
    colors.forEach((c,i)=>g.addColorStop(i/(colors.length-1),c))
    ctx.fillStyle=g
    ctx.fillRect(0,0,w,h)
  }
  if(mode==='C'){
    gradient(ctx.createRadialGradient(w*.5,h*.47,0,w*.5,h*.48,w*.72),'#12336b','#091531','#040815')
    for(let i=0;i<1800;i++) dot(w*random(),h*random(),random()**3*1.1,'#a4deff96')
    return
  }
  const sea=h*(tall?.805:.738), xSun=w*(tall?.62:.677), r=tall?Math.min(w*.375,h*.206):Math.min(w*.236,h*.335)
  gradient(ctx.createLinearGradient(0,0,0,sea),...[
    ['#93b7c3','#f4e3cd','#ffb881'],
    ['#89b8ca','#e0e8d8','#ffdc9e'],
    ['#b2a5c8','#f4ced0','#ff936c']
  ][id])
  gradient(ctx.createRadialGradient(xSun,sea*.62,r*.7,xSun,sea*.62,r*2.35),'#ffdf9f9e','#ffeac000')
  dot(xSun,tall?h*.353:sea*.645,r,'#fff6d2')
  for(let i=0;i<88;i++){
    const x=random()*w,y=sea*(.18+random()*.82)
    ctx.fillStyle='#fffbec27'
    ctx.beginPath()
    ctx.ellipse(x,y,random()*w*.18,random()*h*.004,-.027,0,PI*2)
    ctx.fill()
  }
  // Successive banks, with pollarded willow silhouettes.
  for(let layer=0;layer<4;layer++){
    const color=['#bd8b7570','#94787a89','#646276ba','#33495bec'][layer]
    ctx.save()
    ctx.globalAlpha=.74
    ctx.fillStyle=color.slice(0,7)
    for(let x=0;x<w+3;x+=2){
      const edge=Math.min(1,Math.abs(x/w-.64)*2)
      const height=(.33+.38*edge)*h*(tall?.72:1)*(.119-.032*layer+.023*sin(9*x/w+layer*2)+.012*sin(x*.047+layer))
      const y=sea-Math.max(1,height)-random()*3
      ctx.fillRect(x,Math.floor(y),2,Math.ceil(sea-y)+2)
      if(random()<.055 && x/w<.56 + .5*(x/w>.78)){
        const size=(.004+random()**3*.023)*h
        ctx.fillRect(x,y-size*.8,1+size*.095,size)
        for(let j=0;j<20;j++) dot(x+size*(random()-.5),y-size*(.55+random()*.7),size*(.09+random()*.24),ctx.fillStyle)
      }
    }
    ctx.restore()
  }
  const g=ctx.createLinearGradient(0,sea,0,h)
  g.addColorStop(0,'#e29f80')
  g.addColorStop(.24,'#927b81')
  g.addColorStop(1,'#152c40')
  ctx.fillStyle=g
  ctx.fillRect(0,sea,w,h-sea)
  for(let i=0;i<3900;i++){
    const x=w*random(),d=random(),y=sea+(h-sea)*d
    const glow=Math.exp(-((x-xSun)**2)/(.32*r*r))
    ctx.fillStyle=random()<glow?'#ffde9a':'#173249'
    ctx.globalAlpha=random()*.48*(1-d*.8)
    ctx.fillRect(x,y,random()*(9+d*49),.5+random()*d*3)
  }
  ctx.globalAlpha=1
  // Curving blades and bulrushes frame the water.
  for(let l=0;l<3;l++) for(let i=0;i<280;i++){
    const right=i%2, u=random()**2
    const x=w*(right?1-u*.33:u*.42)
    const base=h*(.875+l*.079+u*.16)
    const length=h*(.08+random()*(tall?.24:.34))*(1-u)*(right?1:.64)
    const dx=(random()-.54)*length*.64
    ctx.fillStyle=ctx.strokeStyle=['#293c4b96','#182e3ed6','#0e2331'][l]
    ctx.beginPath()
    ctx.moveTo(x,base)
    ctx.quadraticCurveTo(x+dx*.17,base-length*.7,x+dx,base-length)
    ctx.quadraticCurveTo(x+dx*.19+2+l,base-length*.7,x+4+l*2,base)
    ctx.fill()
    if(i%13===0){
      ctx.beginPath()
      ctx.moveTo(x+dx*.94,base-length*.977)
      ctx.lineTo(x+dx*1.22,base-length*1.095)
      ctx.lineWidth=3+l*2
      ctx.lineCap='round'
      ctx.stroke()
      ctx.beginPath()
      ctx.moveTo(x+dx,base-length)
      ctx.quadraticCurveTo(x+dx*.17,base-length*.7,x,base)
      ctx.lineWidth=1.5
      ctx.stroke()
    }
  }
  gradient(ctx.createLinearGradient(0,h*.79,0,h),'#0a1e2f00','#07192ae6')
  // Fine film grain at display resolution.
  const pixels=ctx.getImageData(0,0,ctx.canvas.width,ctx.canvas.height)
  for(let i=0;i<pixels.data.length;i+=4){
    const v=(random()-.5)*12
    for(let j=0;j<3;j++) pixels.data[i+j]+=v
  }
  ctx.putImageData(pixels,0,0)
}

export function flock(ctx,w,h,t,night,mx,my,burst){
  ctx.clearRect(0,0,w,h)
  seed=300
  const n=night?1500:19
  for(let i=0;i<n;i++){
    const a=2*PI*i/n+t*.26
    const radius=.27+random()*.21
    const depth=cos(a)*.5+.5
    let x,y,size,tilt
    if(night){
      x=w*(.5+radius*sin(a)+mx*depth*.44)
      y=h*(.41+.162*sin(a*2+t*.42)+.12*cos(a)+my*depth*.49)+(random()-.5)*h*(.05+.19*depth)
      x+=(random()-.5)*w*(.04+burst*.51)
      y+=(random()-.5)*h*burst*.54
      size=(.65+depth**4*5)*(.5+random())
      tilt=Math.atan2(h*.39*cos(2*a+t*.42),w*radius*cos(a))
      ctx.fillStyle=i%13?'#89defbbb':'#ffc99b'
    }else{
      x=w*((1.5+random()*.21-t*.012)%1)
      y=h*(.18+.081*random()+.033*sin(i*.8+t*.43))
      size=2+random()*6
      tilt=sin(i*3+t)*.36
      ctx.fillStyle='#26354494'
    }
    const f=size*(.28+sin(t*3+i*1.17)*.55)
    ctx.save()
    ctx.translate(x,y)
    ctx.rotate(tilt)
    ctx.beginPath()
    ctx.moveTo(-size,-f)
    ctx.lineTo(-.39*size,-.67*f)
    ctx.lineTo(0,0)
    ctx.lineTo(.54*size,-.73*f)
    ctx.lineTo(size,-f)
    ctx.lineTo(0,size*.38)
    ctx.fill()
    ctx.restore()
  }
  if(!night) for(let i=0;i<58;i++){
    ctx.fillStyle='#fff9ccaa'
    ctx.fillRect(w*((random()+t*.025)%1),h*(.56+.31*random()+.029*sin(t+i)),random()*3+1,1.8)
  }
}
