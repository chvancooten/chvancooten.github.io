// Single-stroke lettering for these three inscriptions. Coordinates follow
// the pen, including retraced downstrokes and separate lifts for dots.
const letters = {
  H:[21,'M-4 -14 C-8 -25 8 -28 5 -19 L2 0 M-1 -8 Q8 -13 21 -12 M24 -23 Q18 -23 17 -14 L15 -3 Q14 4 22 -5'],
  A:[21,'M-6 -1 Q-2 2 3 -6 C9 -17 12 -23 15 -24 Q14 -12 16 -2 Q17 3 22 -5 M-1 -7 Q6 -10 19 -10'],
  V:[20,'M-5 -16 C-6 -24 3 -29 4 -19 L7 0 Q11 -8 19 -19 C24 -28 16 -26 16 -21'],
  a:[12,'M0 -5 C5 -13 11 -10 8 -9 C3 -12 -3 -1 2 0 Q5 1 9 -9 Q6 6 13 -5'],
  c:[10,'M0 -5 C3 -11 9 -12 7 -7 C7 -14 -3 -6 1 -1 Q4 2 11 -5'],
  d:[13,'M0 -5 C4 -12 10 -11 8 -8 C6 -12 -3 -4 2 0 Q9 1 11 -23 Q5 9 14 -5'],
  e:[10,'M0 -5 C10 -5 7 -13 2 -8 C-3 -1 3 4 11 -5'],
  h:[13,'M0 -5 C11 -18 4 -29 2 -17 L0 0 Q10 -17 9 -5 Q7 4 14 -5'],
  i:[6,'M0 -5 Q5 -14 2 -6 Q-1 5 7 -5 M4 -15 l.1 -.7'],
  l:[8,'M0 -5 C11 -23 3 -27 2 -17 Q-2 9 9 -5'],
  n:[13,'M0 -5 Q5 -16 2 0 C8 -10 12 -14 10 -4 Q9 4 14 -5'],
  o:[11,'M0 -5 C3 -13 10 -11 8 -5 C7 2 -1 2 0 -5 M6 -10 Q6 -3 12 -6'],
  r:[10,'M0 -5 C5 -10 1 -13 1 -10 Q2 -7 7 -9 C4 -2 5 3 11 -5'],
  s:[10,'M0 -5 L5 -10 C2 -7 9 -2 5 0 Q2 1 0 -2 Q4 2 11 -5'],
  t:[8,'M0 -5 Q3 -11 4 -17 Q-3 10 9 -5 M-2 -10 L9 -12'],
  u:[13,'M0 -5 Q4 -14 2 -6 Q-1 7 9 -7 L10 -10 Q7 6 14 -5'],
  v:[11,'M0 -5 Q2 -12 2 -7 L3 0 Q9 -4 8 -10 Q8 -4 12 -5'],
  y:[13,'M0 -5 Q4 -15 2 -5 Q0 6 10 -8 C8 20 -4 15 1 9 Q4 6 13 -2'],
  ':':[9,'M5 -8 l.1 -.6 M5 -1 l.1 -.6']
}
const tau=2*Math.PI
const clamp=x=>Math.max(0,Math.min(1,x))
const ease=x=>clamp(x)**2*(3-2*clamp(x))

// Sample by arc length. The quill slows at loops and lifts between strokes.
export function inscription(name){
  const paths=[]
  const probe=document.createElementNS('http://www.w3.org/2000/svg','path')
  const jitter=()=>Math.random()-.5
  const lines=[
    {text:'Heard today:',start:0,baseline:0,size:.86,slope:-.064+.052*jitter()},
    {text:name,start:44+jitter()*20,baseline:39+jitter()*4,size:1.16,slope:-.026+.054*jitter()}
  ]
  let elapsed=0, prev, width=0
  for(const [row,line] of lines.entries()){
    let left=0
    const phase=Math.random()*tau
    for(const [index,ch] of [...line.text].entries()){
      if(ch===' '){left+=11; elapsed+=19; continue}
      const [advance,d]=letters[ch]
      const lean=.26+.12*jitter()
      const height=1+.095*jitter()
      const wander=.88*jitter()
      const pressure=.96+.23*jitter()
      for(const [part,segment] of d.split(' M').entries()){
        probe.setAttribute('d',segment.startsWith('M')?segment:'M'+segment)
        const length=probe.getTotalLength(), steps=Math.ceil(length/.43)
        for(let j=0;j<=steps;j++){
          const p=probe.getPointAtLength(j*length/steps)
          const u=left+p.x-lean*p.y
          const x=line.start+line.size*u
          const wave=1.77*Math.sin(phase+u*.056)+.82*Math.sin(.141*u+phase)
          const y=line.baseline+line.size*(p.y*height+wave+wander+u*line.slope)
          const dy=prev?y-prev.y:0
          const lift=j===0 && (!prev || Math.hypot(x-prev.x,dy)>2.7)
          const weight=length<2?2.36:.73+1.62*clamp(.17+dy*1.89)+.16*Math.sin(x*.59)
          const nib=line.size*pressure*weight
          elapsed+=lift?(row && !index && !part?95:8):.37+.26*clamp(dy*2)
          const speck=Math.random()<.033 ? [jitter()*6,jitter()*5,.22+Math.random()*.48] : null
          paths.push(prev={x,y,width:nib,lift,at:elapsed,speck,bleed:Math.random()})
        }
      }
      left+=advance+jitter()*.8
    }
    width=Math.max(width,line.start+left*line.size)
  }
  for(const p of paths) p.at=8.65+8.65*p.at/elapsed
  return {paths,width}
}

function feather(ctx,time){
  ctx.save()
  ctx.rotate(.67+Math.sin(time*3)*.035)
  // Warm split nib, bare shaft and two irregular vanes.
  ctx.fillStyle='#594534'
  ctx.beginPath()
  ctx.moveTo(0,0)
  ctx.lineTo(-1.25,-8)
  ctx.lineTo(1,-8)
  ctx.fill()
  ctx.lineWidth=.9
  ctx.strokeStyle='#89765c'
  ctx.beginPath()
  ctx.moveTo(0,-5)
  ctx.quadraticCurveTo(-3,-53,8,-99)
  ctx.stroke()
  for(const side of [-1,1]){
    for(let i=0;i<196;i++){
      const u=i/196, y=-22-u*76, x=8*u*u-1
      const split=i===56||i===124||i===159
      const span=(side<0?8:11)*Math.sin(Math.PI*u)**.77*(.86+.13*Math.sin(i*53))
      if(split) continue
      ctx.strokeStyle=side<0?'#344152ad':'#20212abe'
      ctx.lineWidth=.38+.25*Math.sin(i*7)**2
      ctx.beginPath()
      ctx.moveTo(x,y)
      ctx.quadraticCurveTo(x+side*span*.84,y-span*.6,x+side*span+u*3,y-1.42*span)
      ctx.stroke()
    }
  }
  ctx.restore()
}

export function pen(){
  const page=document.createElement('canvas')
  page.style.cssText='position:fixed;inset:0;pointer-events:none'
  page.setAttribute('aria-hidden','true')
  document.body.append(page)
  const ctx=page.getContext('2d')
  let last=-1,previous
  return (note,cycle,scale,baseline)=>{
    if(page.width!==innerWidth*2||page.height!==innerHeight*2){
      page.width=innerWidth*2
      page.height=innerHeight*2
      last=-1
    }
    const {paths,width}=note
    const t=cycle<8.15||cycle>25?0:Math.min(cycle,17.92)
    if(t===last && previous===note && (cycle<23.55||!t)) return
    last=t
    previous=note
    ctx.clearRect(0,0,page.width,page.height)
    if(!t) return
    ctx.save()
    ctx.translate(innerWidth-scale*width,2*baseline)
    ctx.scale(2*scale,2*scale)
    ctx.lineCap='round'
    ctx.strokeStyle='#191d25'
    ctx.fillStyle='#222630'
    let tip=paths[0],lift=0
    for(let i=1;i<paths.length;i++){
      const p=paths[i], prev=paths[i-1]
      if(p.at>cycle){
        const f=ease((cycle-prev.at)/(p.at-prev.at))
        lift=p.lift?Math.sin(f*Math.PI):0
        tip={x:prev.x+(p.x-prev.x)*f,y:prev.y+(p.y-prev.y)*f}
        break
      }
      tip=p
      if(p.lift) continue
      const amount=1-ease((cycle-23.55-.61*i/paths.length-.12*p.bleed)/.71)
      const wet=ease((cycle-p.at)/.46)
      // Dark core with a ragged capillary halo and occasional spatters.
      ctx.globalAlpha=amount*.14*wet
      ctx.beginPath()
      ctx.arc(p.x,p.y,p.width*(.54+.56*p.bleed),0,tau)
      ctx.fill()
      if(p.speck){
        const [dx,dy,r]=p.speck
        ctx.globalAlpha=.57*amount*wet
        ctx.beginPath()
        ctx.arc(p.x+dx,p.y+dy,r,0,tau)
        ctx.fill()
      }
      ctx.globalAlpha=amount*(.68+.26*p.bleed)
      ctx.lineWidth=p.width*(.93+.18*p.bleed)
      ctx.beginPath()
      ctx.moveTo(prev.x,prev.y)
      ctx.lineTo(p.x,p.y)
      ctx.stroke()
    }
    const fade=ease((cycle-8.15)/.48)*ease((17.92-cycle)/.62)
    if(fade){
      ctx.globalAlpha=fade
      ctx.translate(tip.x+(1-fade)*9,tip.y-8*lift-11*(1-fade))
      feather(ctx,cycle)
    }
    ctx.restore()
  }
}
