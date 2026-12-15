// Calligraphic flight studies. Cubic paths in paper coordinates, with
// the two wings lifting off the paper on opposite sides of the body.
const ink=0x171b26, indigo=0x2d455e, cinnabar=0xc8421b, jade=0x246055, lake=0x007e96
const {random,sqrt,cos,sin,PI}=Math

function swallow(stroke){
  stroke(ink,.19,[-.5,.04, .42,1.22, -.82,2.2, -2.54,2.51],1)
  stroke(indigo,.061,[-.45,.31, -.32,1.27, -1.12,2.07, -2.31,2.46],1)
  stroke(ink,.052,[-.46,.32, -.48,.8, -.92,1.42, -1.55,1.75],1)
  stroke(ink,.21,[-.17,.07, .14,-.96, -.31,-1.97, -2.16,-2.61],-1)
  stroke(indigo,.085,[-.31,-.27, -.51,-1.22, -.88,-1.99, -2.08,-2.55],-1)
  stroke(ink,.025,[-.55,-.25, -.84,-1.03, -1.19,-1.51, -1.54,-1.79],-1)
  stroke(ink,.096,[-.75,-.03, -1.41,.03, -2.04,.42, -2.82,1.16])
  stroke(ink,.069,[-.71,.02, -1.28,-.35, -1.91,-.76, -2.9,-.85])
  stroke(ink,.112,[-1.42,-.01, -.54,-.05, .69,.68, 1.067,.169])
  stroke(ink,.022,[-1.02,-.02, -.38,-.29, .41,-.38, .82,-.084])
  stroke(cinnabar,.118,[.47,-.147, .69,-.154, .86,-.05, .98,.08])
  stroke(ink,.039,[.83,.14, 1.07,.15, 1.17,.145, 1.46,.08])
  return [.868,.16]
}

function kingfisher(stroke){
  stroke(lake,.22,[-.53,.1, .19,1.56, -1.38,2.14, -2.3,2.07],1)
  stroke(indigo,.062,[-.69,.2, -.69,1.34, -1.45,1.95, -2.2,2.04],1)
  stroke(ink,.052,[-.72,.35, -1.17,1.17, -1.42,1.47, -1.98,1.68],1)
  stroke(lake,.242,[.07,.04, -.03,-1.12, -1.06,-2.22, -2.34,-2.09],-1)
  stroke(indigo,.112,[-.28,-.12, -.46,-1.07, -1.61,-2.05, -2.31,-2.07],-1)
  stroke(ink,.036,[-.47,-.23, -.82,-.96, -1.55,-1.52, -2.19,-1.64],-1)
  stroke(lake,.11,[-1.72,.05, -1.47,.05, -.68,.19, -.29,.21])
  stroke(indigo,.052,[-1.76,-.28, -1.51,-.14, -1.1,-.12, -.88,.08])
  stroke(lake,.157,[-1.18,.05, -.38,.03, .59,.97, 1.012,.133])
  stroke(cinnabar,.162,[-1.12,-.05, -.14,-.52, .31,-.45, .68,-.17])
  stroke(cinnabar,.061,[.23,.036, .58,-.06, .83,-.04, .931,.078])
  stroke(ink,.054,[.18,.16, .43,.22, .66,.14, .94,.135])
  stroke(ink,.062,[.85,.137, 1.21,.134, 1.67,.054, 2.45,-.03])
  return [.779,.171]
}

function lapwing(stroke){
  stroke(ink,.18,[-.25,.04, .92,1.97, -.18,2.89, -1.61,2.74],1)
  stroke(jade,.13,[-.5,.13, .33,1.49, -.41,2.81, -1.82,2.63],1)
  stroke(ink,.04,[-.65,.23, -.5,1.06, -.46,2.07, -1.52,2.35],1)
  stroke(ink,.236,[.04,.04, .86,-1.87, -.28,-2.74, -1.74,-2.64],-1)
  stroke(jade,.119,[-.24,-.17, .01,-1.35, -.39,-2.45, -1.85,-2.49],-1)
  stroke(ink,.041,[-.57,-.19, -.39,-1.34, -.72,-2.1, -1.61,-2.18],-1)
  stroke(ink,.062,[-1.95,.47, -1.82,.14, -1.81,-.13, -2.08,-.51])
  stroke(ink,.031,[-1.96,.41, -1.55,.14, -1.06,.1, -.62,.12])
  stroke(ink,.022,[-1.94,-.44, -1.37,-.31, -.31,-.4, .45,-.24])
  stroke(jade,.084,[-1.14,.02, -.24,.45, .38,.12, .68,.18])
  stroke(ink,.129,[.66,.214, .77,-.03, .86,-.176, .41,-.24])
  stroke(ink,.079,[.55,.16, .82,.56, 1.12,.41, 1.23,.158])
  stroke(ink,.026,[.98,.318, .59,.47, .11,.52, -.24,1.14])
  stroke(ink,.013,[.93,.36, .44,.45, .18,.74, -.14,1.28])
  stroke(ink,.041,[1.09,.159, 1.26,.162, 1.52,.118, 1.81,.06])
  return [1.01,.213]
}

export function* printBird(id,count){
  const paths=[]
  let total=0
  const eye=[swallow,kingfisher,lapwing][id]((color,width,path,side=0)=>{
    const length=Math.hypot(path[6]-path[0],path[7]-path[1])
    const begin=total
    total+=sqrt(width)*length
    paths.push({color,width,path,side,begin,limit:total})
  })
  const data=new Float32Array(count*8)
  for(let i=0;i<count;i++){
    if(i && i%3000===0) yield
    // Keep grains on neighbouring bristles close in the current.
    const r=total*Math.min(i/(count*.996),.999999)
    const {color,width,path,side,begin,limit}=paths.find(s=>r<s.limit)
    const [a,b,c,d,e,f,g,h]=path
    const t=((r-begin)/(limit-begin)*5)%1, u=1-t
    const tx=u*u*(c-a)+2*t*u*(e-c)+t*t*(g-e)
    const ty=u*u*(d-b)+2*t*u*(f-d)+t*t*(h-f)
    const pressure=(.28*u+sin(PI*t)**.77)*(.67+.33*u)
    // The bristles follow the tangent and run dry along the outside edge.
    const bristle=(Math.floor(random()*35)-17)/17
    const s=bristle+.12*(random()-.5)+.07*sin(t*12+bristle*5)
    const k=width*pressure*s/Math.hypot(tx,ty)
    let x=a*u**3+3*c*t*u*u+3*e*t*t*u+g*t**3-ty*k
    let y=b*u**3+3*d*t*u*u+3*f*t*t*u+h*t**3+tx*k
    let z=-side*(.18+1.12*t)+width*(random()-.5)
    let dye=color
    if(i>count*.996){
      const theta=2*PI*random(), dist=.033*sqrt(random())
      x=eye[0]+dist*cos(theta)
      y=eye[1]+dist*sin(theta)
      z=.08
      dye=ink
    }
    const tone=(.89+.21*random())/255
    data.set([x,y,z,side,(dye>>16)*tone,(dye>>8&255)*tone,(dye&255)*tone,s],8*i)
  }
  return data
}
