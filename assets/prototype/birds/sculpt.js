// Carved surfaces. X runs from bill to tail, Y up, Z across the wings.
const {sin, cos, PI, pow} = Math
const ice = 0xfff6df, ink = 0x142333, blue = 0x008cb0, sea = 0x12675f
function rgb(c, k = 1) {
  return [c >> 16, c >> 8 & 255, c & 255].map(v => v * k / 255)
}

export function sculpt(id) {
  const king = id === 0, lap = id === 1
  const mesh = []
  let side = 0
  function triangle(a,b,c,color,light=1) {
    const [x,y,z] = b.map((v,i)=>v-a[i])
    const [u,v,w] = c.map((v,i)=>v-a[i])
    const n = [y*w-z*v,z*u-x*w,x*v-y*u]
    const len = Math.hypot(...n) || 1
    const normal = n.map(t=>t/len)
    const dye = rgb(color, light * (1 + .045*sin(mesh.length)))
    for (const p of [a,b,c]) mesh.push(...p,...normal,...dye,side)
  }

  // Elliptical sections, with markings following the curvature of the bird.
  function loft(rows, paint, count=24) {
    let last
    rows.forEach(([x,y,r,d,z=0],i)=>{
      const ring = Array.from({length:count},(_,j)=>{
        const angle = 2*PI*j/count
        return [x,y+r*cos(angle),z+d*sin(angle)]
      })
      if (last) for(let j=0;j<count;j++){
        const k=(j+1)%count
        const c=typeof paint==='function'?paint(i,Math.min(j,count-1-j)):paint
        triangle(last[j],last[k],ring[j],c)
        triangle(ring[j],last[k],ring[k],c)
      }
      last=ring
    })
  }
  function bead(x,y,z,r,c,depth=1) {
    loft(Array.from({length:11},(_,i)=>{
      const a = i*PI/10
      return [x-r*cos(a),y,r*sin(a),r*sin(a)*depth,z]
    }),c,14)
  }

  const size=king?1:lap?.75:.71
  loft([[-1.42,.19,0,0],[-1.33,.23,.22,.21],[-1.17,.25,.345,.33],
    [-.94,.26,.38,.35],[-.72,.23,.36,.33],[-.55,.14,.36,.327],
    [-.35,.055,.412,.397],[-.08,0,.45,.43],[.24,-.02,.413,.38],
    [.62,-.016,.31,.267],[.96,0,.157,.16],[1.14,0,.065,.09],[1.18,0,0,0]]
    .map(([x,y,r,d],i)=>i<6?[x*size-.56*(1-size),y,r*size,d*size]:[x,y,r,d]),
    (i,j)=>{
      if(king){
        if(i<=5){
          if(j<4) return (i+j)%3?0x007e94:0x00a4b1
          if(j<6) return 0x09283a
          if(j<8) return i===5?ice:i===1?0x13507a:0xf47d1e
          if(j===8&&i>=3) return 0x065e88
          return ice
        }
        if(j<5) return j<2?0x25d4ee:0x04759b
        if(j===5) return 0x073956
        return i>=10?ice:j<8?0xdb5316:j<10?0xf98119:0xffae38
      }
      if(lap && i<6 && (j===4 || j>=6&&j<9)) return ice
      if(i<7 || (lap && i===7)) return ink
      return j<5?(lap?sea:ink):ice
    })
  const head=-1.42*size-.56*(1-size)
  const tip=king?-2.38:lap?-1.68:-2.28
  loft([[tip,.105,.004,.004],[head-.16,.165,.062,.047],[head+.087,.18,.115,.114]],
    (_,j)=>king||lap?(j<5?0x263344:0x101827):j<6?0xff6017:0xd9380b,10)

  // A ridged, swept feather with a cambered vane and a narrow highlight.
  function feather(start,end,width,color,arch=0,axis=0,shade=1) {
    const [x,y,z]=start, dx=end[0]-x, dy=end[1]-y, dz=end[2]-z
    let row
    for(const [t,f] of [[0,.22],[.36,.91],[.72,1],[.92,.62],[1,0]]){
      const h=arch*sin(t*PI)
      const next=[-1,0,1].map(k=>{
        const w=k*f*width, fold=(1-Math.abs(k))*width*.21*f
        return [x+t*dx+(axis===0?w:0),y+t*dy+h+(axis===2?w:fold),z+t*dz+(axis===1?w:axis===2?fold:0)]
      })
      if(row) for(let i=0;i<2;i++){
        const light=shade*(i?.94:1.04)*(1.08-t*.15)
        triangle(row[i],next[i],row[i+1],color,light)
        triangle(row[i+1],next[i],next[i+1],color,light)
      }
      row=next
    }
  }

  for(const s of [-1,1]){
    const x=-1.14*size-.56*(1-size), z=.324*s*size
    bead(x,.278,z,.103*size,king?0x073345:lap?ink:0xff5010,.62)
    bead(x,.278,z*1.093,.079*size,lap||king?0x381d12:0xffaf13,.71)
    bead(x,.278,z*1.164,.064*size,0x040810,.69)
    bead(x-.024*size,.278+.028*size,z*1.28,.018*size,0xffffff)
    if(king) {
      for(let j=0;j<4;j++) for(let i=0;i<6;i++) {
        const a=.23+j*.239, u=i/5, d=.322+.046*sin(PI*u)
        feather([-1.26+u*.48,.25+d*cos(a),s*d*sin(a)],
          [-1.18+u*.5,.249+d*cos(a+.06),s*d*sin(a+.06)],.021,0x58e6e2,0,2)
      }
    }
    if(lap) for(let i=0;i<3;i++)
      feather([-.946,.49,s*.051],[-.13-i*.12,.91-i*.099,s*.089],.031,ink,-.079,2)
    for(let i=0;i<6;i++){
      const u=i/5
      feather([.72,.01,s*.073],[ (king?1.52:1.93)-u*u*.16,.011-u*.14,s*(.036+u*.36)],
        .08,king?(i%2?0x07628d:blue):ink,.047,1)
    }
    // Trailing legs and toes
    const leg=king?0xe74712:0xe37b55, foot=king?1.17:1.84
    loft([[.49,-.19,.049,.048,s*.116],[foot,-.24,.026,.027,s*.127]],leg,7)
    for(let i=-1;i<=1;i++) loft([[foot,-.24,.032,.03,s*.127],[foot+.18,-.25+i*.042,.006,.008,s*.13+i*.04]],leg,6)

    side=s
    const span=king?2.54:lap?3.5:3.04
    const dark=king?0x053857:lap?0x152338:0x222836
    const mid=king?0x067ba7:lap?0x206356:0x323845
    const bright=king?0x0cc1d6:lap?0x43a795:0x414859
    // Overlapping primaries from wrist to tip and secondaries down the arm.
    for(let i=17;i>=0;i--){
      const u=i/17
      const x=-.38+.96*u
      const tx= .25 + 1.65*u - .75*u**3
      const reach=lap?1-.59*pow(u,1.9):1-.59*u+.06*sin(2*PI*u)
      feather([x,.082,s*.315],[tx,.015-.21*u,s*span*reach],
        .131+u*.042,i<6?dark:i<12?mid:dark,.147,0,1.21-.38*u)
    }
    for(const face of [-1,1]) for(let layer=0;layer<4;layer++){
      const n=16-layer*2
      for(let i=n-1;i>=0;i--){
        const u=i/(n-1)
        const height=.108+face*(.036+layer*.025)
        const reach=(.75-layer*.138)*(1-.55*u)
        const x=-.52+.88*u
        const tx=x+(.38+u*.63)*(1-layer*.14)
        const dye=(!king&&!lap&&layer===0)?ice:[mid,bright,mid,bright][layer]
        const end=[tx,height-.127*u,s*(.22+span*reach)]
        feather([x,.10+face*.06,s*.165],end,.127,dye,.079+face*.032,0,1.15-.32*u)
        if(king&&layer<3){
          const [a,b,c]=end
          feather([a-.094,b+face*.03,c-s*.14],[a-.039,b+face*.028,c-s*.047],.022,0x88f8fa)
        }
      }
    }
    side=0
  }
  return new Float32Array(mesh)
}
