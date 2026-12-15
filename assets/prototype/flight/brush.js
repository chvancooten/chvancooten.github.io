// Ordered wet strokes in the coordinate system of each ink painting.
// Each row holds start time, duration, brush radius, then three points
// along a quadratic arc, from the first dab to the lifted tip.
const strokes=[
  [
    [1.32,1.05,13, 69,42, 57,50, 37,55],
    [2.28,1.21,17, 66,37, 46,18, 12,1],
    [3.28,.72,12, 57,32, 38,32, 26,17],
    [4.02,1.25,17, 74,43, 95,73, 60,98],
    [5.06,.86,8, 52,48, 27,51, 6,67],
    [5.75,.65,6, 48,52, 18,74, 7,85],
    [1.49,.96,10, 70,40, 82,29, 91,35],
    [7.05,.59,16, 13,61, 6,89, 49,90]
  ],[
    [1.32,1.03,15, 54,46, 43,49, 32,75],
    [2.17,1.11,14, 53,41, 58,21, 86,2],
    [3.13,.77,12, 53,37, 74,25, 88,9],
    [3.81,1.02,16, 47,44, 34,35, 18,2],
    [4.66,.84,14, 39,42, 20,43, 6,20],
    [5.39,.76,9, 41,56, 32,71, 23,86],
    [1.56,1.14,13, 50,45, 70,34, 76,56],
    [2.65,.57,5, 68,51, 78,61, 88,73],
    [7.15,.58,16, 21,59, 11,76, 5,96]
  ],[
    [1.32,.93,13, 59,45, 41,42, 28,56],
    [2.11,1.13,18, 46,36, 34,18, 10,4],
    [3.14,.86,16, 39,35, 22,40, 2,19],
    [3.87,1.27,18, 59,49, 79,60, 94,88],
    [4.92,.76,15, 48,54, 60,75, 78,97],
    [5.53,.71,10, 35,46, 27,52, 13,69],
    [1.61,.91,9, 55,42, 61,24, 73,37],
    [2.48,.57,4, 62,30, 44,25, 42,12],
    [7.17,.54,15, 10,49, 4,87, 30,91]
  ]
]

// A time field lets the particles and the surface share the same brush.
// The edges wick out after the centre of a stroke has touched down.
export function* brushMap(id){
  const size=320
  const map=new Uint8Array(size*size).fill(255)
  for(const [start,duration,width,x0,y0,x1,y1,x2,y2] of strokes[id]){
    for(let i=0;i<=72;i++){
      const u=i/72,t=u*u*(3-2*u),v=1-t
      const x=(x0*v*v+2*x1*t*v+x2*t*t)*size/100
      const y=(y0*v*v+2*y1*t*v+y2*t*t)*size/100
      const r=width*(.69+.38*Math.sin(Math.PI*t))*size/100
      const time=start+duration*u
      const reach=r*1.74
      for(let j=Math.max(0,Math.floor(y-reach)); j<Math.min(size,y+reach); j++){
        for(let k=Math.max(0,Math.floor(x-reach)); k<Math.min(size,x+reach); k++){
          const d=((j-y)**2+(k-x)**2)/(r*r)
          const arrival=(time+.34*d+.54*d*d)*31
          if(arrival<map[j*size+k]) map[j*size+k]=arrival
        }
      }
    }
    yield
  }
  return {map,size}
}
