// Sample the pigment on the page, giving darker pools more grains.
// Neighbours travel together in the current, then fan out in depth.
export function* printBird(image,count,note,{map,size}){
  const {naturalWidth:w,naturalHeight:h}=image
  const page=document.createElement('canvas')
  page.width=w
  page.height=h
  const ctx=page.getContext('2d')
  ctx.drawImage(image,0,0)
  const rgba=ctx.getImageData(0,0,w,h).data
  const grains=Math.floor(count*.955)
  const samples=new Uint32Array(grains)
  for(let i=0;i<grains;){
    const j=Math.floor(Math.random()*w*h)
    const value=Math.min(rgba[j*4],rgba[j*4+1],rgba[j*4+2])
    if(value>240 || Math.random()>(255-value)/224) continue
    const cell=Math.floor(j/w*size/h)*size+Math.floor((j%w)*size/w)
    // Keep each stroke together as it peels away from the flock.
    samples[i++]=map[cell]*16777216+j
    if(i%3000===0) yield
  }
  samples.sort()
  const data=new Float32Array(count*8)
  for(let i=0;i<grains;i++){
    const j=samples[i]&0xffffff
    const x=(j%w+.5)/w-.5, y=.5-(Math.floor(j/w)+.5)/h
    const r=rgba[j*4]/255, g=rgba[j*4+1]/255, b=rgba[j*4+2]/255
    const dark=1-(r+g+b)/3
    const z=(Math.random()-.5)*dark+Math.sin(7*x+3*y)*.68
    data.set([x*5.45,y*5.45,z,dark,r,g,b,Math.random()],8*i)
    if(i%5000===0) yield
  }
  for(let i=grains;i<count;i++){
    const u=(i-grains)/(count-grains)
    const p=note.paths[Math.floor(u*note.paths.length)]
    data.set([p.x-note.width/2+(Math.random()-.5)*p.width,p.y+(Math.random()-.5)*p.width,Math.random()-.5,-1,.13,.14,.19,u],8*i)
  }
  return data
}
