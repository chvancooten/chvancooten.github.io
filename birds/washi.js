// A tile of embedded fibres at two scales. Draw across tile boundaries
// so long strands never stop at a seam. The sheet stays fixed in daylight.
export function washi(gl){
  const tile=document.createElement('canvas')
  const size=tile.width=tile.height=768
  const ctx=tile.getContext('2d')
  ctx.fillStyle='#808080'
  ctx.fillRect(0,0,size,size)
  const r=Math.random
  for(let i=0;i<49000;i++){
    const x=r()*size,y=r()*size
    const a=6.28*r()
    const length=i<2400?9+36*r():1+8*r()
    const width=i<2400?.45+r()*1.4:.38+r()
    ctx.fillStyle=r()<.61?'white':'black'
    ctx.globalAlpha=.035+.17*r()**3
    const bend=(r()-.5)*length*.43
    for(const dx of x<48?[0,size]:x>size-48?[0,-size]:[0]){
      for(const dy of y<48?[0,size]:y>size-48?[0,-size]:[0]){
        ctx.setTransform(Math.cos(a),Math.sin(a),-Math.sin(a),Math.cos(a),x+dx,y+dy)
        ctx.beginPath()
        ctx.moveTo(0,0)
        ctx.quadraticCurveTo(length*.54,bend+width,length,0)
        ctx.quadraticCurveTo(length*.43,bend-width,0,0)
        ctx.fill()
      }
    }
  }
  gl.activeTexture(gl.TEXTURE2)
  gl.bindTexture(gl.TEXTURE_2D,gl.createTexture())
  gl.texImage2D(gl.TEXTURE_2D,0,gl.RGB,gl.RGB,gl.UNSIGNED_BYTE,tile)
  gl.generateMipmap(gl.TEXTURE_2D)
  gl.activeTexture(gl.TEXTURE0)
}
