import {renderer} from './render.js'
import {paint,flock} from './landscape.js'

const birds=[
  ['Common','Kingfisher','IJsvogel','Alcedo atthis','De Biesbosch','24–26','Look for a streak of electric blue just above the water. A kingfisher dives headfirst for small fish.'],
  ['Northern','Lapwing','Kievit','Vanellus vanellus','Eempolder','82–87','Watch the broad, rounded wings as a lapwing tumbles over the grass. On the ground, look for the long swept crest.'],
  ['Eurasian','Oystercatcher','Scholekster','Haematopus ostralegus','Wadden Sea','72–83','A bold white stripe flashes across each wing. At low tide the orange bill probes the mud for worms and shellfish.']
]
const $=q=>document.querySelector(q)
const main=$('main'), canvas=$('#flight'), draw=renderer(canvas)
const sky=$('#land').getContext('2d',{willReadFrequently:true})
const air=document.createElement('canvas')
canvas.before(air)
const swarm=air.getContext('2d')
const variants={A:'Daybreak',B:'Field study',C:'Starflight'}
let mode=new URLSearchParams(location.search).get('variant')
if(!Object.hasOwn(variants,mode)) mode='A'
let id=0,t=0,then=0,yaw=0,pitch=0,mx=0,my=0,drag,burst=0,wing=39
let playing=!matchMedia('(prefers-reduced-motion: reduce)').matches
let audio,sound=false
const arrow='<svg width="23" height="22" viewBox="0 0 24 24"><path d="M3 12h17m-7-7 7 7-7 7"/></svg>'
const logo='<svg width="46" height="38" viewBox="0 0 52 40" class="mark"><path fill="currentColor" stroke="none" d="M0 16l12-3L9 8l17 8L18 1l17 11 15-6-21 25-2-9-9 5-5-10zM30 33l11-12-3 10z"/></svg>'
const controls=()=>`<div class="controls">
  <button class="audio" aria-pressed="${sound}"><svg width="21" height="21" viewBox="0 0 22 22"><path d="M2 9v4m4-8v12m5-15v18m5-14v10m4-7v4"/></svg>Sound ${sound?'on':'off'}</button>
  <button class="round pause" aria-label="${playing?'Pause':'Play'} motion">${playing?'<svg width="20" height="20" viewBox="0 0 20 20"><path stroke-width="2.5" d="M7 4v12m6-12v12"/></svg>':'▶'}</button></div>`
const browse=()=>`<div class="browse"><button class="round prev" aria-label="Previous bird">${arrow}</button><button class="round next" aria-label="Next bird">${arrow}</button>
<span class="count">0${id+1}<i></i>03</span></div>`
const dragHint='<span class="hint"><svg width="33" height="22" viewBox="0 0 34 22"><path d="M25 14c12-3 8-11-8-11s-22 12 3 12m-5-4 5 4-5 4"/></svg>Drag to rotate</span>'

function VariantA([first,last,nl,latin,place]){
  return `<header><div class="brand">${logo}Lowlands</div>${controls()}</header>
    <section class="title"><small>Birds of the Netherlands</small>
    <h1>${first} <br>${last}</h1>
    <div class="latin">${latin} <b>·</b> ${nl}</div>${browse()}</section>
    <footer><span><svg width="18" height="22" viewBox="0 0 22 24"><path d="M11 22S3 14 3 9a8 8 0 1 1 16 0c0 5-8 13-8 13Z"/><circle cx="11" cy="9" r="3"/></svg>${place}, NL</span>${dragHint}</footer>`
}
function VariantB([first,last,nl,latin,,span,info]){
  return `<header><strong>${logo} NL / AVES</strong><small>Field studies &nbsp; Vol. 01</small></header>
   <div class="sheet"><small>Plate 0${id+1} &nbsp; / &nbsp; ${nl}</small>
   <h1>${first} <br>${last}</h1><em>${latin}</em>
   <p>${info}</p><small>Wingspan &nbsp; ${span} cm</small>
   <label>Wing angle <output>${wing}°</output><input type="range" min="-55" max="77" value="${wing}"></label>
   </div>
   <div class="axis"></div><div class="view">${dragHint}<button class="reset">Reset view ↺</button></div>
   <div class="index">${birds.map((b,i)=>`<button data-id="${i}" aria-pressed="${i===id}">0${i+1} &nbsp; ${b[2]}</button>`).join('')}</div>`
}
function VariantC([first,last]){
  return `<header><small>✦ &nbsp; Lowlands / After dark</small>${controls()}</header>
    <section class="stars"><small>Move to steer &nbsp; · &nbsp; Tap to scatter</small>
    <h1>${first} ${last}</h1>${browse()}</section>`
}

function ambient(){
  if(!audio){
    audio=new AudioContext()
    const samples=audio.createBuffer(1,audio.sampleRate*5,audio.sampleRate)
    const channel=samples.getChannelData(0)
    for(let i=0;i<channel.length;i++) channel[i]=Math.random()*2-1
    const noise=audio.createBufferSource(),filter=audio.createBiquadFilter()
    filter.frequency.value=390
    noise.buffer=samples
    noise.loop=true
    noise.connect(filter).connect(audio.destination)
    noise.start()
    // Synthetic wind with a suspended chord.
    for(const hz of [146.83,220,329.63,440.6]){
      const tone=audio.createOscillator(),gain=audio.createGain()
      tone.frequency.value=hz
      gain.gain.value=.016
      tone.connect(gain).connect(audio.destination)
      tone.start()
    }
  }
  sound=!sound
  if(sound) audio.resume()
  else audio.suspend()
  $('.audio').setAttribute('aria-pressed',sound)
  $('.audio').lastChild.textContent=sound?'Sound on':'Sound off'
}
const tall=()=>innerWidth<innerHeight*1.04
function resize(){
  const ratio=Math.min(devicePixelRatio,2,2000/innerWidth)
  for(const c of [canvas,sky.canvas,air]){
    c.width=Math.round(innerWidth*ratio)
    c.height=Math.round(innerHeight*ratio)
  }
  for(const c of [sky,swarm]) c.scale(ratio,ratio)
  paint(sky,innerWidth,innerHeight,mode,id,tall())
}
function select(i){
  id=(i+3)%3
  yaw=pitch=mx=my=0
  burst=0
  document.body.className=mode
  main.innerHTML=({A:VariantA,B:VariantB,C:VariantC})[mode](birds[id])
  $('#variants output').value=mode+'  /  '+variants[mode]
  document.title=variants[mode]+' · '+birds[id][1]+' · Lowlands'
  if(mode==='B'){
    $('.reset').onclick=()=>{wing=39;select(id)}
    $('.sheet input').oninput=e=>{
      wing=+e.target.value
      $('.sheet output').value=wing+'°'
    }
    for(const button of document.querySelectorAll('.index button')) button.onclick=()=>select(+button.dataset.id)
  }else{
    $('.next').onclick=()=>select(id+1)
    $('.prev').onclick=()=>select(id-1)
    $('.audio').onclick=ambient
    $('.pause').onclick=()=>{
      playing=!playing
      const holder=document.createElement('div')
      holder.innerHTML=controls()
      const b=holder.querySelector('.pause')
      $('.pause').innerHTML=b.innerHTML
      $('.pause').ariaLabel=b.ariaLabel
    }
  }
  resize()
}
function switchVariant(delta){
  mode='ABC'[('ABC'.indexOf(mode)+delta+3)%3]
  const url=new URL(location.href)
  url.searchParams.set('variant',mode)
  history.replaceState(null,'',url)
  if(sound && mode==='B') ambient()
  select(id)
}
$('#variants button:first-child').onclick=()=>switchVariant(-1)
$('#variants button:last-child').onclick=()=>switchVariant(1)
addEventListener('keydown',e=>{
  if(e.target.matches('input,textarea,[contenteditable]')||e.altKey||e.ctrlKey||e.metaKey) return
  if(e.key==='ArrowRight') switchVariant(1)
  if(e.key==='ArrowLeft') switchVariant(-1)
})
canvas.onpointerdown=e=>{
  canvas.setPointerCapture(e.pointerId)
  drag=[e.clientX,e.clientY,yaw,pitch]
}
canvas.onpointermove=e=>{
  mx=e.clientX/innerWidth-.5
  my=e.clientY/innerHeight-.5
  if(!drag) return
  yaw=drag[2]+(e.clientX-drag[0])*.009
  pitch=drag[3]+(e.clientY-drag[1])*.007
}
canvas.onpointerup=e=>{
  if(mode==='C' && drag && Math.hypot(drag[0]-e.clientX,drag[1]-e.clientY)<8) burst=1
  drag=null
}
canvas.onpointercancel=()=>drag=null
addEventListener('resize',resize)
select(id)
let dirty=true
for(const event of ['click','input','pointermove','keydown','resize']) addEventListener(event,()=>dirty=true)
function update(now){
  requestAnimationFrame(update)
  if(!dirty && (!playing || mode==='B') && burst===0) return
  dirty=false
  const dt=Math.min(.05,(now-then)*.001)
  then=now
  if(playing) t+=dt
  burst=Math.max(0,burst-dt*.72)
  const w=innerWidth,h=innerHeight, portrait=tall(),night=mode==='C',plate=mode==='B'
  const beat=Math.cos(t*2.35)
  const flap=plate?wing*Math.PI/180:.35+.47*beat
  let x=portrait?.51:plate?.34:night?.5:.681
  let y=portrait?(plate?.29:night?.396:.34):plate?.465:night?.416:.479
  let scale=portrait?Math.min(w*.191,h*.107):Math.min(w*.117,h*.182)
  if(night){
    x+=mx*.235
    y+=my*.17
    scale*=.85
  }
  if(plate) scale*=.85
  if(!plate) {
    y+=.016*beat
    flock(swarm,w,h,t,night,mx,my,burst)
  }
  draw(id,x,y,scale*[1,.766,.855][id],flap,
    yaw+(plate?.83:.55)+(plate?0:.095*Math.sin(t*.72)),
    pitch+(plate?.51:-.334),plate?-.06:-.033-.11*beat,night,plate?0:.16*Math.sin(t*2.35),burst*2.7)
}
requestAnimationFrame(update)
