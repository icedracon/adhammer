const $=s=>document.querySelector(s),root=document.documentElement,D=JSON.parse($('#data').textContent)
const motion=root.classList.contains('motion'),hero=$('#hero'),view=$('.view'),stage=$('#stage'),tip=$('#tip'),dlg=$('#gate')
const doors=[...document.querySelectorAll('.gates a')],box=doors.map(a=>a.querySelector('polygon').getBBox())
const near=i=>`assets/gates/near/${String(i).padStart(2,'0')}${innerWidth*devicePixelRatio>1700&&innerWidth>900?'-l.avif':'.webp'}`
const esc=t=>t.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c])

view.scrollLeft=(view.scrollWidth-view.clientWidth)*.38

if(root.classList.contains('intro')){
  const film=$('.intro-film'),done=()=>root.classList.remove('intro')
  film.addEventListener('playing',()=>film.classList.add('live'),{once:true})
  film.addEventListener('ended',()=>{film.style.transition='opacity .5s';done()},{once:true});film.addEventListener('error',done,{once:true})
  const late=setTimeout(()=>{if(!film.classList.contains('live')){film.pause();film.removeAttribute('src');done()}},innerWidth<901?3200:2400)
  film.addEventListener('canplay',()=>film.play().catch(()=>{clearTimeout(late);done()}),{once:true})
}

const dim=document.createElementNS('http://www.w3.org/2000/svg','path');dim.id='dim';dim.setAttribute('fill-rule','evenodd');$('.gates').prepend(dim)
const label=d=>'s' in d?`<span class="hot">Open. ${d.s} finding</span>`:'<span>Closed. No finding in this sample</span>'
function show(i){
  const d=D[i],r=doors[i].getBoundingClientRect(),h=hero.getBoundingClientRect()
  tip.innerHTML=`<b>${esc(d.p||d.q)}</b>${label(d)}`;const g=doors[i].querySelector('polygon').getAttribute('points');dim.setAttribute('d','M0 0H1000V625H0ZM'+g.replaceAll(' ','L')+'Z');dim.classList.add('on')
  const x=Math.min(Math.max(r.left+r.width/2-tip.offsetWidth/2,12),h.width-tip.offsetWidth-12)-h.left,y=r.top-h.top-tip.offsetHeight-10
  tip.style.translate=`${x}px ${i<13?r.bottom-h.top+12:y}px`;tip.classList.add('on')
}
const hide=()=>{tip.classList.remove('on');dim.classList.remove('on')}
const warm=new Set;const preload=i=>{if(!warm.has(i)){warm.add(i);const m=new Image;m.src=near(i)}}
doors.forEach((a,i)=>{
  a.addEventListener('pointerenter',e=>{if(e.pointerType==='mouse'){show(i);preload(i)}});a.addEventListener('pointerleave',hide)
  a.addEventListener('focus',()=>{if(a.matches(':focus-visible')){show(i);preload(i)}});a.addEventListener('blur',hide)
  a.setAttribute('tabindex',i===5?0:-1)
})
const rove=i=>{doors.forEach((a,k)=>a.setAttribute('tabindex',k===i?0:-1));doors[i].focus()}
$('.gates').addEventListener('keydown',e=>{
  const i=doors.indexOf(e.target.closest('a'));if(i<0)return
  let k=-1
  if(e.key==='ArrowRight')k=Math.min(i+1,60);else if(e.key==='ArrowLeft')k=Math.max(i-1,0);else if(e.key==='Home')k=0;else if(e.key==='End')k=60
  else if(e.key==='ArrowUp'||e.key==='ArrowDown'){
    const s=e.key==='ArrowDown'?1:-1,rows=[0,13,25,38,50,61],r=rows.findIndex((v,n)=>i>=v&&i<rows[n+1])+s
    if(r<0||r>4)return
    const c=box[i].x+box[i].width/2;k=rows[r];for(let n=rows[r];n<rows[r+1];n++)if(Math.abs(box[n].x+box[n].width/2-c)<Math.abs(box[k].x+box[k].width/2-c))k=n
  }
  if(k>=0){e.preventDefault();rove(k)}
})

let now=-1,from=null
function fill(i){
  now=i;const d=D[i],row=(t,v)=>`<dt>${t}</dt><dd>${v}</dd>`,s=$('#g-state')
  $('#g-img').src=near(i);s.className='s' in d?'tag hot':'tag'
  s.textContent=`Gate ${String(i+1).padStart(2,'0')}. `+('s' in d?`Open. ${d.s} finding in the sample.`:'Closed. No finding in this sample.')
  $('#g-title').textContent=d.p||d.q;$('#g-link').href='guide.html#check-'+d.id
  let h='s' in d?'':`<p class="note">${'That is not an all-clear. It means the sample report lists nothing here.'}</p>`,id=`<p class="gid"><span>${esc(d.t)}</span><code id="g-id">${d.id}</code></p>`;if(!('s' in d))h+=id
  if('s' in d)h=`<p class="why">${esc(d.k[0])}</p><dl class="act"><dt>In the sample</dt><dd>${esc(d.k[1])}</dd><dt>To close it</dt><dd>${esc(d.k[2])}</dd></dl>${id}<div class="proof"><p>Found in the sample</p>${d.a.map(v=>`<code>${esc(v)}</code>`).join('')}${d.id==='P-DcsyncPath'?'':`<p>What it read</p>${[...new Set(d.e.map(v=>v[1]))].map(v=>`<code>${esc(v)}</code>`).join('')}`}</div>`
  h+='<dl>'
  h+=row('What exactly it checks',esc(d.w))+row('s' in d?'Keep in mind':'Why it matters',esc(d.y))+row('s' in d?'Before you change it':'How to fix',esc(d.f))+row('How to verify',esc(d.v))
  if('s' in d)h+=row('In the second audit',d.r?'Still listed.':'No longer listed.')
  $('#g-body').innerHTML=h+`</dl><p class="deep"><a href="${d.m[0]}">Read more: ${esc(d.m[1])}</a></p>`;$('.sheet').scrollTop=0;history.replaceState(null,'','#gate-'+d.id);preload((i+1)%61)
}
const wait=(p,ms)=>Promise.race([p,new Promise(r=>setTimeout(r,ms))])
let busy=false
async function open(i,a){
  if(busy)return;busy=true;from=a;hide();preload(i)
  const img=new Image;img.src=near(i);const ready=img.decode().catch(()=>{})
  if(motion&&a&&stage.contains(a)){
    const b=box[i];stage.style.transformOrigin=`${(b.x+b.width/2)/10}% ${(b.y+b.height/2)/6.25}%`;stage.style.transform='scale(3.4)';root.classList.add('zoom')
    await Promise.all([new Promise(r=>setTimeout(r,400)),wait(ready,1200)])
  }else await wait(ready,500)
  fill(i);dlg.showModal();$('#g-title').focus();busy=false
}
document.addEventListener('click',e=>{
  const a=e.target.closest('a[data-gate]');if(!a||e.ctrlKey||e.metaKey||e.shiftKey||e.button)return
  e.preventDefault();open(+a.dataset.gate,a)
})
dlg.addEventListener('close',()=>{
  if(busy||dlg.open)return
  stage.style.transform='';root.classList.remove('zoom');history.replaceState(null,'',location.pathname+location.search)
  const t=from&&stage.contains(from)?doors[now]:from;if(t&&stage.contains(t)){doors.forEach((x,k)=>x.setAttribute('tabindex',k===now?0:-1))}
  t?.focus({preventScroll:true});hide()
})
$('#g-close').onclick=()=>dlg.close();$('#g-next').onclick=()=>fill((now+1)%61);$('#g-prev').onclick=()=>fill((now+60)%61)
dlg.addEventListener('keydown',e=>{if(e.key==='ArrowRight')fill((now+1)%61);if(e.key==='ArrowLeft')fill((now+60)%61)})
const deep=()=>{const i=location.hash.startsWith('#gate-')?D.findIndex(d=>'#gate-'+d.id===location.hash):-1;if(i>=0&&!dlg.open)open(i,doors[i].closest('none'))}
addEventListener('hashchange',deep);deep()

if(motion){
  const sec=$('.fix'),two=$('.stage.two'),steps=[...document.querySelectorAll('.step')],cut=$('.fix .proof'),first=$('.fix .near'),late=document.querySelectorAll('.late')
  const films=[[$('.film'),'shut',.08,.44],[$('.film2'),'close',.66,.86]].map(([v,n,a,b])=>({v,n,a,b,ok:false}))
  let t=0,want=0,run=false
  new IntersectionObserver((x,o)=>{
    if(!x[0].isIntersecting)return;o.disconnect()
    films.forEach(async f=>{try{f.v.src=URL.createObjectURL(await(await fetch(`assets/gates/${f.n}.mp4`)).blob());f.v.addEventListener('loadeddata',()=>{f.ok=true;f.v.classList.add('live');go()},{once:true})}catch{}})
  },{rootMargin:'120% 0px'}).observe(sec)
  const span=(p,a,b)=>Math.min(1,Math.max(0,(p-a)/(b-a)))
  const tick=()=>{
    t+=(want-t)*.2;if(Math.abs(want-t)<.0015)t=want
    let more=t!==want
    for(const f of films)if(f.ok){const s=span(t,f.a,f.b)*(f.v.duration-.04);if(Math.abs(f.v.currentTime-s)>.012){more=true;if(!f.v.seeking)f.v.currentTime=s}}
    two.style.opacity=span(t,.52,.6);first.style.opacity=films[0].v.style.opacity=films[0].ok||t>.55?1-span(t,.58,.64):'';const z=span(t,.52,.9);two.style.transform=`scale(${1+.55*(1-z)*(1-z)})`
    cut.style.setProperty('--cut',span(t,.42,.47));const n=t<.55?0:1;steps.forEach((s,i)=>s.classList.toggle('on',i===n))
    const shut=t>.83;late.forEach(e=>e.style.opacity=shut?1:0);$('#n1').textContent=shut?'Two':'One';$('#n2').textContent=shut?12:13
    if(more)requestAnimationFrame(tick);else run=false
  }
  const go=()=>{if(!run){run=true;requestAnimationFrame(tick)}}
  const move=()=>{const r=sec.getBoundingClientRect();want=Math.min(1,Math.max(0,-r.top/(r.height-innerHeight)));go()}
  addEventListener('scroll',move,{passive:true});addEventListener('resize',move);steps[0].classList.add('on');move()
}
document.querySelectorAll('.copy').forEach(b=>b.onclick=async()=>{
  try{await navigator.clipboard.writeText(b.previousElementSibling.textContent);b.textContent='Copied'}catch{b.textContent='Select and copy'}
  setTimeout(()=>b.textContent='Copy',1600)
})
