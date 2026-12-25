const $=s=>document.querySelector(s),root=document.documentElement,D=JSON.parse($('#data').textContent)
const motion=root.classList.contains('motion'),hero=$('#hero'),view=$('.view'),stage=$('#stage'),tip=$('#tip'),dlg=$('#gate')
const doors=[...document.querySelectorAll('.gates a')],box=doors.map(a=>a.querySelector('polygon').getBBox())
const near=i=>`assets/gates/near/${String(i).padStart(2,'0')}${innerWidth*devicePixelRatio>1700&&innerWidth>900&&!(navigator.connection?.saveData||navigator.connection?.downlink<2)?'-l.avif':'.webp'}`
const esc=t=>t.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'})[c])

view.scrollLeft=(view.scrollWidth-view.clientWidth)*.38

const film=$('.intro-film'),reel=$('.reel'),[sound,skip]=reel.children;let over=true,run=0,shown=false
const done=()=>{over=true;run++;reel.classList.remove('on');film.style.transition='opacity .5s';root.classList.remove('intro','lit','glow','opening','hell','ask','slam','wide');caption()}
const caption=()=>{sound.lastElementChild.textContent=over?(shown?'Replay with sound':'Play with sound'):film.muted?'Play with sound':'Mute'}
document.addEventListener('click',e=>{if(!over&&e.target.closest('a[data-gate]'))done()},true)

function drawn(){
  const wall=$('.wall'),from=root.classList.contains('late')?performance.now():0,age=performance.now()-from,me=run;over=false
  const gone=()=>over||me!==run
  root.classList.add('opening')
  film.addEventListener('playing',()=>film.classList.add('live'),{once:true})
  film.addEventListener('ended',()=>gone()||done(),{once:true});film.addEventListener('error',()=>still(),{once:true})
  const lines=new Promise(r=>setTimeout(r,Math.max(0,1350-age)))
  const still=async()=>{
    if(gone()||root.classList.contains('glow'))return
    film.pause();film.removeAttribute('src');root.classList.add('glow')
    const t=performance.now();await lines;await wall.decode().catch(()=>{})
    await new Promise(r=>setTimeout(r,Math.max(0,t+900-performance.now())));if(gone())return
    root.classList.add('lit');setTimeout(()=>gone()||done(),1000)
  }
  const late=setTimeout(still,Math.max(1300,(innerWidth<901?3300:2900)-age))
  film.addEventListener('canplay',async()=>{
    await lines;if(gone()||root.classList.contains('glow'))return
    clearTimeout(late);root.classList.add('lit');setTimeout(()=>gone()||film.play().catch(still),450)
  },{once:true})
}

// The opening film: 3.8 s is the slam, 5.5 s the whole wall.
// It fills the screen at first and shrinks onto the wall while the camera pulls back.
const ease=(t,a,b)=>{const k=Math.min(1,Math.max(0,(t-a)/(b-a)));return k*k*(3-2*k)},mix=(a,b,k)=>a+(b-a)*k
function frame(t){
  const w=film.offsetWidth,h=film.offsetHeight,W=hero.clientWidth,H=hero.clientHeight,x=stage.offsetLeft+film.offsetLeft-view.scrollLeft,y=stage.offsetTop+film.offsetTop,tall=root.classList.contains('tall')
  const s=Math.max(W/w,H/h),out=ease(t,1.75,2.87),k=ease(t,4.23,5.52),edge=(f,win,full)=>Math.min(full-win,Math.max(0,f))
  const left=edge((tall?.5:mix(.53,.71,out))*w-W/s/2,W/s,w),top=edge((tall?.5-H/s/h/2:mix(.012,.91-H/s/h,out))*h,H/s,h)
  film.style.transformOrigin='0 0';film.style.transform=`translate(${mix(-x-left*s,0,k)}px,${mix(-y-top*s,0,k)}px) scale(${mix(s,1,k)})`
  film.style.webkitMaskImage=film.style.maskImage=!tall&&w<W-1&&k?`linear-gradient(90deg,rgb(0 0 0/${Math.max(0,1-k*7).toFixed(3)}),#000 14%,#000 86%,rgb(0 0 0/${Math.max(0,1-k*7).toFixed(3)}))`:'none'
}
function hell(loud){
  const me=++run,gone=()=>over||me!==run;let began=false,stall
  over=false;root.classList.toggle('tall',innerWidth<901);reel.hidden=false;reel.classList.add('on');root.classList.remove('ask','slam','wide');root.classList.add('intro','hell','opening')
  film.style.transition='';frame(0);film.muted=!loud;film.volume=.85;caption()
  const small=innerWidth<901,q=small?'-s':'',src=`assets/gates/hell${q}.mp4`
  if(film.getAttribute('src')!==src){film.poster=`assets/gates/hell-first${q}.avif`;film.preload='auto';film.src=src}else if(film.currentTime)film.currentTime=0
  const fail=()=>{
    if(gone())return
    if(began||loud)return done()
    run++;root.classList.remove('hell','tall');root.classList.add('late');reel.classList.remove('on');reel.hidden=true;film.style.transform='';film.style.webkitMaskImage=film.style.maskImage='';film.removeAttribute('src');wallFilm();drawn()
  }
  const late=setTimeout(fail,loud?15000:Math.max(1500,3800-performance.now()))
  const watch=()=>{
    if(gone()){film.pause();return}
    const t=film.currentTime;frame(t)
    root.classList.toggle('slam',t>=3.78);root.classList.toggle('wide',t>=5.35)
    if(film.ended)return done()
    requestAnimationFrame(watch)
  }
  const go=()=>{if(gone()||began)return;film.play().then(()=>{if(gone())return;began=shown=true;clearTimeout(late);watch()}).catch(fail)}
  film.onerror=fail;film.onwaiting=()=>{clearTimeout(stall);stall=setTimeout(()=>{if(!gone()&&began&&film.readyState<3)fail()},2500)}
  if(loud||small||film.readyState>3)go();else film.addEventListener('canplaythrough',go,{once:true})
}
sound.addEventListener('click',()=>{
  if(!over&&!film.muted){film.muted=true;return caption()}
  if(scrollY)scrollTo({top:0,behavior:'instant'})
  hell(true)
})
skip.addEventListener('click',()=>{done();sound.focus({preventScroll:true})})
addEventListener('keydown',e=>{if(e.key==='Escape'&&!over&&root.classList.contains('hell'))done()})
addEventListener('scroll',()=>{if(!over&&root.classList.contains('hell')&&scrollY>innerHeight*.5)done()},{passive:true})
document.addEventListener('visibilitychange',()=>{if(!over&&root.classList.contains('hell')&&!root.classList.contains('ask'))document.hidden?film.pause():film.play().catch(()=>{})})
// Browsers allow sound only after a click, so the opening waits for an answer. Without one it starts silently.
function ask(){
  const box=$('.query'),fit=()=>root.classList.contains('ask')&&frame(0)
  const start=(loud,by)=>{if(!root.classList.contains('ask'))return;hell(loud);if(by)sound.focus({preventScroll:true})}
  over=false;root.classList.add('opening');fit();addEventListener('resize',fit)
  for(const b of box.querySelectorAll('button'))b.addEventListener('click',()=>start('loud' in b.dataset,true))
  $('.ask-time').addEventListener('animationend',()=>start(false,box.contains(document.activeElement)))
}
if(root.classList.contains('ask')&&film.canPlayType('video/mp4'))ask();else if(root.classList.contains('hell'))hell(false);else if(root.classList.contains('intro'))drawn()
if((innerWidth>900||innerWidth/hero.clientHeight<=.7)&&film.canPlayType('video/mp4')&&!root.classList.contains('late'))reel.hidden=false

const dim=document.createElementNS('http://www.w3.org/2000/svg','path');dim.id='dim';dim.setAttribute('fill-rule','evenodd');$('.gates').prepend(dim)
const W={Critical:1,High:.62,Medium:.38,Low:.2}
const label=d=>'s' in d?`<span class="hot st"><i class="slot" style="--o:${W[d.s]}"></i>Open. ${d.s} finding</span>`:'<span class="st"><i class="slot" style="--o:0"></i>Closed. No finding in this sample</span>'
function show(i){
  const d=D[i],r=doors[i].getBoundingClientRect(),h=hero.getBoundingClientRect()
  tip.innerHTML=`<b>${esc(d.p||d.q)}</b>${label(d)}`;const g=doors[i].querySelector('polygon').getAttribute('points');dim.setAttribute('d','M0 0H1000V625H0ZM'+g.replaceAll(' ','L')+'Z');dim.classList.add('on')
  const x=Math.min(Math.max(r.left+r.width/2-tip.offsetWidth/2,12),h.width-tip.offsetWidth-12)-h.left,y=r.top-h.top-tip.offsetHeight-10
  tip.style.translate=`${x}px ${i<13?r.bottom-h.top+12:y}px`;tip.classList.toggle('under',i<13);tip.classList.add('on')
}
const hide=()=>{tip.classList.remove('on');dim.classList.remove('on')}
const warm=new Map;let rest=0
function preload(i,low){
  for(const[k,m]of warm)if(k!==i&&!m.complete){m.src='';warm.delete(k)}
  if(!warm.has(i)){const m=new Image;m.fetchPriority=low?'low':'high';m.src=near(i);warm.set(i,m)}
}
const soon=i=>{clearTimeout(rest);rest=setTimeout(()=>preload(i),120)}
const small=new Image,pre=$('#g-pre').getContext('2d');small.onload=()=>{if(now>=0)sketch(now)}
const sketch=i=>{if(!small.src)small.src='assets/gates/gates-61.webp';pre.clearRect(0,0,120,80);if(small.naturalWidth)pre.drawImage(small,i%8*120,(i>>3)*80,120,80,0,0,120,80)}
addEventListener('load',()=>{small.src='assets/gates/gates-61.webp'})
function reveal(m,i){
  const then=()=>setTimeout(()=>{if(now===i&&dlg.open)preload((i+1)%61,true)},80)
  if(m.complete&&m.naturalWidth){m.style.opacity='';return then()}
  m.style.opacity=0
  m.decode().then(()=>{m.style.opacity='';if(motion)m.animate([{opacity:0},{opacity:1}],{duration:320,easing:'ease'});then()},()=>{})
}
doors.forEach((a,i)=>{
  a.addEventListener('pointerenter',e=>{if(e.pointerType==='mouse'){show(i);soon(i)}});a.addEventListener('pointerleave',()=>{clearTimeout(rest);hide()})
  a.addEventListener('focus',()=>{if(a.matches(':focus-visible')){show(i);soon(i)}});a.addEventListener('blur',hide)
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

let now=-1,aim=-1,turn=0,from=null;const cells=[...document.querySelectorAll('.map polygon')]
const OPEN=D.map((d,i)=>'s' in d?i:-1).filter(i=>i>=0),pips=[...document.querySelectorAll('.pips i')],seen=new Set
try{JSON.parse(sessionStorage.gates||'[]').forEach(i=>OPEN.includes(i)&&seen.add(i))}catch{}
function mark(i){
  if('s' in D[i]){seen.add(i);try{sessionStorage.gates=JSON.stringify([...seen])}catch{}}
  const all=seen.size===OPEN.length,go=$('#g-more');pips.forEach((e,k)=>{e.classList.toggle('lit',seen.has(OPEN[k]));e.classList.toggle('here',OPEN[k]===i)})
  $('#g-seen').textContent=all?'You have opened all 14 findings.':`${seen.size} of 14 findings opened`
  go.href=all?'#run':'guide.html#check-'+D[ahead(i)].id;go.querySelector('.t').textContent=all?'Run your own audit':'Next finding'
}
const ahead=i=>{const n=[...OPEN.filter(k=>k>i),...OPEN.filter(k=>k<=i)];return n.find(k=>!seen.has(k))??n[0]}
function fill(i){
  now=aim=i;cells.forEach((c,k)=>c.classList.toggle('now',k===i));const d=D[i],row=(t,v)=>`<dt>${t}</dt><dd>${v}</dd>`,s=$('#g-state')
  sketch(i);const m=$('#g-img');if(!m.src.endsWith(near(i))){m.fetchPriority='high';m.src=near(i)}reveal(m,i);s.className='s' in d?'tag hot':'tag'
  s.textContent=`Gate ${String(i+1).padStart(2,'0')}. `+('s' in d?`Open. ${d.s} finding in the sample.`:'Closed. No finding in this sample.')
  $('#g-title').textContent=d.p||d.q;$('#g-link').href='guide.html#check-'+d.id
  let h='s' in d?'':`<p class="note">${'That is not an all-clear. It means the sample report lists nothing here.'}</p>`,id=`<p class="gid"><span>${esc(d.t)}</span><code id="g-id">${d.id}</code></p>`;if(!('s' in d))h+=id
  if('s' in d)h=`<p class="why">${esc(d.k[0])}</p><dl class="act"><dt>In the sample</dt><dd>${esc(d.k[1])}</dd><dt>To close it</dt><dd>${esc(d.k[2])}</dd></dl>${id}<div class="proof"><p>Found in the sample</p>${d.a.map(v=>`<code>${esc(v)}</code>`).join('')}${d.id==='P-DcsyncPath'?'':`<p>What it read</p>${[...new Set(d.e.map(v=>v[1]))].map(v=>`<code>${esc(v)}</code>`).join('')}`}</div>`
  h+='<dl>'
  h+=row('What exactly it checks',esc(d.w))+row('s' in d?'Keep in mind':'Why it matters',esc(d.y))+row('s' in d?'Before you change it':'How to fix',esc(d.f))+row('How to verify',esc(d.v))
  if('s' in d)h+=row('In the second audit',d.r?'Still listed.':'No longer listed.')
  $('#g-body').innerHTML=h+`</dl><p class="deep"><a href="${d.m[0]}">Read more: ${esc(d.m[1])}</a></p>`;$('.sheet').scrollTop=0;mark(i);history.replaceState(null,'','#gate-'+d.id)
}
const rise=(n,y)=>[$('#g-state'),$('#g-title'),$('#g-body')].forEach((e,k)=>e.animate([{opacity:0,transform:`translateY(${y}px)`},{opacity:1,transform:'none'}],{duration:n,delay:k*45,easing:'cubic-bezier(.23,1,.32,1)',fill:'backwards'}))
async function step(by,still,to){
  const i=aim=to??(aim+by+61)%61,n=++turn,m=new Image;preload(i);m.fetchPriority='high';m.src=near(i);await wait(m.decode().catch(()=>{}),260)
  if(n!==turn||!dlg.open){if(!m.complete)m.src='';return}
  const old=$('#g-img');dlg.querySelectorAll('.was').forEach(e=>e.remove())
  m.id='g-img';m.className='pic';m.alt='';m.style.animation='none';old.replaceWith(m);if(!old.complete)old.src=''
  if(motion&&!still){old.removeAttribute('id');old.className='pic was';old.style.animation='none';m.after(old);old.animate([{opacity:1},{opacity:0}],{duration:280,easing:'ease',fill:'forwards'}).finished.then(()=>old.remove(),()=>old.remove())}
  fill(i);if(motion&&!still)rise(220,5)
}
const wait=(p,ms)=>Promise.race([p,new Promise(r=>setTimeout(r,ms))])
let busy=false
async function open(i,a){
  if(busy)return;busy=true;from=a;hide();preload(i)
  const img=new Image;img.src=near(i);const ready=img.decode().catch(()=>{})
  if(motion&&a&&stage.contains(a)){
    const b=box[i];stage.style.transformOrigin=`${(b.x+b.width/2)/10}% ${(b.y+b.height/2)/6.25}%`;stage.style.transform='scale(3.4)';root.classList.add('zoom')
    await Promise.all([new Promise(r=>setTimeout(r,400)),wait(ready,600)])
  }else await wait(ready,260)
  turn++;$('#g-img').style.animation='';fill(i);dlg.showModal();if(motion)rise(420,12);$('#g-title').focus();busy=false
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
$('#g-close').onclick=()=>dlg.close();$('#g-next').onclick=e=>step(1,!e.detail);$('#g-more').onclick=e=>{if(e.ctrlKey||e.metaKey||e.shiftKey)return;e.preventDefault();if(seen.size===OPEN.length){from=null;dlg.close();$('#run').scrollIntoView()}else step(0,!e.detail,ahead(aim))};$('#g-prev').onclick=e=>step(-1,!e.detail)
dlg.addEventListener('keydown',e=>{if(e.key==='ArrowRight')step(1,true);if(e.key==='ArrowLeft')step(-1,true)})
const deep=()=>{const i=location.hash.startsWith('#gate-')?D.findIndex(d=>'#gate-'+d.id===location.hash):-1;if(i>=0&&!dlg.open)open(i,doors[i].closest('none'))}
addEventListener('hashchange',deep);deep()

if(motion){
  const sec=$('.fix'),two=$('.stage.two'),steps=[...document.querySelectorAll('.step')],cut=$('.fix .proof'),first=$('.fix .near'),late=document.querySelectorAll('.late')
  const films=[[$('.film'),'shut',.08,.44],[$('.film2'),'close',.66,.86]].map(([v,n,a,b])=>({v,n,a,b,ok:false}))
  let t=0,want=0,run=false
  let asked=false
  const get=()=>{
    if(asked)return;asked=true
    films.forEach(async f=>{try{f.v.preload='auto';f.v.src=URL.createObjectURL(await(await fetch(`assets/gates/${f.n}.mp4`,{priority:'low'})).blob());f.v.addEventListener('loadeddata',()=>{f.ok=true;f.v.classList.add('live');go()},{once:true})}catch{}})
  }
  new IntersectionObserver((x,o)=>{if(x[0].isIntersecting){o.disconnect();get()}},{rootMargin:'-8px 0px'}).observe(sec)
  if(navigator.connection?.downlink>=5&&!navigator.connection.saveData)addEventListener('load',()=>setTimeout(get,4000))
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
if(motion)addEventListener('load',()=>{
  const start=async()=>{
    if(root.classList.contains('intro'))return setTimeout(start,300)
    if(!window.relight)await new Promise(r=>{const e=document.createElement('script');e.src='relight.js';e.onload=e.onerror=r;document.head.append(e)})
    const lamp=await window.relight?.($('.lamp'),$('.wall'),'assets/gates/relief.webp',innerWidth<901?{width:1100}:{width:1920,photo:2048});if(!lamp)return
    let hand=false,x=0,y=0,t0=0,seen=true
    const put=()=>{const r=stage.getBoundingClientRect();lamp.move((x-r.left)/r.width,(y-r.top)/r.height)}
    new IntersectionObserver(e=>{seen=e[0].isIntersecting;if(!seen)lamp.off()}).observe(hero)
    hero.addEventListener('pointermove',e=>{if(e.pointerType==='touch')return;hand=true;x=e.clientX;y=e.clientY;if(!root.classList.contains('zoom'))put()},{passive:true})
    hero.addEventListener('pointerleave',()=>{if(hand)lamp.off()});view.addEventListener('scroll',()=>{if(hand)put()},{passive:true})
    const walk=now=>{if(hand||!seen||dlg.open)return;t0||=now;const s=(now-t0)/1000,h=hero.clientHeight,w=hero.clientWidth;if(s>9)return lamp.off();x=w*(.5-.42*Math.cos(s*.75));y=h*(.56+.16*Math.sin(s*1.25));put();requestAnimationFrame(walk)}
    requestAnimationFrame(walk);hero.addEventListener('pointerup',e=>{if(e.pointerType==='touch'){hand=false;t0=0;requestAnimationFrame(walk)}})
  };start()
})
