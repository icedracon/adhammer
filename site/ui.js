{const calm=matchMedia('(prefers-reduced-motion: reduce)').matches
const say=document.createElement('p');say.className='say-ok';say.setAttribute('role','status')
const B=document.querySelectorAll('.copy');if(B.length)document.body.append(say)
for(const b of B){let t;const w=b.querySelector('span'),c=b.parentNode.querySelector('code')
  b.onclick=async()=>{let ok=true;try{await navigator.clipboard.writeText(c.textContent)}catch{ok=false;getSelection().selectAllChildren(c)}
    clearTimeout(t);b.classList.toggle('ok',ok);w.textContent=ok?'Copied':'Selected';say.textContent=ok?'Command copied':'Command selected. Copy it with your keyboard.'
    t=setTimeout(()=>{b.classList.remove('ok');w.textContent='Copy';say.textContent=''},1800)}}
if(!calm&&'IntersectionObserver'in window){const o=new IntersectionObserver(x=>x.forEach(e=>{if(e.isIntersecting){o.unobserve(e.target);e.target.classList.replace('wait','draw')}}),{rootMargin:'0px 0px -8% 0px'})
  for(const g of document.querySelectorAll('.gi'))if(g.getBoundingClientRect().top>innerHeight){g.classList.add('wait');o.observe(g)}
  addEventListener('animationend',e=>{if(e.animationName==='draw'&&e.target.closest('g'))setTimeout(()=>e.target.closest('.gi')?.classList.remove('draw'),300)})}}
