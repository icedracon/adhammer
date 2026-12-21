import {lettering} from './lettering.js'

export function chapters(layer,still){
  const sections=[...document.querySelectorAll('.sheet')]
  const mobile=matchMedia('(max-width:760px)')
  lettering(still)
  let current=-2,frame=0
  function measure(){
    frame=0
    const h=innerHeight
    const top=sections.map(s=>s.getBoundingClientRect().top)
    let i=top.findLastIndex(value=>value<h*(mobile.matches?.55:.5))
    if(scrollY+h>=document.documentElement.scrollHeight-2)i=sections.length-1
    if(i===current)return
    const section=sections[i]
    sections[current]?.classList.remove('is-current')
    current=i
    section?.classList.add('is-current')
    layer.dataset.chapter=section?.id||''
    layer.hidden=!section
    layer.toggleAttribute('data-book',!!section)
    window.dispatchEvent(new CustomEvent('ad:chapter',{detail:{id:section?.id,instant:still()}}))
  }
  function queue(){if(!frame)frame=requestAnimationFrame(measure)}
  const resize=new ResizeObserver(queue)
  for(const s of sections)resize.observe(s)
  addEventListener('scroll',queue,{passive:true})
  addEventListener('resize',queue)
  addEventListener('pageshow',queue)
  measure()
}
