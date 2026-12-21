import {chapters} from './chapters.js'
import {cinema} from './cinema.js'

export function ambient(scene,still){
  const layer=document.getElementById('ambient')
  const plate=document.getElementById('plate')
  const greet=document.getElementById('greet')
  const breathe=document.getElementById('breathe')
  chapters(layer,still)
  const actor=cinema(still)
  plate.src='media/a.webp'
  function refresh(){
    const on=!still()&&actor.ready
    greet.hidden=!on
    breathe.hidden=!on||scene.dataset.stage!=='0'
    document.getElementById('forms').dataset.loaded=on?'yes':'poster'
  }
  new MutationObserver(refresh).observe(document.documentElement,{attributeFilter:['class']})
  new MutationObserver(refresh).observe(scene,{attributeFilter:['data-stage']})
  for(const button of [greet,breathe])button.setAttribute('aria-label','Call the dragon')
  greet.onclick=actor.greet
  addEventListener('ad:motion',refresh)
  refresh()
  return {refresh,greet:actor.greet,get ready(){return actor.ready}}
}
