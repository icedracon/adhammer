let quietAt=0,travelling=false
export function handoff(active){travelling=active}
const defer=()=>{quietAt=performance.now()+160}
for(const type of ['wheel','touchmove','scroll'])addEventListener(type,defer,{passive:true,capture:true})
export const scrolling=()=>performance.now()<quietAt

export function whenIdle(work){
  function schedule(){
    if(document.hidden)document.addEventListener('visibilitychange',schedule,{once:true})
    else if(travelling)requestAnimationFrame(schedule)
    else if(scrolling())setTimeout(schedule,Math.ceil(quietAt-performance.now()))
    else if(window.requestIdleCallback)requestIdleCallback(run)
    else setTimeout(run,16)
  }
  function run(budget){
    if(document.hidden||travelling||scrolling()||budget&&budget.timeRemaining()<1)schedule()
    else work()
  }
  schedule()
}
export const idle=()=>new Promise(resolve=>whenIdle(resolve))
