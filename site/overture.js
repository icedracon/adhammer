const smooth = t => t*t*(3-2*t)

export function overture(still) {
  const follow = document.getElementById('follow')
  const alice = document.querySelector('#nodes circle')
  let cancel

  follow.addEventListener('click', event => {
    if (cancel) return cancel()
    if (still() || event.detail > 1) return

    const {left,bottom} = follow.getBoundingClientRect()
    const start = performance.now()
    const rail = Math.min(24,left*.42)
    const spark = document.createElement('span')
    const tail = document.createElement('span')
    spark.id = 'overture'
    spark.setAttribute('aria-hidden','true')
    spark.style.cssText = `
      position:fixed; left:-3px; top:-3px; z-index:4; pointer-events:none;
      width:6px; height:6px; border-radius:50%;
      background:radial-gradient(#fff9dd 12%,#ffcd59 45%,#ff9900 78%);
      box-shadow:0 0 5px #ffb329,0 0 12px #ff920099`
    tail.style.cssText = `
      position:absolute; right:50%; top:1.5px; height:3px; width:32px;
      transform-origin:right center; clip-path:polygon(0 50%,100% 0,100% 100%);
      background:linear-gradient(90deg,transparent,#ffa61799 60%,#ffda77)`
    spark.append(tail)
    document.body.append(spark)

    let frame
    const listeners = new AbortController()
    const options = {capture:true,signal:listeners.signal}
    cancel = () => {
      cancelAnimationFrame(frame)
      listeners.abort()
      spark.remove()
      cancel = null
    }
    // Once the hero is inert, a second tap or Enter can land outside the button.
    document.addEventListener('pointerdown', e => {
      if (!follow.contains(e.target)) cancel()
    }, options)
    document.addEventListener('keydown', e => {
      if (!follow.contains(e.target) && (e.key === 'Enter' || e.key === ' ')) cancel()
    }, options)
    document.addEventListener('visibilitychange',cancel,options)

    function draw(now) {
      const elapsed = Math.max(0,now-start)
      if (still() || elapsed >= 400) return cancel()
      const matrix = alice.getScreenCTM()
      if (!matrix) return cancel()
      const end = new DOMPoint(alice.cx.animVal.value,alice.cy.animVal.value).matrixTransform(matrix)
      const up = end.y < bottom
      const turn = up ? .68 : .4
      // Stay in the left gutter past the mobile headline or the desktop command.
      function position(ms) {
        const t = Math.min(1,Math.max(0,ms/360))
        const out = Math.max(0,1-4*t)
        const into = smooth(Math.max(0,(t-turn)/(1-turn)))
        const x = rail + (left+2-rail)*out*out + (end.x-rail)*into
        const y = bottom-2 + (end.y-bottom+2)*smooth(t) + (up ? 0 : 105*t*t*(1-t))
        return {x,y}
      }
      const {x,y} = position(elapsed)
      const prev = position(elapsed-28)
      const dx = x-prev.x, dy = y-prev.y
      spark.style.transform = `translate3d(${x}px,${y}px,0)`
      tail.style.transform = `rotate(${Math.atan2(dy,dx)}rad) scaleX(${Math.min(1,Math.hypot(dx,dy)/32)})`
      spark.style.opacity = Math.min(1,(400-elapsed)/70)
      frame = requestAnimationFrame(draw)
    }
    draw(start)
  })
}
