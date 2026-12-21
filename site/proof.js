export function proof(still){
  const trigger=document.querySelector('#scan-path strong')
  if(!trigger||document.getElementById('path-proof'))return
  const dialog=document.createElement('dialog')
  dialog.id='path-proof'
  dialog.setAttribute('aria-labelledby','proof-title')
  dialog.setAttribute('aria-describedby','proof-scan')
  dialog.setAttribute('closedby','any')
  dialog.innerHTML=`
    <div>
      <p id="proof-scan">Selected scan <span></span></p>
      <button type="button" autofocus>Close</button>
    </div>
    <h2 id="proof-title"></h2>
    <section id="proof-source" aria-label="Sample path comparison">
      <div class="proof-row" data-scan="original">
        <b>Original</b>
        <code>Helpdesk had AddMember on IT-Ops.</code>
        <span>IT-Ops was a member of Domain Admins.</span>
        <a href="sample/original.html#path-links">View original report</a>
      </div>
      <div class="proof-row" data-scan="rescan">
        <b>Rescan</b>
        <code>The Helpdesk → IT-Ops link is absent.</code>
        <span>IT-Ops remains a member of Domain Admins.</span>
        <a href="sample/rescan.html#path-links">View rescan report</a>
      </div>
    </section>`
  document.body.append(dialog)
  // A cold history restore can precede the dynamic dialog and the final font metrics.
  document.addEventListener('click',e=>{
    const a=e.target.closest('a[href^="sample/"]')
    if(!a||e.defaultPrevented||e.button!==0||e.metaKey||e.ctrlKey||e.altKey||e.shiftKey||a.target||a.hasAttribute('download'))return
    const links=[...document.querySelectorAll('a[href^="sample/"]')]
    history.replaceState({...history.state,reportReturn:{
      link:links.indexOf(a),dialog:dialog.contains(a),original:document.getElementById('fix').classList.contains('original')
    }},'')
  })
  function restoreReport(){
    const state=history.state
    if(!state?.reportReturn)return
    const {reportReturn:back,...rest}=state
    history.replaceState(rest,'')
    if(back.original)document.querySelector('#scan-view button:first-child')?.click()
    if(dialog.open)dialog.close()
    const node=back.dialog?trigger:document.querySelectorAll('a[href^="sample/"]')[back.link]
    if(!node)return
    const position=()=>{
      if(!back.dialog&&document.activeElement!==document.body&&document.activeElement!==node)return
      const r=node.getBoundingClientRect()
      if(r.top<0||r.bottom>innerHeight)node.scrollIntoView({block:'center',behavior:'instant'})
      node.focus({preventScroll:true})
    }
    position()
    requestAnimationFrame(position)
  }
  addEventListener('pageshow',restoreReport)
  if(document.readyState==='complete'&&performance.getEntriesByType('navigation')[0]?.type==='back_forward')queueMicrotask(restoreReport)
  const rows=dialog.querySelectorAll('.proof-row')
  dialog.querySelector('button').addEventListener('click',()=>dialog.close())
  dialog.addEventListener('close',()=>{
    if(!dialog.open&&document.activeElement===document.body)trigger.focus({preventScroll:true})
  })

  trigger.tabIndex=0
  trigger.setAttribute('role','button')
  trigger.setAttribute('aria-haspopup','dialog')
  trigger.setAttribute('aria-controls',dialog.id)
  trigger.setAttribute('aria-description','Compare the original scan and rescan')
  trigger.addEventListener('click',()=>{
    if(dialog.open)return
    const scan=document.querySelector('#scan-view [aria-pressed=true]').textContent.trim()
    dialog.querySelector('#proof-scan span').textContent=scan
    dialog.querySelector('#proof-title').textContent=scan==='Rescan'?'Alice’s path is absent from the rescan.':'How Alice could reach Domain Admins'
    for(const row of rows){
      if(row.dataset.scan===scan.toLowerCase())row.setAttribute('aria-current','true')
      else row.removeAttribute('aria-current')
    }
    dialog.classList.toggle('still',still())
    trigger.focus({preventScroll:true})
    dialog.showModal()
    dialog.scrollTop=0
  })
  trigger.addEventListener('keydown',event=>{
    if(event.key!=='Enter'&&event.key!==' ')return
    event.preventDefault()
    if(event.key==='Enter'&&!event.repeat)trigger.click()
  })
  trigger.addEventListener('keyup',event=>{
    if(event.key===' ')trigger.click()
  })
}
