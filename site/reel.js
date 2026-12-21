import {idle} from './idle.js'

class Slot {
  constructor(){
    const v=this.video=document.createElement('video')
    v.preload='auto'
    v.muted=v.playsInline=v.disablePictureInPicture=true
  }
  load(name,signal){
    const v=this.video
    this.frame=-1
    return new Promise((resolve,reject)=>{
      let token,rewinding=false
      const fail=()=>reject(v.error||Error('No first frame'))
      const frame=(_,meta)=>{
        if(signal.aborted)return
        this.frame=Math.round(meta.mediaTime*24)
        // A paused poster alone can leave the first six presentations coalesced.
        if(!rewinding&&this.frame>=8){
          rewinding=true
          v.pause()
          v.currentTime=0
        }else if(rewinding&&!this.frame)resolve()
        token=v.requestVideoFrameCallback(frame)
      }
      signal.addEventListener('abort',()=>{
        v.onloadeddata=v.onerror=null
        if(token!=null)v.cancelVideoFrameCallback(token)
        v.pause()
        reject(signal.reason)
      },{once:true})
      v.onerror=fail
      v.src='media/'+name+'.mp4'
      if(v.requestVideoFrameCallback){
        token=v.requestVideoFrameCallback(frame)
        v.play().catch(reject)
      }else v.onloadeddata=()=>{this.frame=0;resolve()}
    })
  }
  current(){
    const v=this.video
    return v.requestVideoFrameCallback?this.frame:Math.floor(v.currentTime*24)
  }
}

export class Reel {
  constructor(){
    this.slots=[new Slot(),new Slot()]
    document.addEventListener('visibilitychange',()=>{
      if(!this.playing)return
      const {part,signal}=this.playing
      if(signal.aborted)return
      if(document.hidden)this.slots[part].video.pause()
      else this.play(part,signal)
    })
  }
  async load(names,draw,signal){
    this.refresh=draw.prime
    await Promise.all(this.slots.map(async(slot,i)=>{
      await idle()
      signal.throwIfAborted()
      await slot.load(names[i],signal)
      slot.video.onerror=()=>this.failed=true
      await idle()
      signal.throwIfAborted()
      draw.prime?.(slot.video,i)
    }))
  }
  play(part,signal){
    this.playing={part,signal}
    this.slots[part].video.play().catch(()=>{
      if(!signal.aborted&&!document.hidden)this.failed=true
    })
  }
  pause(part){
    this.playing=null
    this.slots[part].video.pause()
  }
  current(part){
    const slot=this.slots[part],playing=this.playing
    const frame=slot.current()
    // After a long pause Chrome can batch six callbacks unless the playing surface has a consumer.
    if(!frame&&playing?.part===part&&slot.video.currentTime>=(playing.next??.022)){
      playing.next=slot.video.currentTime+.012
      this.refresh?.(slot.video,part)
    }
    return frame
  }
  image(part){
    return this.slots[part].video
  }
}
