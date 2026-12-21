import {whenIdle} from './idle.js'

export class Track {
  constructor(failed,planes){
    this.failed=failed
    this.planes=planes
    this.dataset={}
    this.clear()
  }
  clear(){
    this.worker?.terminate()
    this.worker=null
    for(const frame of this.frames||[])frame?.close?.()
    this.frames=[]
    this.currentTime=this.duration=this.released=0
    this.paused=true
    this.ended=false
    delete this.dataset.clip
  }
  load(kind,file,expand){
    if(this.dataset.clip||!this.worker)this.configure(kind)
    this.dataset.clip=kind
    this.expand=expand
    this.currentSrc=new URL('media/'+file+'.webm',document.baseURI).href
    this.loop=kind==='idle'||kind==='sleep'
    this.playbackRate=1
    this.worker.postMessage({clip:file.slice(0,-2)})
  }
  configure(kind){
    this.clear()
    const worker=this.worker=new Worker(new URL('./frames.js',import.meta.url))
    worker.onerror=()=>{if(this.worker===worker)this.failed()}
    worker.onmessage=async({data})=>{
      if(this.worker!==worker){data.frame?.close();return}
      if(data.pixels){
        this.frames[Math.round(data.time*24/1e6)]=data.pixels
      }else if(data.frame){
        this.frames[Math.round(data.frame.timestamp*24/1e6)]=data.frame
      }else if(data.more!=null){
        if(data.count)this.duration=data.count/24
        if(this.expand&&data.more>=6){
          const expand=this.expand
          this.expand=null
          await expand
          if(this.worker!==worker)return
        }
        whenIdle(()=>{
          if(this.worker===worker)worker.postMessage({packet:data.more})
        })
      }else if(data.done&&this.frames.length===Math.round(this.duration*24)){
        worker.terminate()
        this.worker=null
      }else this.failed()
    }
    worker.postMessage({planes:this.planes,codec:kind==='fall'?'vp09.00.31.08':'av01.0.04M.08'})
  }
  get index(){return Math.min(Math.round(this.duration*24)-1,Math.floor(this.currentTime*24+.0001))}
  get image(){return this.frames[this.index]}
  get readyState(){return this.image?2:0}
  get seeking(){return !this.image}
  pause(){this.paused=true}
  play(){this.paused=false;return Promise.resolve()}
  tick(dt){
    if(this.paused||!this.image)return
    const prev=this.currentTime,t=prev+dt*this.playbackRate/1000
    if(t+1e-6>=this.duration&&!this.loop){
      this.currentTime=this.duration
      this.ended=this.paused=true
    }else this.currentTime=t+1e-8>=this.duration?Math.max(0,t-this.duration):t
    if(!this.image){
      this.currentTime=prev
      this.ended=this.paused=false
    }
    if(!this.loop)while(this.released<this.index){
      this.frames[this.released]?.close?.()
      this.frames[this.released++]=null
    }
  }
}
