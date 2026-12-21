let video,packets,bytes,planar
const copies=new Set()
async function output(frame){
  if(!planar){postMessage({frame},[frame]);return}
  try{
    if(frame.format!=='I420')throw Error('Expected planar 4:2:0')
    const time=frame.timestamp
    const rect={x:frame.displayWidth-832,y:0,width:832,height:720}
    const pixels=new Uint8Array(832*720*3/2)
    await frame.copyTo(pixels,{rect})
    postMessage({pixels,time},[pixels.buffer])
  }finally{frame.close()}
}
const background=fn=>self.scheduler?.postTask
  ? scheduler.postTask(fn,{priority:'background'})
  : new Promise(resolve=>setTimeout(resolve,0)).then(fn)

async function step({sheet,clip,codec,packet,planes}){
  if(sheet){
    const image=await createImageBitmap(sheet)
    postMessage({image},[image])
  }else if(codec){
    planar=planes
    video=new VideoDecoder({
      output(frame){
        const copy=output(frame).catch(()=>postMessage({error:true}))
        copies.add(copy)
        copy.then(()=>copies.delete(copy))
      },
      error(){postMessage({error:true})}
    })
    video.configure({codec,hardwareAcceleration:'prefer-software',optimizeForLatency:true})
  }else if(clip){
    const load=async(path,type)=>{
      const response=await fetch('media/'+path,{priority:'low'})
      if(!response.ok)throw Error(path)
      return response[type]()
    }
    ;[bytes,packets]=await Promise.all([load(clip+'-a.webm','arrayBuffer'),load(clip+'.json','json')])
    postMessage({more:0,count:packets.length})
  }else{
    for(let i=0;i<3&&packet<packets.length&&video.decodeQueueSize<4;i++){
      const [pos,size,key]=packets[packet]
      video.decode(new EncodedVideoChunk({type:key?'key':'delta',timestamp:Math.round(packet*1e6/24),
        data:new Uint8Array(bytes,pos,size)}))
      packet++
    }
    if(packet<packets.length)postMessage({more:packet})
    else {
      await video.flush()
      await Promise.all(copies)
      video.close()
      bytes=packets=video=null
      postMessage({done:true})
    }
  }
}
self.onmessage=({data})=>background(()=>step(data)).catch(()=>postMessage({error:true}))
