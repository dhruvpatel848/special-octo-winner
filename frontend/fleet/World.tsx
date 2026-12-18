import {useEffect,useRef} from 'react'
declare const HAS_GSAP:boolean
const modules=import.meta.glob<{animate:(el:SVGSVGElement)=>()=>void}>('./motion.js')
export function World(){
 const ref=useRef<SVGSVGElement>(null)
 useEffect(()=>{
  const scene=ref.current!
  const media=matchMedia('(prefers-reduced-motion: reduce)')
  let stop=()=>{}, version=0
  function setup(){
   stop()
   const current=++version
   if(media.matches)return
   function native(){
    const move=()=>{scene.style.transform='scale('+(1+Math.min(.32,scrollY/innerHeight*.45))+')'}
    move()
    addEventListener('scroll',move)
    stop=()=>{removeEventListener('scroll',move);scene.style.transform=''}
   }
   if(HAS_GSAP)modules['./motion.js']().then(m=>{if(version===current)stop=m.animate(scene)}).catch(()=>{if(version===current)native()})
   else native()
  }
  setup()
  media.addEventListener('change',setup)
  return ()=>{version++;stop();media.removeEventListener('change',setup)}
 },[])
 return <svg ref={ref} viewBox="-350 -310 700 620" aria-hidden="true">
 <defs>
 <linearGradient id="plate" x2="1" y2="1"><stop stopColor="#376ba6"/><stop offset=".5" stopColor="#112f57"/><stop offset="1" stopColor="#1762a1"/></linearGradient>
 <linearGradient id="side"><stop stopColor="#299ddd"/><stop offset=".5" stopColor="#11315e"/><stop offset="1" stopColor="#438ceb"/></linearGradient>
 <pattern id="mesh" width="40" height="22" patternUnits="userSpaceOnUse"><path d="M0 11 20 0 40 11 20 22Z" fill="none" stroke="#97eaff" strokeOpacity=".22"/></pattern>
 <filter id="halo" x="-70%" y="-70%" width="240%" height="240%"><feGaussianBlur stdDeviation="9"/></filter>
 </defs>
 <rect x="-350" y="-310" width="700" height="620" fill="url(#mesh)" opacity=".4"/>
 {[100,25,-50].map((y,i)=><g key={y} transform={'translate(0 '+y+')'}>
 <g className="layer" strokeLinejoin="round">
 <path d="M-215 0 0 118 215 0" stroke="#24ddff" strokeWidth="14" filter="url(#halo)"/>
 <path d="M-215 0v17L0 135 215 17V0" fill="url(#side)" stroke="#6fc5ff"/>
 <path d="M-215 0 0 -118 215 0 0 118Z" fill="url(#plate)" stroke="#97eaff" strokeWidth="2"/>
 <path d="M-215 0 0 -118 215 0 0 118Z" fill="url(#mesh)"/>
 <path d="M-180 0 0 -99 180 0 0 99Z" fill="none" stroke="#51e7ff" strokeDasharray="4 6"/>
 {[1,2,3,4].map(j=><circle key={j} cx={j*11} cy={125-j*6} r="2.4" fill="#79ffdc"/>)}
 {i===2&&<g transform="translate(0 -85)"><path d="M0 -82Q35 -55 82 -49V5Q80 72 0 110Q-80 72 -82 5V-49Q-35 -55 0 -82" fill="#0d3769" stroke="#75eaff" strokeWidth="5"/><path d="M-34 7 -8 34 41 -20" stroke="#69f7dd" fill="none" strokeWidth="12" strokeLinecap="round"/></g>}
 </g></g>)}
 </svg>
}
