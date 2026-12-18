import {gsap} from 'gsap'
import {ScrollTrigger} from 'gsap/ScrollTrigger'
gsap.registerPlugin(ScrollTrigger)
export function animate(scene){
  const context = gsap.context(()=>{
    gsap.from('.layer',{y:24,opacity:0,stagger:.09,duration:.65,ease:'power2.out'})
    gsap.to(scene,{scale:1.34,yPercent:-9, ease:'none',scrollTrigger:{
      trigger:'.welcome',start:'top top',end:'bottom bottom',scrub:.4
    }})
  },scene)
  return ()=>context.revert()
}
