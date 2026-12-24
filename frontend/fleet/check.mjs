import { chromium, expect } from '@playwright/test'
import {readFile} from 'node:fs/promises'
const browser=await chromium.launch()
try{
for (const width of [1440,375]){
 const page=await browser.newPage({viewport:{width,height:850}})
 page.setDefaultTimeout(4000)
 const errors=[]
 page.on('pageerror',e=>errors.push(e.message))
 const now=Date.now()/1000
 await page.route('http://localhost/**',async route=>{
  const url=new URL(route.request().url())
  const path=url.pathname
  if(path==='/coverage')return route.fulfill({json:['prod','stage'].map(project=>({project,workspace:'Operations',success:now,assets:10000,findings:1,stale:false}))})
  if(path.endsWith('/exposures'))return route.fulfill({json:{
   snapshot:now,stale:false,counts:{candidate:1,no_longer_observed:0},next:null,
   items:[{id:'obs-1',asset:'ops-vm',rule:'public-admin',owner:'operations',ports:[22],
    status:'candidate',effective_access:'unknown',first_seen:now,last_seen:now,changed_at:now,reopened:1}]
  }})
  if(path.endsWith('/obs-1/history'))return route.fulfill({json:{
   snapshot:now,stale:false,items:[{at:now,event:'reopened',ports:[22]}],next:null
  }})
  if(path.startsWith('/projects/'))return route.fulfill({json:{snapshot:now,items:[{id:'123',hostname:url.searchParams.get('after')?'vm-2':'vm-1',gap:'missing_owner_label'}],next:'123'}})
  const file=path==='/'?'/index.html':path
  await route.fulfill({body:await readFile('dist-fleet'+file),contentType:file.endsWith('.html')?'text/html':file.endsWith('.css')?'text/css':'text/javascript'})
 })
 await page.goto('http://localhost/')
 const fits=async()=>expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBeTruthy()
 await fits()
 await page.getByLabel('Workspace token').fill('test')
 await page.getByText('Continue').click()
 await page.getByText('20,000').waitFor()
 await fits()
 await page.getByText('prod',{exact:true}).click()
 await page.getByText('vm-1').click()
 await page.getByLabel('Close').click()
 await page.getByText('Next').click()
 await page.getByText('vm-2').waitFor()
 await fits()
 await page.getByRole('button',{name:'Findings'}).click()
 await page.getByText('missing owner label').waitFor()
 await page.getByRole('button',{name:'Exposures'}).click()
 await page.getByRole('button',{name:'ops-vm'}).click()
 await expect(page.getByRole('dialog',{name:'Exposure evidence'})).toBeVisible()
 await expect(page.getByText('Match reappeared')).toBeVisible()
 await page.getByLabel('Close').click()
 await fits()
 await page.getByText('Sign out').click()
 await page.getByText('Continue').waitFor()
 expect(errors).toEqual([])
 console.log(width,'passed')
 await page.close()
}
}finally{await browser.close()}
