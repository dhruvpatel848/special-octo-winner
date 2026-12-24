import {useEffect,useRef,useState} from 'react'
import {createRoot} from 'react-dom/client'
import {Layers,ScanLine,Server,LogOut,RefreshCw,ArrowRight,ArrowDown,Search,ChevronRight,X,Cloud,KeyRound} from 'lucide-react'
import {World} from './World'
import './style.css'

type Project={workspace:string;project:string;success:number|null;stale:boolean;assets:number|null;findings:number|null;error:string|null}
type Item={id:string;hostname?:string;asset_type?:string;criticality?:string;ip?:string;title?:string;gap?:string;asset_id?:string}
type Page={snapshot:number;items:Item[];next:string|null;stale:boolean}
type Exposure={
 id:string;asset:string;rule:string;owner:string|null;ports:number[];
 status:'candidate'|'no_longer_observed';effective_access:'unknown';
 first_seen:number;last_seen:number;changed_at:number;reopened:number
}
type ExposurePage={
 snapshot:number|null;stale:boolean;items:Exposure[];next:string|null;
 counts:Record<Exposure['status'],number>
}
type ExposureEvent={at:number;event:'observed'|'reopened'|'no_longer_observed';ports:number[]}
type ExposureHistory={stale:boolean;items:ExposureEvent[];next:number|null}
const date=(t:number|null)=>t?new Date(t*1000).toLocaleString():'Awaiting scan'
const fmt=(n:number)=>n.toLocaleString()
const brand=<strong className="brand"><picture><source media="(prefers-reduced-motion:reduce)" srcSet="/favicon.svg#still"/><img src="/favicon.svg" width="32" height="32" alt=""/></picture> Emberwatch</strong>
async function read<T,>(path:string,token:string,signal?:AbortSignal):Promise<T>{
 const r=await fetch(path,{headers:{Authorization:'Bearer '+token},signal,cache:'no-store'})
 if(!r.ok)throw Error([401,403].includes(r.status)?'Access denied. Check your workspace token.':
  r.status===409?'Snapshot changed. Return to the first page.':'Unable to load fleet data. Try again.')
 return r.json()
}
function App(){
 const [session,set]=useState<{token:string;projects:Project[]}>()
 const [error,fail]=useState('')
 const [busy,wait]=useState(false)
 if(session)return <Dashboard {...session} logout={()=>set(undefined)}/>
 return <main className="welcome">
 <aside><div>{brand}<World/><small>GOOGLE CLOUD &nbsp; / &nbsp; COMPUTE ENGINE</small></div></aside>
 <div className="intro">
 <section><form onSubmit={async e=>{
  e.preventDefault()
  const token=String(new FormData(e.currentTarget).get('token')).trim()
  wait(true);fail('')
  try{const projects=await read<Project[]>('/coverage',token)
   if(!projects.length)throw Error('No projects assigned.')
   set({token,projects});window.scrollTo(0,0)
  }catch(err){fail((err as Error).message)}finally{wait(false)}
 }}>
 <div className="mobile">{brand}</div>
 <small><Cloud/> GCP SECURITY CONSOLE</small>
 <h1>Open your workspace</h1><p>Review asset coverage and security findings across your Google Cloud projects.</p>
 <label htmlFor="token">Workspace token</label>
 <div className="field"><KeyRound/><input required name="token" id="token" type="password" autoComplete="current-password" placeholder="Enter access token"/></div>
 {error&&<p role="alert">{error}</p>}
 <button disabled={busy} className="primary">{busy?'Connecting…':'Continue'} <ArrowRight/></button>
 <p className="note">Ask your administrator for a token. Signing out or reloading clears your session.</p>
 </form><a href="#scope">Monitoring scope <ArrowDown/></a></section>
 <article id="scope"><small>MONITORING SCOPE</small><h2>What Emberwatch checks</h2>
 <h3>Compute inventory</h3><p>Review VMs, networks and subnets in assigned projects. Each scan replaces the last complete snapshot.</p>
 <h3>Potential exposure</h3><p>Inspect public ingress rule matches and ownership gaps. Confirm effective reachability before responding.</p>
 <h3>Read-only access</h3><p>The console reports findings without changing your infrastructure.</p>
 <a href="#token">Back to sign in</a></article>
 </div></main>
}
function Dashboard({token,projects,logout}:{token:string;projects:Project[];logout:()=>void}){
 const [ps,set]=useState(projects)
 const [project,choose]=useState('')
 const [tab,tabTo]=useState('Projects')
 const [tick,bump]=useState(0)
 const [error,fail]=useState('')
 const [loading,spin]=useState(false)
 const [filter,search]=useState('')
 useEffect(()=>{
  const c=new AbortController()
  spin(true)
  read<Project[]>('/coverage',token,c.signal).then(rows=>{
   if(!rows.length||rows[0].workspace!==projects[0].workspace){logout();return}
   set(rows);fail('')
  }).catch(e=>{if(!c.signal.aborted){if(e.message.startsWith('Access denied'))logout();else fail('Refresh failed. Displayed data may be stale.')}}).finally(()=>{if(!c.signal.aborted)spin(false)})
  const timer=setTimeout(()=>bump(n=>n+1),60000)
  return ()=>{c.abort();clearTimeout(timer)}
 },[tick,token])
 const selected=ps.find(p=>p.project===project)
 const open=(p:Project,t:string)=>{choose(p.project);tabTo(t)}
 const stale=ps.filter(p=>p.stale).length
 const total=(key:'assets'|'findings')=>ps.some(p=>p.success)?fmt(ps.reduce((n,p)=>n+(p[key]??0),0)):'—'
 return <><header>{brand}<span>{ps[0].workspace}</span><button onClick={logout}><LogOut/> Sign out</button></header>
 <main className="shell"><small><Cloud/> GOOGLE CLOUD</small>
 <div className="row"><h1>Fleet overview</h1><button disabled={loading} onClick={()=>bump(n=>n+1)}><RefreshCw/> {loading?'Refreshing…':'Refresh'}</button></div>
 {error&&<p role="alert">{error}</p>}
 <div className="stats">{[['Projects',fmt(ps.length),Layers],['Assets',total('assets'),Server],['Findings',total('findings'),ScanLine]].map(([title,value,Icon])=><div key={String(title)}><Icon/>{String(title)}<b>{String(value)}</b></div>)}</div>
 <p className={stale?'warn':'ok'}>{stale?stale+' of '+ps.length+' projects pending or stale. Totals include last complete scans only.':'All project snapshots current'}</p>
 <nav>{['Projects','Exposures','Assets','Findings'].map(t=><button key={t} aria-pressed={tab===t} onClick={()=>open(selected??ps[0],t)}>{t}</button>)}</nav>
 {tab==='Projects'?<>
 <Filter value={filter} set={search} placeholder="Search projects"/>
 <div className="table"><table><thead><tr>{['Project','Coverage','Last complete scan','Assets','Findings'].map(h=><th key={h}>{h}</th>)}</tr></thead><tbody>
 {ps.filter(p=>p.project.includes(filter.toLowerCase())).map(p=><tr key={p.project}>
 <td><button onClick={()=>open(p,'Assets')}>{p.project}<ChevronRight/></button></td>
 <td className={p.stale?'warn':'ok'}>{p.error?'Scan failed':!p.success?'Pending':p.stale?'Stale':'Current'}{p.error&&<div>{p.error}</div>}</td><td>{date(p.success)}</td>
 {(['Assets','Findings'] as const).map(t=><td key={t}><button onClick={()=>open(p,t)}>{p[t==='Assets'?'assets':'findings']??'—'}</button></td>)}</tr>)}
 </tbody></table>{!ps.some(p=>p.project.includes(filter.toLowerCase()))&&<p>No matching projects.</p>}</div></>:<>
 <select aria-label="Project" value={project} onChange={e=>choose(e.target.value)}>{ps.map(p=><option key={p.project}>{p.project}</option>)}</select>
 {tab==='Exposures'?<Exposures key={project} token={token} project={project} tick={tick}/>:
  selected?.success?<Records key={project+tab+selected.success} token={token} project={project} tab={tab} tick={tick}/>:<p>No complete snapshot available.</p>}</>}
 </main></>
}
function Filter({value,set,placeholder}:{value:string;set:(v:string)=>void;placeholder:string}){
 return <div className="field"><Search/><input type="search" aria-label={placeholder} maxLength={128} placeholder={placeholder} value={value} onChange={e=>set(e.target.value)}/></div>
}
const exposureStatus={candidate:'Configuration match',no_longer_observed:'Match no longer observed'}
const exposureEvent={observed:'Configuration observed',reopened:'Match reappeared',no_longer_observed:'Match no longer observed'}
function Exposures({token,project,tick}:{token:string;project:string;tick:number}){
 const path='/projects/'+encodeURIComponent(project)+'/exposures'
 const [page,show]=useState<ExposurePage>()
 const [cursor,move]=useState({after:'',snapshot:null as number|null})
 const [pending,wait]=useState(true)
 const [error,fail]=useState('')
 const [selected,inspect]=useState<Exposure>()
 const [events,setEvents]=useState<ExposureHistory>()
 const [eventCursor,moveEvent]=useState<number>(0)
 const [eventError,failEvent]=useState('')
 const dialog=useRef<HTMLDialogElement>(null)
 useEffect(()=>{
  const controller=new AbortController()
  const params=new URLSearchParams({after:cursor.after,limit:'50'})
  if(cursor.snapshot!==null)params.set('snapshot',String(cursor.snapshot))
  wait(true)
  fail('')
  read<ExposurePage>(path+'?'+params,token,controller.signal)
   .then(result=>{if(!controller.signal.aborted)show(result)})
   .catch(e=>{if(!controller.signal.aborted)fail(e.message)})
   .finally(()=>{if(!controller.signal.aborted)wait(false)})
  return ()=>controller.abort()
 },[cursor,path,tick,token])
 useEffect(()=>{
  if(!selected||page?.snapshot==null)return
  const controller=new AbortController()
  const params=new URLSearchParams({snapshot:String(page.snapshot),after:String(eventCursor),limit:'25'})
  failEvent('')
  read<ExposureHistory>(path+'/'+selected.id+'/history?'+params,token,controller.signal)
   .then(result=>{if(!controller.signal.aborted)setEvents(result)})
   .catch(e=>{if(!controller.signal.aborted)failEvent(e.message)})
  return ()=>controller.abort()
 },[eventCursor,page?.snapshot,path,selected,token])
 function view(item:Exposure){
  inspect(item)
  setEvents(undefined)
  moveEvent(0)
  dialog.current?.showModal()
 }
 const first=()=>move({after:'',snapshot:null})
 return <section className="exposures" aria-label="Public administration exposure">
  <h2>Public administration exposure</h2>
  <p>Reviews public IPv4 rules for SSH and RDP on running VMs with external IPv4. Effective access requires separate verification.</p>
  <p className={page?.stale?'warn':''}>{page?.snapshot==null?'No complete exposure snapshot yet.':
   (page.stale?'Stale snapshot':'Complete snapshot')+' · '+date(page.snapshot)}</p>
  {error&&<p role="alert">{error}</p>}
  {pending&&<p role="status">Loading exposure observations…</p>}
  {page?.snapshot!=null&&<>
   <div className="stats">
    <div>Configuration matches<b>{fmt(page.counts.candidate)}</b></div>
    <div>Matches no longer observed<b>{fmt(page.counts.no_longer_observed)}</b></div>
   </div>
   <div className="table"><table><thead><tr>{['Workload','Rule','TCP ports','Observation'].map(h=><th key={h}>{h}</th>)}</tr></thead>
    <tbody>{page.items.map(item=><tr key={item.id}>
     <td><button onClick={()=>view(item)}>{item.asset}<ChevronRight/></button></td>
     <td>{item.rule}</td><td>{item.ports.join(', ')}</td><td>{exposureStatus[item.status]}</td>
    </tr>)}</tbody>
   </table>{!page.items.length&&<p>No matching configurations in this observation scope.</p>}</div>
   <footer><button disabled={pending||!cursor.after} onClick={first}>First page</button>
    <button disabled={pending||!!error||!page.next} onClick={()=>move({after:page.next!,snapshot:page.snapshot})}>Next</button>
   </footer>
  </>}
  <dialog aria-label="Exposure evidence" ref={dialog} onClose={()=>inspect(undefined)}>
   <div className="row"><h2>Exposure evidence</h2><button aria-label="Close" onClick={()=>dialog.current?.close()}><X/></button></div>
   {selected&&<>
    <dl className="exposure-detail">
     <dt>Workload</dt><dd>{selected.asset}</dd><dt>Service owner</dt><dd>{selected.owner??'Unknown'}</dd>
     <dt>Firewall rule</dt><dd>{selected.rule}</dd><dt>Effective access</dt><dd>Unknown</dd>
     <dt>First observed</dt><dd>{date(selected.first_seen)}</dd><dt>Last matched</dt><dd>{date(selected.last_seen)}</dd>
     <dt>Reappearances</dt><dd>{selected.reopened}</dd>
    </dl>
    <h3>Observation history</h3>
    {eventError?<p role="alert">{eventError}</p>:!events?<p role="status">Loading history…</p>:
     <><ol>{events.items.map(event=><li key={event.at}>{exposureEvent[event.event]} · {date(event.at)}</li>)}</ol>
     <footer><button disabled={!eventCursor} onClick={()=>moveEvent(0)}>First page</button>
      <button disabled={events.next===null} onClick={()=>moveEvent(events.next!)}>Next</button></footer></>}
   </>}
  </dialog>
 </section>
}
function Records({token,project,tab,tick}:{token:string;project:string;tab:string;tick:number}){
 const [q,change]=useState('')
 const [history,move]=useState([''])
 const [page,show]=useState<Page>()
 const [error,fail]=useState('')
 const [item,inspect]=useState<Item>()
 const dialog=useRef<HTMLDialogElement>(null)
 const snapshot=useRef<number>(0)
 useEffect(()=>{
  const c=new AbortController()
  const timer=setTimeout(()=>{
   read<Page>('/projects/'+project+'/'+tab.toLowerCase()+'?'+new URLSearchParams({after:history.at(-1)!,q,limit:'50'}),token,c.signal)
    .then(data=>{
     if(history.length>1&&data.snapshot!==snapshot.current){move(['']);show(undefined);return}
     snapshot.current=data.snapshot;show(data);fail('')
    }).catch(e=>{if(!c.signal.aborted)fail(e.message)})
  },240)
  return ()=>{clearTimeout(timer);c.abort()}
 },[q,history,token,project,tab,tick])
 const assets=tab==='Assets'
 return <><Filter value={q} set={s=>{change(s);move(['']);show(undefined)}} placeholder={'Search '+tab.toLowerCase()}/>
 {error?<p role="alert">{error}</p>:!page?<p>Loading…</p>:<>
 <p className={page.stale?'warn':''}>{page.stale?'Stale snapshot':'Snapshot'} · {date(page.snapshot)}</p>
 <div className="table"><table><thead><tr>{(assets?['Asset','Type','IP address','Criticality']:['Finding','Asset ID']).map(h=><th key={h}>{h}</th>)}</tr></thead>
 <tbody>{page.items.map(i=><tr key={i.id}><td><button onClick={()=>{inspect(i);dialog.current?.showModal()}}>{assets?i.hostname:i.title??i.gap?.replaceAll('_',' ')}<ChevronRight/></button></td>
 {assets?<><td>{i.asset_type}</td><td>{i.ip??'—'}</td><td>{i.criticality}</td></>:<td>{i.asset_id}</td>}</tr>)}</tbody></table>
 {!page.items.length&&<p>No matching {tab.toLowerCase()}.</p>}</div>
 <footer><button disabled={history.length===1} onClick={()=>{show(undefined);move(history.slice(0,-1))}}>Previous</button> Page {history.length}<button disabled={!page.next} onClick={()=>{show(undefined);move([...history,page.next!])}}>Next</button></footer>
 </>}
 <dialog aria-label="Record details" ref={dialog}><div className="row"><h2>Record details</h2><button aria-label="Close" onClick={()=>dialog.current?.close()}><X/></button></div><pre>{JSON.stringify(item,null,2)}</pre></dialog></>
}
createRoot(document.getElementById('root')!).render(<App/>)
