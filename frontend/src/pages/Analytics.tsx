import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { Boxes, Radar, Download, Network, ShieldAlert, TriangleAlert } from 'lucide-react'
import { useApi, type AuditEvent } from '@/lib/api'
import { Empty, ErrorState, Spinner } from '@/components/ui/misc'
import type { Snapshot } from './Command'
import './analytics.css'

type Alert = {
  id: string; ts: string; title: string; severity: string; status: string; confidence: number | null
  asset_id: string | null; rule: string; source: string
}
const orange='#fe4a23', purple='#8d5cfc'
const urgent = (row:Alert) => ['critical','high'].includes(row.severity.toLowerCase())
function save(rows:Alert[],scope:Snapshot['scope']) {
  const a=document.createElement('a')
  a.href=URL.createObjectURL(new Blob([JSON.stringify({scope,alerts:rows},null,2)],{type:'application/json'}))
  a.download='alerts-'+scope.mode+'-'+Date.now()+'.json'
  a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),3000)
}

function Trend({series,secondary,labels,ops=false}:{series:number[];secondary:number[];labels:string[];ops?:boolean}){
  const peak=Math.max(1,...series,...secondary)
  const x=(i:number)=>360*i/(series.length-1)
  const y=(n:number)=>188-n*155/peak
  const path=(values:number[])=>values.map((v,i)=>{
    if(!i)return 'M0 '+y(v)
    const p=x(i-1), b=y(values[i-1])
    const d=(x(i)-p)*.38
    return ops?'L'+x(i)+' '+y(v):'C'+[p+d,b,x(i)-d,y(v),x(i),y(v)].join(' ')
  }).join('')
  const [hover,select]=useState<number|null>(null)
  const index=Math.min(hover??series.indexOf(Math.max(...series)),series.length-1)
  const id=ops?'operations':'breakdown'
  const color=ops?'#c2a7a0':orange
  return <article className={'tile trend '+id} id={id}>
    <header><h2>{ops?'Audit activity':'Alert breakdown'}<small>{labels[index]} · {series[index]} {ops?'events':'alerts'}{!ops && ' / '+secondary[index]+' high or critical'}</small></h2></header>
    {!series.some(Boolean) ? <Empty title="No events in this period"/> :     <svg viewBox="0 0 360 210" preserveAspectRatio="none" role="img" aria-label={ops?'Operations activity':'All alerts in orange and high or critical alerts in violet'} onPointerMove={e=>select(Math.max(0,Math.round((e.clientX-e.currentTarget.getBoundingClientRect().left)/e.currentTarget.clientWidth*(series.length-1))))} onPointerLeave={()=>select(null)}>
      <defs>
        <linearGradient id={id+'fade'} x2="0" y2="1"><stop stopColor={color} stopOpacity=".65"/><stop offset="1" stopColor={color} stopOpacity="0"/></linearGradient>
        <pattern id={id+'stripe'} width="3" height="210" patternUnits="userSpaceOnUse"><rect width="1" height="210" fill={'url(#'+id+'fade)'}/></pattern>
      </defs>
      <path d="M0 6V208H360" stroke="#ffffff40" strokeDasharray="2 3" fill="none"/>
      <path d={path(series)+'V207H0Z'} fill={'url(#'+id+'stripe)'}/>
      {!ops&&<path d={path(secondary)} stroke={purple} fill="none" strokeWidth="1.7"/>}
      <path d={path(series)} stroke={color} strokeWidth="1.6" fill="none"/>
      <path d={'M'+x(index)+' 8V208'} stroke="#fff4" strokeDasharray="3 4"/>
      <circle cx={x(index)} cy={y(series[index])} r="5" stroke="white" strokeWidth="2" fill={color}/>
      <g transform={'translate('+Math.max(25,Math.min(335,x(index)-28))+' '+Math.max(12,y(series[index])-24)+')'}>
        <rect x="-23" y="-11" width="46" height="22" rx="11" fill="#242020" stroke={color} strokeOpacity=".6"/>
        <text textAnchor="middle" fill={ops?'white':'#ff724e'} fontSize="12" y="4">{series[index]}</text>
      </g>
    </svg>}
  </article>
}

function Volume({rows}:{rows:Alert[]}){
  const groups = new Map<string,number>()
  for (const row of rows) {
    const key = row.asset_id || row.source
    groups.set(key,(groups.get(key)??0)+1)
  }
  const top=[...groups].sort((a,b)=>b[1]-a[1]).slice(0,10)
  return <article className="tile volume">
    <header><h2>Alert volume<small>Top assets and sources</small></h2></header>
    {!top.length ? <Empty title="No alerts in this period"/> : <>
      <div className="volume-bars">{top.map(([label,count],i)=>
        <Link to={'/threats?q='+encodeURIComponent(label)} key={label} style={{height:'100%'}} title={label+' · '+count} aria-label={label+' · '+count+' alerts'}>
          <span style={{background:i===0?purple:orange,height:100*count/top[0][1]+'%'}}>{count}</span>
        </Link>)}
      </div>
      <div className="bar-axis"><i/><i/><i/></div>
      <small className="mt-2 truncate text-ink-300">{top[0][0]} · {top[0][1]} alerts</small>
    </>}
  </article>
}

function Priority({rows}:{rows:Alert[]}){
  const high=rows.filter(urgent).length
  const pct=rows.length ? Math.round(high*100/rows.length) : 0
  return <article className="tile firewall">
    <header><h2>High & critical<small>{high} of {rows.length} alerts</small></h2></header>
    {!rows.length ? <Empty title="No alerts in this period"/> :
    <svg viewBox="0 0 360 215" role="img" aria-label={pct+"% high or critical"}>
      <defs><linearGradient id="ember" x2="0" y2="1"><stop stopColor={orange}/><stop offset="1" stopColor={orange} stopOpacity="0"/></linearGradient></defs>
      <path fill="url(#ember)" d="M23 212A162 162 0 1 1 337 212H270A100 100 0 1 0 90 212Z"/>
      {Array.from({length:21},(_,i)=><g key={i} transform={'rotate('+((i-10)*8)+' 180 172)'}>
        <path d={i%5?'M180 43v10':'M180 40v16'} stroke="white" opacity={i%5?.3:1} strokeWidth="1.4"/>
        {i%5===0&&<text x="180" y="31" textAnchor="middle" fill="white" fontWeight="600" fontSize="13">{5*i}%</text>}
      </g>)}
      <path d="M88 172A92 92 0 0 1 272 172" stroke="url(#ember)" strokeWidth="4" fill="none"/>
      <circle cx="180" cy="80" transform={"rotate("+((pct-50)*1.6)+" 180 172)"} r="4.5" fill={orange} stroke="white"/>
      <text x="180" y="176" fill="white" textAnchor="middle" fontWeight="650" fontSize="30">{pct}%</text>
    </svg>}
  </article>
}


function Queue({rows, reports}:{rows:Alert[];reports:boolean}) {
  return <article className="tile queue">
    <header><h2>Alert queue<small>{rows.length} records</small></h2><Link className="glass-action" to="/threats">Investigate</Link></header>
    {!rows.length ? <Empty title="No alerts in this period"/> :
    <div className="queue-scroll"><table>
      <thead><tr>{['Time','Alert ID','Source','Confidence','Severity'].map(t=><th key={t}>{t}</th>)}</tr></thead>
      <tbody>{(reports?rows:rows.slice(0,5)).map(row=><tr key={row.id} title={row.title}>
        <td>{new Date(row.ts).toLocaleString()}</td>
        <td><Link to={'/threats?id='+encodeURIComponent(row.id)}>{row.id.startsWith('EXT-')?row.id.slice(0,15)+'…':row.id}</Link></td>
        <td>{row.asset_id || row.source}</td>
        <td>{row.confidence == null?'—':Math.round(row.confidence*100)+'%'}</td>
        <td><span className={'severity capitalize '+row.severity}>• {row.severity}</span></td>
      </tr>)}</tbody>
    </table></div>}
  </article>
}

function buckets(events:{ts:string}[],start:number,end:number) {
  const bins=Array<number>(12).fill(0)
  for(const event of events) {
    const t=Date.parse(event.ts)
    if(t>=start && t<=end) bins[Math.min(11,Math.floor((t-start)*12/(end-start)))]++
  }
  return bins
}

export function Analytics({reports,snapshot}:{reports:boolean;snapshot:Snapshot}){
  const alerts=useApi<Alert[]>('/api/alerts',['alert','detection','evidence','mission','reset','hello'])
  const audit=useApi<AuditEvent[]>(reports?null:'/api/audit?limit=500',['audit','reset','hello'])
  const [hours,setHours]=useState(24)
  const [,setNow]=useState(Date.now)
  const {reload}=alerts
  const refreshAudit=audit.reload
  useEffect(()=>{
    const timer=setInterval(()=>{
      if(!document.hidden){setNow(Date.now());void reload();void refreshAudit()}
    },15000)
    return ()=>clearInterval(timer)
  },[reload,refreshAudit])
  const end=Date.now()
  const start=end-hours*3600000
  const rows=(alerts.data??[]).filter(row=>Date.parse(row.ts)>=start&&Date.parse(row.ts)<=end)
  const labels=Array.from({length:12},(_,i)=>new Date(start+i*(end-start)/12).toLocaleString([],hours>24?{month:'short',day:'numeric',hour:'2-digit'}:{hour:'2-digit',minute:'2-digit'}))
  const metrics=[
    [Radar,'Alerts',alerts.error||!alerts.data?null:rows.length,'/threats'],
    [ShieldAlert,'Open findings',snapshot.risk.open_findings,'/vulnerabilities'],
    [Boxes,'Assets',snapshot.coverage.assets,'/assets'],
    [Network,'Services',snapshot.coverage.services,'/graph'],
    [TriangleAlert,'Active detections',snapshot.risk.active_detections,'/threats'],
  ] as const
  return <section className={'analytics '+(reports?'reports':'')} aria-label="Security analytics">
    <div className="greeting">
      <div><p>Dashboard</p><h1>{reports?'Incident reports':'Security'} <strong>{reports?'':'overview'}</strong></h1></div>
      <small>{snapshot.scope.label}</small>
      <select aria-label="Alert period" value={hours} onChange={e=>setHours(Number(e.target.value))}>
        <option value={1}>Last hour</option><option value={24}>Last 24 hours</option><option value={168}>Last 7 days</option>
      </select>
      {reports?<button disabled={!rows.length||!!alerts.error} className="glass-action" onClick={()=>save(rows,snapshot.scope)}>Export alerts</button>:<Link className="glass-action" to="/reports">Check Alerts</Link>}
    </div>
    {!reports&&<div className="metrics">
      {metrics.map(([Icon,name,value,target])=><Link key={name} to={target}>
        <span><Icon/>{name}</span><strong>{value?.toLocaleString()??'Unknown'}</strong>
      </Link>)}
    </div>}
    {alerts.error?<ErrorState message={alerts.error} onRetry={reload}/>:!alerts.data?<Spinner/>:
    <div className="analytics-grid">
      {reports&&rows.slice(0,3).map(row=><article key={row.id} className="tile incident">
        <header><h2 className="break-all">{row.id}</h2><button aria-label={'Download '+row.id} onClick={()=>save([row],snapshot.scope)}><Download/></button></header>
        <p>{row.title}</p><footer><strong>{row.status} · {row.severity}</strong><div>{row.asset_id || row.source} · {new Date(row.ts).toLocaleString()}</div></footer>
      </article>)}
      <Trend series={buckets(rows,start,end)} secondary={buckets(rows.filter(urgent),start,end)} labels={labels}/>
      <Volume rows={rows}/>
      <Priority rows={rows}/>
      <Queue reports={reports} rows={rows}/>
      {!reports&&<div className="grid min-w-0">
        {audit.error?<ErrorState message={audit.error} onRetry={refreshAudit}/>:!audit.data?<Spinner/>:<Trend ops series={buckets(audit.data,start,end)} secondary={[]} labels={labels}/>}
        <Link className="text-xs text-ink-300 mt-1" to="/evidence">Based on the latest {audit.data?.length ?? '—'} audit events →</Link>
      </div>}
    </div>}
  </section>
}
