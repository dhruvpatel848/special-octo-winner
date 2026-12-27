import {
  ChevronDown, LayoutGrid, Network, ShieldCheck, Search, Bell, ChartColumn,
  Settings, UserRound, Radar, ScanLine, ListChecks, Boxes, History, Power,
  ClipboardCheck, Fingerprint, Workflow, Activity, FlaskConical, ChevronLeft, ChevronRight,
  type LucideIcon,
} from 'lucide-react'
import * as React from 'react'
import { Link, NavLink, useLocation } from 'react-router-dom'
import { useSession } from '@/lib/session'
import { useLive } from '@/lib/live'
import { cn } from '@/lib/utils'
import './shell.css'

type Destination = [string, string, LucideIcon]
const primary: Destination[] = [
  ['/', 'Overview', LayoutGrid],
  ['/threats', 'Detections', Radar],
  ['/vulnerabilities', 'Exposure', ScanLine],
  ['/approvals', 'Approvals', ListChecks],
  ['/graph', 'Graph', Network],
  ['/assets', 'Assets', Boxes],
  ['/recovery', 'Recovery', History],
  ['/reports', 'Reports', ChartColumn],
]
const secondary: Destination[] = [
  ['/defence', 'Defence sandbox', ShieldCheck],
  ['/restart', 'Restart', Power],
  ['/assurance', 'Assurance', ClipboardCheck],
  ['/evidence', 'Evidence', Fingerprint],
  ['/agents', 'Capabilities', Workflow],
  ['/diagnostics', 'Diagnostics', Activity],
  ['/mission', 'Mission lab', FlaskConical],
]
const settings: Destination = ['/settings', 'Settings', Settings]
const available = (production:boolean) => ([url]: Destination) =>
  !production || !['/mission','/defence','/restart','/recovery'].includes(url)
const pages = [...primary, ...secondary, settings]
const names: Record<string,string> = {
  '/vulnerabilities': 'Exposure findings', '/approvals': 'Approvals & policy',
  '/graph': 'Environment graph', '/assets': 'Asset inventory', '/reports': 'Incident reports',
  '/restart': 'Restart authorization', '/evidence': 'Evidence & audit',
}
function destination([url, name, Icon]: Destination) {
  return <NavLink key={url} to={url} end title={names[url] ?? name} aria-label={names[url] ?? name}
    className={({isActive}) => cn('aegis-nav-link',isActive && 'aegis-nav-link-active')}>
    <Icon aria-hidden/>{name}
  </NavLink>
}
function Navigation({ pathname, mobile }: { pathname: string; mobile: boolean }) {
  const { production } = useSession()
  const rail = React.useRef<HTMLDivElement>(null)
  const [edges, setEdges] = React.useState({ start: true, end: false })
  function measure() {
    const node = rail.current
    if (node) setEdges({ start: node.scrollLeft < 2, end: node.scrollLeft + node.clientWidth >= node.scrollWidth - 2 })
  }
  React.useLayoutEffect(() => {
    const node = rail.current
    if (!node) return
    const reveal = () => {
      node.querySelector('[aria-current="page"]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
      measure()
    }
    const observer = new ResizeObserver(reveal)
    observer.observe(node)
    reveal()
    return () => observer.disconnect()
  }, [pathname, mobile])
  function step(direction: number) {
    const node = rail.current
    if (node) node.scrollBy({ left: direction * node.clientWidth * .8 })
  }
  return <nav aria-label="Main" className="aegis-nav">
    <Link to="/" className="brand-lockup" aria-label="Emberwatch home"><img className="aegis-brand" alt="" src="/favicon.svg"/>Emberwatch</Link>
    <button aria-label="Previous destinations" disabled={edges.start} onClick={()=>step(-1)}><ChevronLeft/></button>
    <div className="nav-rail" ref={rail} onScroll={measure}>
      {(mobile ? pages : primary).filter(available(production)).map(destination)}
      {!mobile && destination(settings)}
    </div>
    <button aria-label="Next destinations" disabled={edges.end} onClick={()=>step(1)}><ChevronRight/></button>
  </nav>
}

const narrow = window.matchMedia('(max-width: 1000px)')
const isMobile = () => narrow.matches
function subscribeMobile(update: () => void) {
  narrow.addEventListener('change', update)
  return () => narrow.removeEventListener('change', update)
}

export function Shell({ children }: { children: React.ReactNode }) {
  const { production, principal, role, authenticated, signIn, signOut } = useSession()
  const mobile = React.useSyncExternalStore(subscribeMobile, isMobile)
  const dialog = React.useRef<HTMLDialogElement>(null)
  const [query,setQuery] = React.useState('')
  const [open,setOpen] = React.useState(false)
  const results = pages.filter(available(production)).filter(([url,name])=>((url === '/' ? 'Dashboard ' : '')+(names[url] ?? name)).toLowerCase().includes(query.toLowerCase()))
  const connected = useLive(state => state.connected)
  const { pathname } = useLocation()

  React.useEffect(()=>{
    const dismiss = (event:PointerEvent) => {
      if (event.target instanceof Element && !event.target.closest('.profile,.profile-list')) setOpen(false)
    }
    document.addEventListener('pointerdown',dismiss)
    document.getElementById('main-content')?.scrollTo(0,0)
    return ()=>document.removeEventListener('pointerdown',dismiss)
  },[pathname])
  return (
    <div className="aegis-shell" data-home={pathname === '/'}>
      <a href="#main-content" className="sr-only z-50 rounded-md bg-ink-100 px-4 py-2 text-ink-950 focus:not-sr-only focus:absolute focus:left-4 focus:top-2">
        Skip to main content
      </a>
      <header className="aegis-top">
        <Link to="/" aria-label="Emberwatch home" className="aegis-brand"><img src="/favicon.svg" alt=""/></Link>
        <span className="aegis-top-title">{pathname === '/' ? 'Dashboard' : names[pathname] ?? pages.find(([url])=>url === pathname)?.[1]}</span>
        {!mobile && <nav className="utility-nav" aria-label="Tools">{secondary.filter(available(production)).map(destination)}</nav>}
        <div className="quick">
          <button aria-label="Search workspace" onClick={() => dialog.current?.showModal()}><Search /></button>
          <Link to="/threats" aria-label="Open detection feed"><Bell /></Link>
        </div>
        <button className="profile" aria-expanded={open} onClick={()=>setOpen(!open)}>
          <UserRound/><span>{principal?.startsWith('oidc:')?'SSO · '+principal.slice(5,13):principal ?? 'Local workspace'}<small>{role && role+' · '}{connected ? 'Connected' : 'Disconnected'}</small></span><ChevronDown/>
        </button>
        {open && <div className="profile-list" onClick={()=>setOpen(false)}><Link to="/settings">Settings</Link><Link to="/approvals">Approvals</Link><Link to="/evidence">Audit history</Link><button className="p-2" onClick={authenticated?signOut:signIn}>{authenticated?'Sign out':'Sign in'}</button></div>}
        <dialog ref={dialog} className="workspace-search" onClose={()=>setQuery('')}>
          <input autoFocus placeholder="Search workspace" aria-label="Search pages" value={query} onChange={e=>setQuery(e.target.value)} />
          {results.map(([url,name])=><Link key={url} to={url} onClick={()=>dialog.current?.close()}>{name}</Link>)}
          {!results.length && <p>No matching pages</p>}
          <button onClick={()=>dialog.current?.close()}>Close</button>
        </dialog>
      </header>
      <Navigation pathname={pathname} mobile={mobile} />
      <main id="main-content" tabIndex={-1} className={cn(
        'aegis-main',
        pathname !== '/' && pathname !== '/reports' && 'bg-grid px-4 py-5 sm:px-6',
      )}>{children}</main>
    </div>
  )
}
