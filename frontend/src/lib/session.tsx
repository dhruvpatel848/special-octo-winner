import { SignIn } from '@/components/SignIn'
import { createContext, useContext, useEffect, useState, type ReactNode } from 'react'
import { api } from './api'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/misc'

type Session = {
  scope?:{revision:number;views:string[]}|null
  sso?:boolean
  passwords?:boolean
  production: boolean
  authenticated: boolean
  principal: string | null
  role: 'admin'|'operator'|'viewer'|'approver'|null
}
const Context = createContext<Session & {signIn:()=>void; signOut:()=>void}>({
  authenticated:false, production:true, principal:null, role:null, signIn:()=>{}, signOut:()=>{},
})
export const useSession = () => useContext(Context)
export function usePermissions() {
  const {production,role} = useSession()
  return {
    production,
    admin: !production || role==='admin',
    operate: !production || role==='admin' || role==='operator',
    approve: !production || role==='admin',
  }
}

export function SessionGate({children}:{children:ReactNode}) {
  const [session,setSession] = useState<Session>()
  const [error,setError] = useState('')
  const [login,setLogin] = useState(false)
  const [busy,setBusy] = useState(false)
  useEffect(()=>{
    const controller=new AbortController()
    api<Session>('/api/session',{cache:'no-store',signal:controller.signal})
      .then(data=>{
        if(typeof data.production!=='boolean'||typeof data.authenticated!=='boolean') throw Error('Invalid session response')
        setSession(data)
      }).catch(()=>{if(!controller.signal.aborted)setError('Unable to verify workspace access.')})
    return ()=>controller.abort()
  },[])
  useEffect(()=>{
    if(!session?.authenticated)return
    function expired(){location.reload()}
    window.addEventListener('aegis-expired',expired)
    const timer=setInterval(async()=>{
      try {
        const next=await api<Session>('/api/session',{cache:'no-store'})
        if(!next.authenticated||next.principal!==session?.principal||next.role!==session?.role||next.scope?.revision!==session?.scope?.revision) expired()
      } catch { /* A failed refresh must not grant access or silently change roles. */ }
    },session.scope?5000:30000)
    return ()=>{clearInterval(timer);window.removeEventListener('aegis-expired',expired)}
  },[session])
  async function signOut(){
    try { await api('/api/session',{method:'DELETE'});location.reload() }
    catch { setError('Sign out failed. Check connectivity and retry.') }
  }
  if(session && !login && (!session.production||session.authenticated)){
    return <Context.Provider value={{...session,signOut,signIn:()=>setLogin(true)}}>
      {error&&<button role="alert" className="fixed top-3 left-1/2 z-50 bg-ink-800 p-3" onClick={signOut}>{error}</button>}
      {children}
    </Context.Provider>
  }
  const sso=<>
    {new URLSearchParams(location.search).get('sso')==='denied' && <p role="alert" className="text-warn">SSO denied. Check your group assignment or contact your administrator.</p>}
    {session?.sso && <Button type="button" className="w-full" variant="outline" onClick={()=>location.assign('/api/auth/oidc/start')}>Continue with SSO</Button>}
  </>
  if(session?.passwords)return <SignIn sso={sso}/>
  return <main className="access-page">
    <form className="space-y-5" onSubmit={async e=>{
      e.preventDefault()
      const form=e.currentTarget
      const token=String(new FormData(form).get('token')??'')
      form.reset()
      setBusy(true)
      try {
        await api('/api/session',{method:'POST',json:{token}})
        const verified=await api<Session>('/api/session',{cache:'no-store'})
        if(!verified.authenticated)throw Error('Check the site address and allow session cookies.')
        location.reload()
      } catch(e){setError((e as Error).message);setBusy(false)}
    }}>
      <img className="aegis-brand" alt="" src="/favicon.svg"/>
      <h1>Sign in to Emberwatch</h1>{sso}
      {error&&<p role="alert" className="text-warn">{error}</p>}
      {!session ? error ? <Button type="button" onClick={()=>location.reload()}>Retry</Button>:<Spinner/>:<>
        <label className="grid gap-2">Workspace access token<Input required type="password" name="token" autoComplete="current-password"/></label>
        <Button disabled={busy} className="w-full">{busy?'Verifying…':'Sign in'}</Button>
        {!session.production&&<Button type="button" variant="ghost" onClick={()=>{setLogin(false);setError('')}}>Back</Button>}
      </>}
    </form>
  </main>
}
