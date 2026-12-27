import { useState } from 'react'
import { ArrowRight, Eye, EyeOff, ShieldCheck } from 'lucide-react'
import { Input } from './ui/input'
import { Button } from './ui/button'
import { api } from '@/lib/api'

const titles={
  login:'Sign in',enroll:'Activate account',confirm:'Pair your authenticator',
  forgot:'Forgot password?',reset:'Set a new password',codes:'Save your backup codes',
}
type Step=keyof typeof titles
type Pair={qr:string;ticket:string;secret:string}
export function SignIn({sso}:{sso?:React.ReactNode}){
  const [step,setStep]=useState<Step>('login')
  const [email,setEmail]=useState('')
  const [pair,setPair]=useState<Pair>()
  const [codes,setCodes]=useState<string[]>([])
  const [busy,setBusy]=useState(false)
  const [show,setShow]=useState(false)
  const [error,setError]=useState('')
  const [notice,setNotice]=useState('')
  function go(next:Step,message=''){
    setError('');setNotice(message);setStep(next);setShow(false)
    if(next!=='confirm')setPair(undefined)
  }
  const password=['login','enroll','reset'].includes(step)
  async function submit(form:HTMLFormElement){
    if(step==='codes'){location.reload();return}
    const json=Object.fromEntries(new FormData(form))
    setBusy(true);setError('')
    try{
      const result=await api('/api/auth/'+step,{method:'POST',json:{...json,email,ticket:step==='confirm'?pair?.ticket:undefined}})
      if(step==='enroll'){setPair(result);go('confirm')}
      if(step==='confirm'){setCodes(result.codes);go('codes')}
      if(step==='forgot')go('reset',result.mail?'If your account exists, check your inbox for a code valid for 15 minutes. You can also use a backup code.':'Email delivery is not configured. Use one of your saved backup codes.')
      if(step==='reset')go('login','Password updated. Wait for a fresh authenticator code before signing in.')
      if(step==='login')location.reload()
    }catch(e){setError((e as Error).message)}
    finally{setBusy(false)}
  }
  return <main className="access-page identity-page">
    <form key={step} className="space-y-5" onSubmit={e=>{e.preventDefault();void submit(e.currentTarget)}}>
      <div className="flex items-center gap-3 text-xl font-semibold"><img src="/favicon.svg" width="44" height="44" alt=""/>Emberwatch</div>
      <h1>{titles[step]}</h1>
      {notice && <p role="status" className="text-ink-200">{notice}</p>}
      {step==='codes'?<>
        <p>Store these single-use codes in a safe place. Each can replace an authenticator code at sign-in or help reset your password.</p>
        <div className="grid grid-cols-1 gap-2 rounded-xl bg-ink-950 p-4 text-center font-mono text-info sm:grid-cols-2">{codes.map(c=><code key={c}>{c}</code>)}</div>
        <label className="flex items-center gap-2"><input type="checkbox" required/>I saved my backup codes</label>
      </>:<>
        {step!=='confirm' && <label>Email address<Input type="email" required autoComplete="username" maxLength={100} value={email} onChange={e=>setEmail(e.target.value)}/></label>}
        {step==='enroll' && <label>Activation code<Input name="code" required autoComplete="off" type="password"/><small>Use the code from your administrator. For initial setup, use the bootstrap token.</small></label>}
        {step==='reset' && <label>Recovery code<Input name="recovery" autoComplete="off" required/></label>}
        {password && <label>{step==='login'?'Password':'New password'}
          <span className="relative block">
            <Input className="pr-12" type={show?'text':'password'} name="password" required minLength={15} maxLength={256} autoComplete={step==='login'?'current-password':'new-password'}/>
            <button type="button" aria-label={show?'Hide password':'Show password'} className="absolute top-0 right-0 grid size-11 place-items-center text-ink-300" onClick={()=>setShow(!show)}>{show?<EyeOff size={18}/>:<Eye size={18}/>}</button>
          </span>
          {step!=='login' && <small>Use 15 or more characters.</small>}
        </label>}
        {step==='confirm' && pair && <>
          <p>Scan with your authenticator app, then enter its six-digit code.</p>
          <img alt="Authenticator setup QR" className="mx-auto w-48 rounded-xl bg-white" src={pair.qr}/>
          <details><summary className="cursor-pointer text-info">Enter setup key manually</summary><code className="block select-all py-2 [overflow-wrap:anywhere]">{pair.secret}</code></details>
        </>}
        {['login','confirm','reset'].includes(step) && <label>Authenticator code<Input name="code" inputMode={step==='login'?'text':'numeric'} required autoComplete="one-time-code" placeholder={step==='login'?'6 digits or a backup code':'6 digits'}/></label>}
        {step==='login' && <button type="button" className="text-info" disabled={busy} onClick={()=>go('forgot')}>Forgot password?</button>}
      </>}
      {error && <p role="alert" className="text-warn">{error}</p>}
      <Button className="w-full" disabled={busy}>{busy?'Please wait…':({login:'Sign in',enroll:'Set up MFA',confirm:'Verify code',forgot:'Continue',reset:'Reset password',codes:'Open workspace'})[step]}<ArrowRight/></Button>
      {step==='login' && sso}
      {step!=='codes' && <div className="flex items-center justify-between gap-2 text-ink-300">
        <span className="flex items-center gap-2"><ShieldCheck size={16}/>MFA required</span>
        <button type="button" disabled={busy} onClick={()=>go(step==='login'?'enroll':'login')}>{step==='login'?'Activate account':'Back to sign in'}</button>
      </div>}
    </form>
  </main>
}
