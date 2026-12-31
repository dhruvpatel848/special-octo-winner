import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input, Select } from '@/components/ui/input'
import { ErrorState } from '@/components/ui/misc'
import { api } from '@/lib/api'

export const endpoint = '/api/integrations/llm'
const names = {
  offline: 'Offline reasoning', gemini: 'Google Gemini', openai: 'OpenAI', claude: 'Anthropic Claude',
  azure: 'Azure OpenAI', bedrock: 'AWS Bedrock', ollama: 'Ollama', compatible: 'OpenAI compatible',
}
const urls = {
  azure: 'https://your-resource.openai.azure.com/openai/v1',
  bedrock: 'https://bedrock-runtime.us-east-1.amazonaws.com',
  ollama: 'Blank uses http://127.0.0.1:11434',
  compatible: 'https://your-provider.example/v1',
}

type Provider = keyof typeof names
type Route = { provider: Provider; model: string; endpoint: string }
type Saved = Route & { has_key: boolean; approval?: { region: string; retention_days: number } | null }
type Draft = Route & { credential: string; region: string; days: string; approved: boolean }
export type Profile = Omit<Saved, 'provider'> & { provider: Provider | null; revision: number; fallbacks: Saved[]; ready?: boolean }

function empty(provider: Provider): Draft {
  return { provider, credential: '', model: '', endpoint: '', region: '', days: '', approved: false }
}

function persisted(route: Draft, saved: Saved[]) {
  return saved.some(s => s.has_key && s.provider === route.provider &&
    s.endpoint === route.endpoint.trim().replace(/\/+$/, '') && s.model === route.model.trim())
}

export function ProviderForm({ initial, onSave }: { initial: Profile; onSave: () => void }) {
  const saved: Saved[] = [{ ...initial, provider: initial.provider ?? 'offline' }, ...initial.fallbacks]
  const [routes, set] = useState<Draft[]>(() => saved.map(({ provider, endpoint, model, approval }) =>
    ({ provider, model, endpoint, credential: '', region: approval?.region ?? '',
      days: String(approval?.retention_days ?? ''), approved: false })))
  const [busy, setBusy] = useState('')
  const [message, notify] = useState('')
  const [error, fail] = useState('')
  const offline = routes[0].provider === 'offline'
  const invalid = !offline && routes.some(r => !r.model.trim() || !r.approved ||
    !/^[A-Za-z0-9][A-Za-z0-9 .,_-]{1,63}$/.test(r.region.trim()) ||
    !/^\d+$/.test(r.days) || Number(r.days)>36500 ||
    (r.provider in urls && r.provider !== 'ollama' && !r.endpoint.trim()) ||
    (!['ollama', 'compatible'].includes(r.provider) && !persisted(r, saved) && !r.credential))

  function change(next: Draft[]) {
    notify('')
    fail('')
    set(next.map((r,i) => routes.includes(r) && routes[i] !== r ? {...r, approved:false} : r))
  }
  function move(index: number, delta: number) {
    const next = routes.slice()
    const [route] = next.splice(index, 1)
    next.splice(index + delta, 0, route)
    change(next)
  }
  function update(index: number, patch: Partial<Draft>) {
    const row = { ...routes[index], approved: false, ...patch }
    if (row.provider === 'offline') return change([row])
    change(routes.map((route, i) => i === index ? row : route))
  }
  async function run(action: 'test' | 'activate') {
    notify('')
    fail('')
    setBusy(action)
    const [first, ...fallbacks] = routes.map((r,i) => {
      const target = { provider:r.provider, model:r.model.trim(), endpoint:r.endpoint.trim().replace(/\/+$/, '') }
      return { ...target, credential:r.credential, approval:offline || !r.approved ? null :
        {...target, use:i ? 'fallback' : 'primary', region:r.region.trim(), retention_days:Number(r.days)} }
    })
    try {
      await api(endpoint + '/' + action, {
        method: 'POST', json: { ...first, fallbacks, revision: initial.revision },
      })
      if (action === 'activate') {
        set(routes.map(r => ({ ...r, credential: '' })))
        onSave()
      }
      notify(action === 'test' ? 'All routes passed the connection check.' : 'Saved. New requests use these settings.')
    } catch (e) { fail((e as Error).message) }
    finally { setBusy('') }
  }

  return <div className="space-y-4">
    {initial.ready === false && <p role="alert" className="text-warn">Routing paused. Review each destination and reactivate this profile to resume.</p>}
    <fieldset disabled={!!busy} className="grid min-w-0 gap-3 text-sm">
      {routes.map((route, i) => {
        const canReuse = persisted(route, saved)
        const optional = route.provider === 'ollama' || route.provider === 'compatible'
        const url = urls[route.provider as keyof typeof urls]
        const label = i ? 'Fallback ' + i : 'Primary'
        return <div role="group" aria-label={label} key={i}
          className="grid min-w-0 gap-3 rounded-xl border border-ink-700 bg-ink-900/40 p-3">
          <div className="flex items-center gap-1">
            <span className={'mr-auto text-xs font-semibold ' + (i ? 'text-ink-200' : 'text-accent')}>{label}</span>
            {i > 0 && <Button variant="ghost" size="icon" aria-label={'Move up ' + label} onClick={() => move(i,-1)}><ArrowUp/></Button>}
            {i < routes.length - 1 && <Button variant="ghost" size="icon" aria-label={'Move down ' + label} onClick={() => move(i,1)}><ArrowDown/></Button>}
            {routes.length > 1 && <Button variant="ghost" size="icon" aria-label={'Remove ' + label} onClick={() => change(routes.filter((_,n) => n !== i))}><Trash2/></Button>}
          </div>
          <label className="grid gap-1.5">Reasoning provider
            <Select className="min-w-0" value={route.provider} onChange={e => update(i, empty(e.target.value as Provider))}>
              {Object.entries(names).filter(([k]) => !i || k !== 'offline').map(([k,v]) => <option key={k} value={k}>{v}</option>)}
            </Select>
          </label>
          {!offline && <>
            <label className="grid gap-1.5">{route.provider === 'azure' ? 'Deployment name' : 'Model identifier'}
              <Input value={route.model} maxLength={128} onChange={e => update(i,{model:e.target.value})}/>
            </label>
            {url && <label className="grid gap-1.5">HTTPS base URL
              <Input type="url" value={route.endpoint} placeholder={url} maxLength={512} autoComplete="off"
                onChange={e => update(i,{endpoint:e.target.value, credential:''})}/>
            </label>}
            {(route.provider !== 'ollama' || route.endpoint.trim()) && <label className="grid gap-1.5">
              {route.provider === 'claude' ? 'Anthropic' : names[route.provider]} API key{optional && ' (optional)'}
              <Input type="password" autoComplete="new-password" value={route.credential} maxLength={4096}
                placeholder={canReuse ? 'Leave blank to keep the saved key' : 'Enter a key for this route'}
                onChange={e => update(i,{credential:e.target.value})}/>
            </label>}
            <div className="grid gap-3 border-t border-ink-700 pt-3 sm:grid-cols-2">
              <label className="grid gap-1.5">Processing region
                <Input value={route.region} maxLength={64} placeholder={route.provider==='bedrock' ? 'Region in the URL' : 'Approved location'}
                  onChange={e => update(i,{region:e.target.value})}/>
              </label>
              <label className="grid gap-1.5">Retention in days
                <Input type="number" min={0} max={36500} step={1} value={route.days} onChange={e=>update(i,{days:e.target.value})}/>
              </label>
            </div>
            <p className="text-xs text-ink-300">Confirm these terms with the provider. Emberwatch records your review and cannot enforce the provider’s retention policy.</p>
            <label className="flex items-start gap-2">
              <input type="checkbox" className="mt-1 accent-orange-500" checked={route.approved}
                onChange={e=>update(i,{approved:e.target.checked})}/>
              I approve this {i ? 'fallback' : 'primary'} destination for testing and investigation data under these terms.
            </label>
          </>}
        </div>
      })}
      {!offline && routes.length < 7 && <Button variant="secondary" onClick={() => change([...routes, empty('openai')])}><Plus/> Add fallback</Button>}
      <p className="text-xs leading-relaxed text-ink-300">{offline
        ? 'Saving removes all model credentials and stops new external requests.'
        : 'Routes run in order. Each fallback can receive the same investigation evidence. Checks use a model lookup or a short billable prompt without SOC data.'}</p>
      <div className="flex flex-wrap gap-2">
        {!offline && <Button variant="secondary" disabled={invalid} onClick={() => run('test')}>{busy === 'test' ? 'Checking…' : 'Test connection'}</Button>}
        <Button disabled={invalid || (offline && initial.provider === 'offline')} onClick={() => run('activate')}>
          {busy === 'activate' ? 'Saving…' : offline ? 'Use offline reasoning' : 'Verify & activate'}
        </Button>
      </div>
    </fieldset>
    {message && <p role="status" className="text-sm text-ok">{message}</p>}
    {error && <ErrorState message={error} onRetry={error.includes('Reload') ? onSave : undefined}/>}
  </div>
}
