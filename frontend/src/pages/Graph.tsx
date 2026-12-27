import { CloudEvidence } from '@/components/CloudEvidence'
import { AccessReview } from '@/components/Diagnostics'
import { DependencyView } from '@/components/DependencyView'
import { usePermissions } from '@/lib/session'
import { RefreshCw, Share2 } from 'lucide-react'
import { FullGraph, AttackRoutes } from '@/components/GraphExplorers'
import * as React from 'react'
import { AssetDrawer } from '@/components/AssetDrawer'
import { Button } from '@/components/ui/button'
import { PageHeader } from '@/components/ui/misc'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { api, useApi } from '@/lib/api'
import { cn } from '@/lib/utils'

function AccessLogs(){
  const {data,error,reload}=useApi('/api/cloud/access-observations',['settings','reset'],300)
  React.useEffect(()=>{
    const timer=window.setInterval(()=>void reload(),60000)
    return ()=>window.clearInterval(timer)
  },[reload])
  if(error)return <p role="alert">Access evidence unavailable. <button className="underline" onClick={()=>reload()}>Retry</button></p>
  return data?<AccessReview sources={data}/>:<p>Loading access observations…</p>
}

export default function Graph() {
  const { data, error, reload } = useApi('/api/graph', ['graph', 'reset', 'service'], 2500)
  const { data: ap, error: pathError, reload: reloadAp } = useApi<any>('/api/attack-paths', ['graph', 'reset'], 3000)
  const [sel, setSel] = React.useState<string | null>(null)
  const [validating, setValidating] = React.useState(false)

  const {production}=usePermissions()
  const runValidate = async () => {
    setValidating(true)
    try {
      await api('/api/attack-paths/validate', { method: 'POST' })
      reloadAp()
    } finally {
      setValidating(false)
    }
  }

  return (
    <div className="space-y-4">
      {!production && <PageHeader
        title="Dependency graph"
        subtitle={data ? data.nodes.length+" assets · "+data.edges.length+" relationships" : "Environment topology"}
        icon={<Share2 />}
        actions={
          <Button size="sm" variant="outline" disabled={validating} onClick={runValidate}>
            <RefreshCw className={cn('size-3.5', validating && 'animate-spin')} />
            {validating ? 'Probing CIs…' : 'Validate Attack CIs'}
          </Button>
        }
      />}

      <Tabs defaultValue="connections">
        <div className="flex flex-wrap items-center justify-between gap-2">
        <TabsList className="h-auto flex-wrap max-sm:[&>button]:px-2 max-sm:[&>button]:text-xs">
          <TabsTrigger value="connections">Connections</TabsTrigger>
          <TabsTrigger value="topology">Full graph</TabsTrigger>
          <TabsTrigger value="cloud">Cloud</TabsTrigger>
          <TabsTrigger value="logs">Access logs</TabsTrigger>
          <TabsTrigger value="attack_ci">Attack paths{ap && " ("+(ap.paths.length+(data?.cloud_paths?.length??0))+")"}</TabsTrigger>
        </TabsList>
        {production && <h1 className="text-sm text-ink-300"><span className="sr-only">Dependency graph </span>{data && data.nodes.length+' assets · '+data.edges.length+' relationships'}</h1>}
        </div>

        <TabsContent value="connections">
          {error && <p role="alert">Graph refresh failed. <button className="underline" onClick={()=>reload()}>Retry</button></p>}
          {data ? <DependencyView data={data} onSelect={setSel} /> : !error && <p>Loading connections…</p>}
        </TabsContent>
        <TabsContent value="topology">
          {error && <p role="alert">Graph refresh failed. <button className="underline" onClick={()=>reload()}>Retry</button></p>}
          {data ? <FullGraph paths={ap?.paths} data={data} onSelect={setSel}/> : !error && <p>Loading graph…</p>}
        </TabsContent>
        <TabsContent value="cloud">
          {data&&!error?<CloudEvidence data={data} onSelect={setSel}/>:error?<button onClick={()=>reload()}>Retry cloud graph</button>:<p>Loading cloud relationships…</p>}
        </TabsContent>
        <TabsContent value="logs"><AccessLogs/></TabsContent>
        <TabsContent value="attack_ci">
          {data&&!error&&<CloudEvidence data={data} onSelect={setSel} pathsOnly/>}
          {pathError && <p role="alert">Path refresh failed. <button className="underline" onClick={()=>reloadAp()}>Retry</button></p>}
          {ap ? <AttackRoutes data={ap} onSelect={setSel}/> : !pathError && <p>Loading paths…</p>}
        </TabsContent>
      </Tabs>

      <AssetDrawer graph={error?undefined:data} paths={pathError?undefined:ap} assetId={sel} onClose={() => setSel(null)} />
    </div>
  )
}
