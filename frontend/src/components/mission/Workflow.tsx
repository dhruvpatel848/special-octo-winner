import { Background, Handle, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react'
import { Bot, Check, CircleSlash, Loader2, Lock, OctagonX, Pause } from 'lucide-react'
import * as React from 'react'
import { useStages } from '@/lib/mission'
import { cn } from '@/lib/utils'

type StageData = { label: string; agent: string; status: string; index: number; selected: boolean; dirIn: 'l' | 'r' | 't'; dirOut: 'l' | 'r' | 'b' }

const COLORS: Record<string, string> = {
  pending: 'border-ink-700 bg-ink-850/90 text-ink-400',
  running: 'border-accent bg-accent/10 text-ink-100 pulse-ring',
  completed: 'border-ok/50 bg-ok/[0.07] text-ink-100',
  blocked: 'border-crit/60 bg-crit/10 text-ink-100',
  waiting: 'border-warn/70 bg-warn/10 text-ink-100 pulse-ring',
  paused: 'border-warn/50 bg-warn/5 text-ink-100',
  skipped: 'border-ink-700 border-dashed bg-ink-900/50 text-ink-500',
}

function StageNode({ data }: NodeProps<Node<StageData>>) {
  const icon = {
    running: <Loader2 className="size-3.5 animate-spin text-accent" />, completed: <Check className="size-3.5 text-ok" />,
    blocked: <OctagonX className="size-3.5 text-crit" />, waiting: <Lock className="size-3.5 text-warn" />, paused: <Pause className="size-3.5 text-warn" />,
    skipped: <CircleSlash className="size-3.5 text-ink-500" />, pending: <Bot className="size-3.5 text-ink-500" />,
  }[data.status] ?? null
  const pos = { l: Position.Left, r: Position.Right, t: Position.Top, b: Position.Bottom }
  return (
    <div className={cn('w-[188px] cursor-pointer rounded-lg border px-3 py-2 transition-all duration-500', COLORS[data.status] ?? COLORS.pending,
      data.selected && 'ring-2 ring-accent/70 ring-offset-2 ring-offset-ink-950')} data-testid={`stage-${data.label}`} data-status={data.status}>
      <Handle type="target" position={pos[data.dirIn]} className="!size-1.5 !border-0 !bg-ink-500" />
      <div className="flex items-center gap-2">
        <span className="font-mono text-[10px] text-ink-500">{String(data.index + 1).padStart(2, '0')}</span>
        <span className="min-w-0 flex-1 truncate text-[12px] font-semibold">{data.label}</span>
        {icon}
      </div>
      <div className="mt-0.5 truncate pl-6 text-[10.5px] text-ink-400">{data.agent}</div>
      <Handle type="source" position={pos[data.dirOut]} className="!size-1.5 !border-0 !bg-ink-500" />
    </div>
  )
}

const nodeTypes = { stage: StageNode }
const COLS = 4, DX = 222, DY = 96

export function WorkflowGraph({ statuses, selected, onSelect }: { statuses: Record<string, string>; selected: string | null; onSelect: (id: string) => void }) {
  const STAGES = useStages()
  const nodes: Node<StageData>[] = React.useMemo(() => STAGES.map((s, i) => {
    const row = Math.floor(i / COLS)
    const colRaw = i % COLS
    const ltr = row % 2 === 0
    const col = ltr ? colRaw : COLS - 1 - colRaw
    const firstInRow = colRaw === 0
    const lastInRow = colRaw === COLS - 1
    return {
      id: s.id, type: 'stage', position: { x: col * DX, y: row * DY }, draggable: false,
      data: { label: s.label, agent: s.agent, status: statuses[s.id] ?? 'pending', index: i, selected: selected === s.id,
        dirIn: firstInRow && i > 0 ? 't' : ltr ? 'l' : 'r', dirOut: lastInRow ? 'b' : ltr ? 'r' : 'l' },
    }
  }), [statuses, selected, STAGES])

  const edges: Edge[] = React.useMemo(() => STAGES.slice(1).map((s, i) => {
    const prev = STAGES[i].id
    const a = statuses[prev], b = statuses[s.id]
    const active = b === 'running' || b === 'waiting'
    const done = a === 'completed' && (b === 'completed' || active || b === 'blocked')
    return {
      id: `${prev}-${s.id}`, source: prev, target: s.id, type: 'smoothstep', animated: active,
      style: { stroke: active ? '#22d3ee' : done ? '#34d39988' : b === 'skipped' ? '#22314f' : '#33456b', strokeWidth: active ? 2 : 1.4,
        strokeDasharray: b === 'skipped' ? '4 4' : undefined },
    }
  }), [statuses, STAGES])

  return (
    <div className="h-[420px] w-full" data-testid="workflow-graph">
      <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView fitViewOptions={{ padding: 0.08 }} nodesConnectable={false}
        panOnDrag zoomOnScroll={false} zoomOnDoubleClick={false} proOptions={{ hideAttribution: true }}
        onNodeClick={(_, n) => onSelect(n.id)} minZoom={0.4} maxZoom={1.4}>
        <Background gap={24} size={1} color="#18253f" />
      </ReactFlow>
    </div>
  )
}
