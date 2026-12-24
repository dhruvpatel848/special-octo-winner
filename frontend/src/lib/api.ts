import { useCallback, useEffect, useRef, useState } from 'react'
import { useTopicVersion, type Topic } from './live'

export type Json = Record<string, any>

export interface Asset {
  id: string; hostname: string; category: string; asset_type: string; environment: string; ip: string | null
  os: string | null; vendor: string | null; model: string | null; firmware: string | null; owner: string | null
  criticality: 'low' | 'medium' | 'high' | 'critical'; zone: string; known: boolean; managed: boolean; status: string
  classification_confidence: number; sandbox_service: string | null; software: Json; tags: string[]
  discovery_sources: string[]; first_seen: string | null; last_seen: string | null; open_vulns?: number; services?: string[]
}

export interface Mission {
  id: string; scenario: string; status: string; stage: string; speed: number; started_at: string; ended_at: string | null
  sim_recovery_minutes: number; outcome: string | null; llm_mode: string; sandbox_mode: string; summary: Json; error: string | null
  state?: Json; report_available?: boolean; live?: { sim_minute: number; speed: number; stage: string } | null
}

export interface AuditEvent {
  id: number; ts: string; mission_id: string | null; kind: string; agent: string | null; stage: string | null
  message: string; execution: string; data: Json
}

export interface Approval {
  id: string; created_at: string; mission_id: string | null; kind: string; title: string; description: string
  asset_id: string | null; risk: string; policy_id: string | null; payload: Json; status: string
  decided_by: string | null; decided_at: string | null; comment: string | null
}

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

export async function api<T = any>(path: string, init?: RequestInit & { json?: unknown }): Promise<T> {
  const { json, ...rest } = init ?? {}
  const res = await fetch(path, {
    ...rest,
    headers: { ...(json !== undefined ? { 'Content-Type': 'application/json' } : {}), ...(rest.headers ?? {}) },
    body: json !== undefined ? JSON.stringify(json) : rest.body,
  })
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/api/defence') && !path.startsWith('/api/auth/') && path !== '/api/session')
      window.dispatchEvent(new Event('aegis-expired'))
    let msg = res.statusText
    try {
      const body = await res.json()
      msg = typeof body.detail === 'string' ? body.detail : 'Request failed (' + res.status + ')'
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, msg)
  }
  const ct = res.headers.get('content-type') ?? ''
  return (ct.includes('application/json') ? res.json() : res.text()) as Promise<T>
}

/** Reliable Blob-based file download across all browsers and embedded webviews (no popup blockers). */
export async function downloadReport(missionId: string, format: 'html' | 'md' | 'json' = 'html'): Promise<void> {
  const res = await fetch(`/api/missions/${encodeURIComponent(missionId)}/report?format=${format}`)
  if (!res.ok) {
    let detail = res.statusText
    try {
      const body = await res.json()
      detail = body.detail ?? detail
    } catch {
      /* ignore */
    }
    throw new ApiError(res.status, detail)
  }
  const blob = await res.blob()
  const ext = format === 'html' ? 'assurance-report.html' : format === 'md' ? 'report.md' : 'report.json'
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = `${missionId}-${ext}`
  document.body.appendChild(a)
  a.click()
  a.remove()
  window.setTimeout(() => URL.revokeObjectURL(url), 5000)
}

export function openReportTab(missionId: string): void {
  window.open(`/api/missions/${encodeURIComponent(missionId)}/report?format=html&inline=1`, '_blank', 'noopener,noreferrer')
}

/** Fetch + auto-refresh whenever one of the given live topics changes (debounced). */
export function useApi<T = any>(path: string | null, topics: Topic[] = [], debounceMs = 350) {
  const [data, setData] = useState<T | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState<boolean>(!!path)
  const version = useTopicVersion(topics)
  const timer = useRef<number | undefined>(undefined)
  const first = useRef(true)

  const request = useRef<AbortController | null>(null)
  const load = useCallback(async () => {
    if (!path) return
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    try {
      const d = await api<T>(path, {signal:AbortSignal.any([controller.signal,AbortSignal.timeout(30000)]),cache:"no-store"})
      if (controller.signal.aborted) return
      setData(d)
      setError(null)
    } catch (e) {
      if(!controller.signal.aborted) setError((e as Error).message)
    } finally {
      if(!controller.signal.aborted) setLoading(false)
    }
  }, [path])

  useEffect(() => {
    first.current = true
    setLoading(!!path)
    setData(null)
    setError(null)
    void load()
    return ()=>request.current?.abort()
  }, [load, path])

  useEffect(() => {
    if (first.current) {
      first.current = false
      return
    }
    window.clearTimeout(timer.current)
    timer.current = window.setTimeout(load, debounceMs)
    return () => window.clearTimeout(timer.current)
  }, [version, load, debounceMs])

  return { data, error, loading, reload: load, setData }
}
