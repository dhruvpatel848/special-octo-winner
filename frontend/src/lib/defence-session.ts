import { useSyncExternalStore } from 'react'

let token = ''
const listeners = new Set<() => void>()

export function setDefenceToken(next: string) {
  if (token === next) return
  token = next
  listeners.forEach(notify => notify())
}

function subscribe(notify: () => void) {
  listeners.add(notify)
  return () => { listeners.delete(notify) }
}

export function useDefenceToken() {
  return useSyncExternalStore(subscribe, () => token)
}
