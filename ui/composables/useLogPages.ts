// The server orders by (created_at,id). Remember each visited boundary so
// newly arriving rows cannot shift a user to a different page.
export function useLogPages<Row>(path: string) {
  const { apiUrl, apiFetch } = useApi()
  const items = shallowRef<Row[]>([])
  const total = ref<number | null>(null)
  const hasNext = ref(false)
  const page = ref(1)
  const busy = ref(false)
  const err = ref('')
  let filters = ''
  let cursors = ['']
  let serial = 0

  async function fetchPage(q: URLSearchParams, count = false) {
    const id = ++serial
    busy.value = true
    err.value = ''
    const key = q.toString()
    if (key !== filters || !count && page.value === 1) {
      filters = key
      cursors = ['']
      page.value = 1
      total.value = null
    }
    const index = page.value - 1
    q.set('cursor', cursors[index] || '')
    if (count) q.set('count', '1')
    try {
      const data = await apiFetch<{ items: Row[] | null; next_cursor?: string; total?: number }>(apiUrl(`${path}?${q}`))
      if (id !== serial) return
      items.value = data.items ?? []
      cursors.length = index + 1
      if (data.next_cursor) cursors.push(data.next_cursor)
      hasNext.value = Boolean(data.next_cursor)
      if (typeof data.total === 'number') total.value = data.total
    } catch (e: unknown) {
      if (id !== serial) return
      const fe = e as { data?: { error?: string }; message?: string }
      err.value = fe?.data?.error || fe?.message || String(e)
      items.value = []
      hasNext.value = false
    } finally {
      if (id === serial) busy.value = false
    }
  }
  return { items, total, hasNext, page, busy, err, fetchPage }
}
