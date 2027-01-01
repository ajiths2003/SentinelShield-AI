export async function api(path, { method, token, body, signal } = {}) {
  const httpMethod = method ?? (body !== undefined ? 'POST' : 'GET')
  let res
  try {
    res = await fetch(`/api${path}`, {
      method: httpMethod,
      signal,
      headers: {
        ...(body !== undefined && { 'Content-Type': 'application/json' }),
        ...(token && { Authorization: `Bearer ${token}` }),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    })
  } catch (err) {
    if (err.name === 'AbortError') throw err
    throw Object.assign(new Error('Cannot reach the server. Check that the backend is running.'), { status: 0 })
  }

  if (res.status === 204) return null
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    let message = `Request failed (${res.status}).`
    if (typeof data.detail === 'string') {
      message = data.detail
    } else if (Array.isArray(data.detail) && data.detail.length > 0) {
      message = data.detail.map((item) => item.msg).filter(Boolean).join('; ') || message
    } else if (res.status >= 500) {
      message = 'Cannot reach the server. Check that the backend is running.'
    }
    throw Object.assign(new Error(message), { status: res.status })
  }
  return data
}
