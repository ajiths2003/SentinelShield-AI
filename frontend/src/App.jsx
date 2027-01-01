import { useCallback, useRef, useState } from 'react'
import { api } from './services/api'
import Login from './pages/Login'
import Overview from './pages/Overview'

export default function App() {
  const [token, setToken] = useState(null) // memory only: a refresh signs you out
  const tokenRef = useRef(null)

  const handleLogin = useCallback((nextToken) => {
    tokenRef.current = nextToken
    setToken(nextToken)
  }, [])

  const signOut = useCallback(() => {
    const current = tokenRef.current
    tokenRef.current = null
    setToken(null)
    if (current) {
      api('/auth/logout', { method: 'POST', token: current }).catch(() => {})
    }
  }, [])

  return token ? <Overview token={token} onSignOut={signOut} /> : <Login onLogin={handleLogin} />
}
