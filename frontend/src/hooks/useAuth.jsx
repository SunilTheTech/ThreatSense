import React, { createContext, useContext, useState, useCallback } from 'react'
import api from '../api/client'
import toast from 'react-hot-toast'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [token, setToken]   = useState(() => localStorage.getItem('ts_token'))
  const [user, setUser]     = useState(() => {
    try { return JSON.parse(localStorage.getItem('ts_user') || 'null') } catch { return null }
  })
  const [loading, setLoading] = useState(false)

  const login = useCallback(async (username, password) => {
    setLoading(true)
    try {
      const form = new FormData()
      form.append('username', username)
      form.append('password', password)
      const { data } = await api.post('/api/v1/users/token', form, {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      })
      localStorage.setItem('ts_token', data.access_token)
      setToken(data.access_token)
      // fetch user profile
      api.defaults.headers.common['Authorization'] = `Bearer ${data.access_token}`
      const me = await api.get('/api/v1/users/me')
      localStorage.setItem('ts_user', JSON.stringify(me.data))
      setUser(me.data)
      toast.success(`Welcome back, ${me.data.full_name || me.data.username}!`)
      return true
    } catch (e) {
      toast.error(e?.response?.data?.detail || 'Login failed')
      return false
    } finally { setLoading(false) }
  }, [])

  const logout = useCallback(() => {
    localStorage.removeItem('ts_token')
    localStorage.removeItem('ts_user')
    delete api.defaults.headers.common['Authorization']
    setToken(null); setUser(null)
    toast.success('Logged out')
  }, [])

  // Set auth header on init
  React.useEffect(() => {
    if (token) api.defaults.headers.common['Authorization'] = `Bearer ${token}`
  }, [token])

  return (
    <AuthContext.Provider value={{ token, user, login, logout, loading }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() { return useContext(AuthContext) }
