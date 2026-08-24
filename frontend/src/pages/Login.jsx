import React, { useState } from 'react'
import { Shield, Eye, EyeOff, Lock, User, AlertCircle } from 'lucide-react'
import { useAuth } from '../hooks/useAuth'
import { useNavigate } from 'react-router-dom'

export default function Login() {
  const { login, loading } = useAuth()
  const navigate = useNavigate()
  const [form, setForm] = useState({ username:'', password:'' })
  const [show, setShow] = useState(false)
  const [err, setErr] = useState('')

  const handle = async e => {
    e.preventDefault(); setErr('')
    const ok = await login(form.username, form.password)
    if (ok) navigate('/', { replace: true })
    else setErr('Invalid credentials. Try admin / admin123')
  }

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-4">
      {/* Background glow */}
      <div className="absolute inset-0 overflow-hidden pointer-events-none">
        <div className="absolute top-1/4 left-1/2 -translate-x-1/2 w-96 h-96 bg-primary-600/10 rounded-full blur-3xl"/>
        <div className="absolute bottom-1/4 left-1/4 w-64 h-64 bg-purple-600/5 rounded-full blur-3xl"/>
      </div>

      <div className="relative w-full max-w-sm">
        {/* Logo */}
        <div className="text-center mb-8">
          <div className="w-16 h-16 bg-primary-600 rounded-2xl flex items-center justify-center mx-auto mb-4 shadow-lg shadow-primary-600/30">
            <Shield size={32} className="text-white"/>
          </div>
          <h1 className="text-2xl font-bold text-slate-100">ThreatSense</h1>
          <p className="text-sm text-slate-400 mt-1">Banking & Fintech Security Platform</p>
        </div>

        {/* Card */}
        <div className="card border-slate-700/80 shadow-2xl">
          <h2 className="text-lg font-semibold text-slate-100 mb-1">Sign in</h2>
          <p className="text-sm text-slate-400 mb-6">Access your security console</p>

          {err && (
            <div className="flex items-center gap-2 text-sm text-danger-400 bg-danger-500/10 border border-danger-500/20 rounded-lg px-3 py-2.5 mb-4">
              <AlertCircle size={15}/>{err}
            </div>
          )}

          <form onSubmit={handle} className="space-y-4">
            <div>
              <label className="label">Username</label>
              <div className="relative">
                <User size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"/>
                <input
                  className="input pl-9"
                  placeholder="Enter username"
                  value={form.username}
                  onChange={e => setForm(f => ({ ...f, username: e.target.value }))}
                  required autoFocus
                />
              </div>
            </div>
            <div>
              <label className="label">Password</label>
              <div className="relative">
                <Lock size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"/>
                <input
                  className="input pl-9 pr-10"
                  type={show ? 'text' : 'password'}
                  placeholder="Enter password"
                  value={form.password}
                  onChange={e => setForm(f => ({ ...f, password: e.target.value }))}
                  required
                />
                <button type="button" onClick={() => setShow(s => !s)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                  {show ? <EyeOff size={15}/> : <Eye size={15}/>}
                </button>
              </div>
            </div>

            <button type="submit" disabled={loading} className="btn-primary w-full justify-center py-2.5">
              {loading ? 'Signing in…' : 'Sign in'}
            </button>
          </form>

          <div className="mt-4 pt-4 border-t border-slate-800 text-center text-xs text-slate-600">
            Demo: <span className="text-slate-400 font-mono">admin / admin123</span>
          </div>
        </div>

        {/* Security badges */}
        <div className="flex justify-center gap-3 mt-5 flex-wrap">
          {['PCI-DSS v4.0','RBI CSF','DPDP 2023','ISO 27001'].map(b => (
            <span key={b} className="text-xs text-slate-600 border border-slate-800 rounded px-2 py-0.5">{b}</span>
          ))}
        </div>
      </div>
    </div>
  )
}
