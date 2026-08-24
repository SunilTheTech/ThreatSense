import React, { useState, useEffect } from 'react'
import { ShieldAlert, Radio, CreditCard, Siren, TrendingUp, AlertTriangle, CheckCircle, Clock } from 'lucide-react'
import { AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend } from 'recharts'
import api from '../api/client'
import { StatCard, SeverityBadge, StatusBadge, PageHeader } from '../components/Shared'
import { fmtDate } from '../utils/export'

const COLORS = { critical:'#ef4444', high:'#f97316', medium:'#f59e0b', low:'#22c55e' }
const CHART_COLORS = ['#6366f1','#22c55e','#f59e0b','#ef4444','#8b5cf6','#06b6d4']

const toastStyle = { fontSize:'11px', background:'#1e293b', color:'#94a3b8', border:'1px solid #334155', padding:'6px 10px' }

export default function Dashboard() {
  const [summary, setSummary]     = useState(null)
  const [timeline, setTimeline]   = useState([])
  const [topUsers, setTopUsers]   = useState([])
  const [recentThreats, setRecent]= useState([])
  const [loading, setLoading]     = useState(true)
  const [live, setLive]           = useState([])

  useEffect(() => {
    const load = async () => {
      setLoading(true)
      try {
        const [s, t, u, r] = await Promise.all([
          api.get('/api/v1/threats/summary'),
          api.get('/api/v1/analytics/timeline?days=7'),
          api.get('/api/v1/analytics/risk-scores?limit=5'),
          api.get('/api/v1/threats/?limit=5'),
        ])
        setSummary(s.data); setTimeline(t.data); setTopUsers(u.data); setRecent(r.data)
      } catch { } finally { setLoading(false) }
    }
    load()
    const iv = setInterval(load, 30000)
    return () => clearInterval(iv)
  }, [])

  // SSE live feed
  useEffect(() => {
    const es = new EventSource('/api/v1/telemetry/stream')
    es.onmessage = e => {
      try {
        const d = JSON.parse(e.data)
        setLive(prev => [d, ...prev].slice(0, 8))
      } catch {}
    }
    return () => es.close()
  }, [])

  const pieData = summary ? [
    { name:'Critical', value: summary.by_type?.['critical'] || 0 },
    ...Object.entries(summary.by_type || {}).map(([k,v]) => ({ name: k.replace(/_/g,' '), value: v }))
  ].filter(d => d.value > 0).slice(0,6) : []

  return (
    <div className="space-y-6">
      <PageHeader title="Security Dashboard" sub="Real-time threat intelligence overview — ThreatSense v2.0"/>

      {/* Stats row */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Total Threats" value={summary?.total ?? '—'} icon={ShieldAlert} color="red"
          sub={`${summary?.open ?? 0} open`} loading={loading}/>
        <StatCard label="Critical" value={summary?.critical ?? '—'} icon={AlertTriangle} color="red"
          sub="Needs immediate action" loading={loading}/>
        <StatCard label="High Severity" value={summary?.high ?? '—'} icon={TrendingUp} color="orange" loading={loading}/>
        <StatCard label="Resolved" value={(summary?.total ?? 0) - (summary?.open ?? 0)} icon={CheckCircle} color="green"
          sub="Last 30 days" loading={loading}/>
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Timeline area chart */}
        <div className="card lg:col-span-2">
          <h3 className="section-title text-base mb-4">Threat Timeline — Last 7 Days</h3>
          <ResponsiveContainer width="100%" height={200}>
            <AreaChart data={timeline} margin={{ top:0, right:0, left:-20, bottom:0 }}>
              <defs>
                {Object.entries(COLORS).map(([k,v]) => (
                  <linearGradient key={k} id={`g_${k}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor={v} stopOpacity={0.3}/>
                    <stop offset="95%" stopColor={v} stopOpacity={0}/>
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b"/>
              <XAxis dataKey="date" tick={{ fontSize:10, fill:'#64748b' }} tickLine={false}/>
              <YAxis tick={{ fontSize:10, fill:'#64748b' }} tickLine={false} axisLine={false}/>
              <Tooltip contentStyle={{ background:'#1e293b', border:'1px solid #334155', borderRadius:'8px', fontSize:'12px' }}/>
              <Area type="monotone" dataKey="critical" stackId="1" stroke={COLORS.critical} fill={`url(#g_critical)`} strokeWidth={2}/>
              <Area type="monotone" dataKey="high"     stackId="1" stroke={COLORS.high}     fill={`url(#g_high)`}     strokeWidth={2}/>
              <Area type="monotone" dataKey="medium"   stackId="1" stroke={COLORS.medium}   fill={`url(#g_medium)`}   strokeWidth={2}/>
              <Area type="monotone" dataKey="low"      stackId="1" stroke={COLORS.low}      fill={`url(#g_low)`}      strokeWidth={2}/>
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Pie chart */}
        <div className="card">
          <h3 className="section-title text-base mb-4">By Threat Type</h3>
          {pieData.length > 0 ? (
            <>
              <ResponsiveContainer width="100%" height={140}>
                <PieChart>
                  <Pie data={pieData} cx="50%" cy="50%" innerRadius={40} outerRadius={65} paddingAngle={3} dataKey="value">
                    {pieData.map((_, i) => <Cell key={i} fill={CHART_COLORS[i % CHART_COLORS.length]}/>)}
                  </Pie>
                  <Tooltip contentStyle={{ background:'#1e293b', border:'1px solid #334155', borderRadius:'8px', fontSize:'12px' }}/>
                </PieChart>
              </ResponsiveContainer>
              <div className="space-y-1.5 mt-2">
                {pieData.slice(0,4).map((d,i) => (
                  <div key={i} className="flex items-center justify-between text-xs">
                    <div className="flex items-center gap-2">
                      <div className="w-2 h-2 rounded-full" style={{ background: CHART_COLORS[i] }}/>
                      <span className="text-slate-400 capitalize">{d.name}</span>
                    </div>
                    <span className="text-slate-300 font-medium">{d.value}</span>
                  </div>
                ))}
              </div>
            </>
          ) : <div className="flex items-center justify-center h-40 text-slate-600 text-sm">No data</div>}
        </div>
      </div>

      {/* Bottom row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Recent threats */}
        <div className="card lg:col-span-2">
          <h3 className="section-title text-base mb-3">Recent Threats</h3>
          <div className="space-y-2">
            {recentThreats.length ? recentThreats.map(t => (
              <div key={t.id} className="flex items-center justify-between p-2.5 bg-slate-800/50 rounded-lg border border-slate-800 hover:border-slate-700 transition-colors">
                <div className="flex items-center gap-3 min-w-0">
                  <div className="w-2 h-2 rounded-full flex-shrink-0" style={{background: COLORS[t.severity] || '#64748b'}}/>
                  <div className="min-w-0">
                    <p className="text-sm font-medium text-slate-200 truncate capitalize">{t.threat_type?.replace(/_/g,' ')}</p>
                    <p className="text-xs text-slate-500 truncate">{t.source_ip} · {fmtDate(t.created_at)}</p>
                  </div>
                </div>
                <div className="flex items-center gap-2 flex-shrink-0">
                  <SeverityBadge severity={t.severity}/>
                  <StatusBadge status={t.status}/>
                </div>
              </div>
            )) : <div className="text-center text-slate-600 text-sm py-6">No threats detected</div>}
          </div>
        </div>

        {/* Side panels */}
        <div className="space-y-4">
          {/* Top risk users */}
          <div className="card">
            <h3 className="section-title text-base mb-3">Top Risk Users</h3>
            <div className="space-y-2">
              {topUsers.length ? topUsers.map((u,i) => (
                <div key={u.user_id} className="flex items-center gap-2">
                  <span className="text-xs text-slate-600 w-4">{i+1}</span>
                  <div className="flex-1 min-w-0">
                    <p className="text-xs text-slate-300 font-medium truncate">{u.username}</p>
                    <div className="flex-1 h-1 bg-slate-800 rounded-full mt-1 overflow-hidden">
                      <div className="h-full bg-danger-500 rounded-full" style={{ width:`${Math.round(u.risk_score*100)}%` }}/>
                    </div>
                  </div>
                  <span className="text-xs text-slate-400 w-8 text-right">{Math.round(u.risk_score*100)}%</span>
                </div>
              )) : <p className="text-xs text-slate-600 text-center py-4">No data</p>}
            </div>
          </div>

          {/* Live feed */}
          <div className="card">
            <div className="flex items-center gap-2 mb-3">
              <div className="w-2 h-2 rounded-full bg-success-400 animate-pulse"/>
              <h3 className="section-title text-base">Live Feed</h3>
            </div>
            <div className="space-y-1.5 max-h-36 overflow-hidden">
              {live.length ? live.map((e,i) => (
                <div key={i} className="flex items-center gap-2 text-xs">
                  <span className={`w-1.5 h-1.5 rounded-full flex-shrink-0 ${e.flagged?'bg-danger-400':'bg-slate-600'}`}/>
                  <span className="text-slate-500 flex-shrink-0 font-mono">{e.ip}</span>
                  <span className="text-slate-400 truncate">{e.type}</span>
                  {e.flagged && <span className="text-danger-400 flex-shrink-0">⚠</span>}
                </div>
              )) : <p className="text-xs text-slate-600 text-center py-4">Waiting for events…</p>}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
