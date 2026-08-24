import React from 'react'
import { TrendingUp, TrendingDown, Loader2, X, ChevronUp, ChevronDown } from 'lucide-react'

// ── StatCard ──────────────────────────────────────────────────────────────────
export function StatCard({ label, value, sub, icon: Icon, color = 'primary', trend, loading }) {
  const colors = {
    primary: 'bg-primary-500/10 text-primary-400 border-primary-500/20',
    red:     'bg-danger-500/10 text-danger-400 border-danger-500/20',
    orange:  'bg-orange-500/10 text-orange-400 border-orange-500/20',
    yellow:  'bg-warning-500/10 text-warning-400 border-warning-500/20',
    green:   'bg-success-500/10 text-success-400 border-success-500/20',
    slate:   'bg-slate-700/30 text-slate-400 border-slate-700',
  }
  return (
    <div className="card flex items-start justify-between gap-4">
      <div className="flex-1 min-w-0">
        <p className="text-xs text-slate-500 font-medium uppercase tracking-wide mb-1">{label}</p>
        {loading
          ? <div className="h-8 w-20 bg-slate-800 rounded animate-pulse mt-1"/>
          : <p className="text-2xl font-bold text-slate-100 leading-tight">{value}</p>
        }
        {sub && <p className="text-xs text-slate-500 mt-1">{sub}</p>}
        {trend != null && !loading && (
          <div className={`flex items-center gap-1 mt-1 text-xs font-medium ${trend >= 0 ? 'text-danger-400' : 'text-success-400'}`}>
            {trend >= 0 ? <TrendingUp size={12}/> : <TrendingDown size={12}/>}
            {Math.abs(trend)}% vs last 24h
          </div>
        )}
      </div>
      {Icon && (
        <div className={`w-10 h-10 rounded-lg border flex items-center justify-center flex-shrink-0 ${colors[color]}`}>
          <Icon size={20}/>
        </div>
      )}
    </div>
  )
}

// ── Badge ─────────────────────────────────────────────────────────────────────
export function Badge({ children, color = 'slate' }) {
  const map = { red:'badge-red', orange:'badge-orange', yellow:'badge-yellow', green:'badge-green', blue:'badge-blue', slate:'badge-slate' }
  return <span className={map[color] || 'badge-slate'}>{children}</span>
}

export function SeverityBadge({ severity }) {
  const map = { critical:'red', high:'orange', medium:'yellow', low:'green', critical_:'red' }
  return <Badge color={map[severity?.toLowerCase()] || 'slate'}>{severity}</Badge>
}

export function StatusBadge({ status }) {
  const map = { open:'red', investigating:'yellow', resolved:'green', false_positive:'slate',
                new:'red', contained:'yellow', remediated:'green', closed:'slate',
                approve:'green', review:'yellow', decline:'red', allow:'green', block:'red', throttle:'yellow' }
  return <Badge color={map[status?.toLowerCase()] || 'slate'}>{status?.replace(/_/g,' ')}</Badge>
}

// ── DataTable ─────────────────────────────────────────────────────────────────
export function DataTable({ columns, data, loading, emptyMsg = 'No data found', onRowClick }) {
  if (loading) return (
    <div className="flex items-center justify-center h-40 text-slate-500">
      <Loader2 size={24} className="animate-spin mr-2"/> Loading...
    </div>
  )
  if (!data?.length) return (
    <div className="flex flex-col items-center justify-center h-40 text-slate-500 gap-2">
      <div className="text-3xl">📭</div>
      <p className="text-sm">{emptyMsg}</p>
    </div>
  )
  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead>
          <tr className="border-b border-slate-800">
            {columns.map(c => (
              <th key={c.key} className="th" style={{ width: c.width }}>{c.header}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {data.map((row, i) => (
            <tr key={row.id || i} className={`table-row ${onRowClick ? 'cursor-pointer' : ''}`} onClick={() => onRowClick?.(row)}>
              {columns.map(c => (
                <td key={c.key} className="td">{c.render ? c.render(row[c.key], row) : (row[c.key] ?? '—')}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ── Modal ─────────────────────────────────────────────────────────────────────
export function Modal({ open, onClose, title, children, width = 'max-w-2xl' }) {
  if (!open) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4" onClick={onClose}>
      <div className="absolute inset-0 bg-black/60 backdrop-blur-sm"/>
      <div className={`relative w-full ${width} bg-slate-900 border border-slate-700 rounded-xl shadow-2xl`} onClick={e => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800">
          <h3 className="font-semibold text-slate-100">{title}</h3>
          <button onClick={onClose} className="text-slate-500 hover:text-slate-300 transition-colors">
            <X size={18}/>
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  )
}

// ── PageHeader ────────────────────────────────────────────────────────────────
export function PageHeader({ title, sub, children }) {
  return (
    <div className="flex items-start justify-between mb-6 gap-4">
      <div>
        <h1 className="text-xl font-bold text-slate-100">{title}</h1>
        {sub && <p className="text-sm text-slate-400 mt-0.5">{sub}</p>}
      </div>
      {children && <div className="flex items-center gap-2 flex-shrink-0">{children}</div>}
    </div>
  )
}

// ── Spinner ───────────────────────────────────────────────────────────────────
export function Spinner({ size = 20 }) {
  return <Loader2 size={size} className="animate-spin text-primary-400"/>
}

// ── Score bar ─────────────────────────────────────────────────────────────────
export function ScoreBar({ score }) {
  const pct = Math.round((score || 0) * 100)
  const color = pct >= 75 ? 'bg-danger-500' : pct >= 50 ? 'bg-warning-500' : pct >= 25 ? 'bg-yellow-500' : 'bg-success-500'
  return (
    <div className="flex items-center gap-2">
      <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${pct}%` }}/>
      </div>
      <span className="text-xs text-slate-400 w-8 text-right">{pct}%</span>
    </div>
  )
}
