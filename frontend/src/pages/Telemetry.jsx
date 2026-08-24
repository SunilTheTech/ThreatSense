import React, { useState, useEffect } from 'react'
import { Radio, RefreshCw, Download, Send } from 'lucide-react'
import api from '../api/client'
import { DataTable, PageHeader, StatusBadge, ScoreBar } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

export default function Telemetry() {
  const [data, setData]   = useState([])
  const [loading, setLoading] = useState(true)
  const [filter, setFilter] = useState({ flagged: false, type: '' })
  const [ingest, setIngest] = useState({ source_ip:'', event_type:'login', user_id:'', bytes_sent:0 })

  const load = async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams({ limit: 100 })
      if (filter.flagged) params.set('flagged_only', 'true')
      if (filter.type) params.set('event_type', filter.type)
      const { data: d } = await api.get(`/api/v1/telemetry/?${params}`)
      setData(d)
    } catch { toast.error('Failed to load telemetry') }
    finally { setLoading(false) }
  }

  useEffect(() => { load() }, [filter])

  const submit = async e => {
    e.preventDefault()
    try {
      await api.post('/api/v1/telemetry/ingest', ingest)
      toast.success('Event ingested successfully')
      load()
    } catch { toast.error('Ingest failed') }
  }

  const cols = [
    { key:'timestamp',  header:'Time',     render: v => fmtDate(v) },
    { key:'event_type', header:'Type',     render: v => <span className="capitalize text-slate-200">{v}</span> },
    { key:'source_ip',  header:'Source IP' },
    { key:'hostname',   header:'Host' },
    { key:'anomaly_score', header:'Anomaly Score', render: v => <ScoreBar score={v}/> },
    { key:'is_flagged', header:'Flagged',  render: v => v ? <span className="badge-red">Flagged</span> : <span className="badge-green">Clean</span> },
    { key:'bytes_sent', header:'Bytes Sent', render: v => v ? `${(v/1024).toFixed(1)} KB` : '—' },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="Telemetry Events" sub="Raw security event stream from all sources">
        <button className="btn-secondary" onClick={() => exportCSV(data, 'telemetry.csv')}><Download size={14}/>CSV</button>
        <button className="btn-primary" onClick={load}><RefreshCw size={14}/>Refresh</button>
      </PageHeader>

      {/* Ingest form */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-3 flex items-center gap-2"><Send size={15}/>Ingest Test Event</h3>
        <form onSubmit={submit} className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <div>
            <label className="label">Source IP</label>
            <input className="input" placeholder="192.168.1.1" value={ingest.source_ip} onChange={e=>setIngest(f=>({...f,source_ip:e.target.value}))} required/>
          </div>
          <div>
            <label className="label">Event Type</label>
            <select className="select" value={ingest.event_type} onChange={e=>setIngest(f=>({...f,event_type:e.target.value}))}>
              {['login','logout','file_read','file_write','file_delete','process_start','network_connect','privilege_change'].map(t=><option key={t} value={t}>{t}</option>)}
            </select>
          </div>
          <div>
            <label className="label">User ID</label>
            <input className="input" placeholder="Optional" value={ingest.user_id} onChange={e=>setIngest(f=>({...f,user_id:e.target.value}))}/>
          </div>
          <div>
            <label className="label">Bytes Sent</label>
            <input className="input" type="number" value={ingest.bytes_sent} onChange={e=>setIngest(f=>({...f,bytes_sent:+e.target.value}))}/>
          </div>
          <div className="col-span-2 md:col-span-4">
            <button type="submit" className="btn-primary"><Send size={14}/>Ingest Event</button>
          </div>
        </form>
      </div>

      {/* Filters + table */}
      <div className="card">
        <div className="flex flex-wrap gap-3 mb-4">
          <label className="flex items-center gap-2 text-sm text-slate-300 cursor-pointer">
            <input type="checkbox" className="rounded" checked={filter.flagged} onChange={e=>setFilter(f=>({...f,flagged:e.target.checked}))}/>
            Flagged only
          </label>
          <select className="select w-36 py-1.5" value={filter.type} onChange={e=>setFilter(f=>({...f,type:e.target.value}))}>
            <option value="">All types</option>
            {['login','logout','file_read','file_write','process_start','network_connect'].map(t=><option key={t} value={t}>{t}</option>)}
          </select>
        </div>
        <DataTable columns={cols} data={data} loading={loading} emptyMsg="No telemetry events"/>
      </div>
    </div>
  )
}
