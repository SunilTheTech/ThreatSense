// ── THREATS PAGE ──────────────────────────────────────────────────────────────
import React, { useState, useEffect } from 'react'
import { RefreshCw, Download, Filter, Search, Eye, CheckCircle } from 'lucide-react'
import api from '../api/client'
import { DataTable, PageHeader, SeverityBadge, StatusBadge, Modal } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

export function Threats() {
  const [data, setData]     = useState([])
  const [loading, setLoading] = useState(true)
  const [selected, setSelected] = useState(null)
  const [filter, setFilter] = useState({ severity:'', status:'', type:'' })
  const [search, setSearch] = useState('')

  const load = async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams({ limit:200 })
      if (filter.severity) params.set('severity', filter.severity)
      if (filter.status)   params.set('status',   filter.status)
      if (filter.type)     params.set('threat_type', filter.type)
      const { data: d } = await api.get(`/api/v1/threats/?${params}`)
      setData(d)
    } catch { toast.error('Failed to load threats') }
    finally { setLoading(false) }
  }

  useEffect(() => { load() }, [filter])

  const resolve = async id => {
    await api.patch(`/api/v1/threats/${id}`, { status:'resolved' })
    toast.success('Threat resolved'); load()
  }

  const cols = [
    { key:'threat_type', header:'Type', render:v => <span className="capitalize text-slate-200">{v?.replace(/_/g,' ')}</span> },
    { key:'severity',    header:'Severity', render:v => <SeverityBadge severity={v}/> },
    { key:'status',      header:'Status',   render:v => <StatusBadge status={v}/> },
    { key:'source_ip',   header:'Source IP' },
    { key:'confidence_score', header:'Confidence', render:v => v ? `${(v*100).toFixed(0)}%` : '—' },
    { key:'mitre_technique', header:'MITRE' },
    { key:'created_at',  header:'Detected', render:v => fmtDate(v) },
    { key:'id', header:'', render:(_,row) => (
      <div className="flex gap-1">
        <button className="btn-secondary py-1 px-2 text-xs" onClick={e=>{e.stopPropagation();setSelected(row)}}>
          <Eye size={12}/>
        </button>
        <button className="btn-success py-1 px-2 text-xs" onClick={e=>{e.stopPropagation();resolve(row.id)}}>
          <CheckCircle size={12}/>
        </button>
      </div>
    )},
  ]

  const filtered = data.filter(d =>
    !search || d.threat_type?.includes(search) || d.source_ip?.includes(search)
  )

  const pdfCols = [
    { key:'threat_type', header:'Type' }, { key:'severity', header:'Severity' },
    { key:'status', header:'Status' }, { key:'source_ip', header:'Source IP' },
    { key:'mitre_technique', header:'MITRE' }, { key:'created_at', header:'Detected' },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="Threat Management" sub="Detected threats with MITRE ATT&CK mapping">
        <button className="btn-secondary" onClick={() => exportCSV(data, 'threats.csv')}><Download size={14}/>CSV</button>
        <button className="btn-secondary" onClick={() => exportPDF({ title:'Threat Report', columns:pdfCols, rows:data, filename:'threats.pdf', summary:[{label:'Total',value:data.length},{label:'Critical',value:data.filter(d=>d.severity==='critical').length},{label:'Open',value:data.filter(d=>d.status==='open').length}] })}><Download size={14}/>PDF</button>
        <button className="btn-primary" onClick={load}><RefreshCw size={14}/>Refresh</button>
      </PageHeader>

      <div className="card">
        <div className="flex flex-wrap gap-3 mb-4">
          <div className="relative flex-1 min-w-48">
            <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-slate-500"/>
            <input className="input pl-8 py-1.5" placeholder="Search type or IP…" value={search} onChange={e=>setSearch(e.target.value)}/>
          </div>
          {[['severity',['critical','high','medium','low']], ['status',['open','investigating','resolved','false_positive']]].map(([k,opts]) => (
            <select key={k} className="select w-36 py-1.5" value={filter[k]} onChange={e=>setFilter(f=>({...f,[k]:e.target.value}))}>
              <option value="">All {k}</option>
              {opts.map(o => <option key={o} value={o}>{o}</option>)}
            </select>
          ))}
        </div>
        <DataTable columns={cols} data={filtered} loading={loading} onRowClick={setSelected}/>
      </div>

      <Modal open={!!selected} onClose={() => setSelected(null)} title="Threat Detail" width="max-w-3xl">
        {selected && (
          <div className="grid grid-cols-2 gap-4 text-sm">
            {[['Type', selected.threat_type?.replace(/_/g,' ')], ['Severity', selected.severity], ['Status', selected.status],
              ['Source IP', selected.source_ip], ['MITRE', selected.mitre_technique], ['Confidence', selected.confidence_score ? `${(selected.confidence_score*100).toFixed(1)}%` : '—'],
              ['Anomaly Score', selected.anomaly_score ? `${(selected.anomaly_score*100).toFixed(1)}%` : '—'], ['Detected', fmtDate(selected.created_at)]
            ].map(([l,v]) => (
              <div key={l} className="card-sm">
                <p className="label">{l}</p>
                <p className="text-slate-200 font-medium capitalize">{v || '—'}</p>
              </div>
            ))}
            <div className="col-span-2 card-sm">
              <p className="label">Description</p>
              <p className="text-slate-300">{selected.description || '—'}</p>
            </div>
            <div className="col-span-2 card-sm">
              <p className="label">Remediation Steps</p>
              <pre className="text-slate-300 text-xs whitespace-pre-wrap">{selected.remediation || '—'}</pre>
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}

export default Threats
