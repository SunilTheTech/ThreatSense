import React, { useState, useEffect } from 'react'
import { Siren, AlertCircle, Terminal, Download, RefreshCw, FileText, ShieldCheck } from 'lucide-react'
import api from '../api/client'
import { StatCard, DataTable, PageHeader, StatusBadge, Modal } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

export default function Incidents() {
  const [incidents, setIncidents] = useState([])
  const [loading, setLoading]     = useState(true)
  const [selected, setSelected]   = useState(null)
  const [summary, setSummary]     = useState(null)
  const [contForm, setContForm]   = useState({ action:'block_ip', target:'', reason:'Manual containment' })
  const [filter, setFilter]       = useState({ status:'', severity:'' })
  const [containing, setContaining] = useState(false)

  const load = async () => {
    setLoading(true)
    try {
      const params = new URLSearchParams({ limit:100 })
      if(filter.status)   params.set('status',  filter.status)
      if(filter.severity) params.set('severity', filter.severity)
      const { data } = await api.get(`/api/v1/incidents/?${params}`)
      setIncidents(data)
    } catch {} finally { setLoading(false) }
  }
  useEffect(()=>{ load() }, [filter])

  const contain = async () => {
    if(!contForm.target) return toast.error('Enter a target')
    setContaining(true)
    try {
      const { data } = await api.post(`/api/v1/incidents/${selected.id}/contain`, contForm)
      toast.success(data.message); load()
    } catch(e) { toast.error(e.response?.data?.detail || 'Containment failed') }
    finally { setContaining(false) }
  }

  const getSummary = async id => {
    try { const { data } = await api.get(`/api/v1/incidents/${id}/summary`); setSummary(data) }
    catch { toast.error('Summary failed') }
  }

  const cols = [
    { key:'incident_number', header:'#', render:v=><span className="font-mono text-primary-400 text-xs">{v}</span> },
    { key:'title', header:'Title', render:v=><span className="text-xs truncate max-w-48 block">{v}</span> },
    { key:'severity', header:'Severity', render:v=><span className={v==='critical'?'badge-red':v==='high'?'badge-orange':v==='medium'?'badge-yellow':'badge-green'}>{v}</span> },
    { key:'status', header:'Status', render:v=><StatusBadge status={v}/> },
    { key:'detected_at', header:'Detected', render:v=>fmtDate(v) },
    { key:'cert_in_ref', header:'CERT-In', render:v=>v?<span className="badge-green text-xs">Filed</span>:<span className="badge-slate text-xs">Pending</span> },
    { key:'id', header:'', render:(_,row)=><button className="btn-secondary py-1 px-2 text-xs" onClick={e=>{e.stopPropagation();setSelected(row);setSummary(null)}}>Manage</button> },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="Incident Response" sub="SOAR playbooks · Automated containment · CERT-In / RBI notifications">
        <button className="btn-secondary" onClick={()=>exportCSV(incidents,'incidents.csv')}><Download size={14}/>CSV</button>
        <button className="btn-secondary" onClick={()=>exportPDF({title:'Incident Log',columns:[{key:'incident_number',header:'#'},{key:'title',header:'Title'},{key:'severity',header:'Severity'},{key:'status',header:'Status'},{key:'detected_at',header:'Detected'}],rows:incidents.map(i=>({...i,detected_at:fmtDate(i.detected_at),title:(i.title||'').slice(0,50)})),filename:'incidents.pdf',summary:[{label:'Total',value:incidents.length},{label:'Open',value:incidents.filter(i=>i.status==='new').length},{label:'CERT-In Filed',value:incidents.filter(i=>i.cert_in_ref).length}]})}><Download size={14}/>PDF</button>
        <button className="btn-primary" onClick={load}><RefreshCw size={14}/>Refresh</button>
      </PageHeader>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Total" value={incidents.length} icon={Siren} color="primary" loading={loading}/>
        <StatCard label="Open" value={incidents.filter(i=>i.status==='new').length} icon={AlertCircle} color="red" loading={loading}/>
        <StatCard label="Contained" value={incidents.filter(i=>i.status==='contained').length} icon={ShieldCheck} color="yellow" loading={loading}/>
        <StatCard label="CERT-In Filed" value={incidents.filter(i=>i.cert_in_ref).length} icon={ShieldCheck} color="green" loading={loading}/>
      </div>
      <div className="card">
        <div className="flex gap-3 mb-4 flex-wrap">
          {[['status',['new','contained','investigating','remediated','closed']],['severity',['critical','high','medium','low']]].map(([k,opts])=>(
            <select key={k} className="select w-36 py-1.5" value={filter[k]} onChange={e=>setFilter(f=>({...f,[k]:e.target.value}))}>
              <option value="">All {k}</option>{opts.map(o=><option key={o}>{o}</option>)}
            </select>
          ))}
        </div>
        <DataTable columns={cols} data={incidents} loading={loading} onRowClick={row=>{setSelected(row);setSummary(null)}}/>
      </div>
      <Modal open={!!selected} onClose={()=>{setSelected(null);setSummary(null)}} title={`Incident — ${selected?.incident_number}`} width="max-w-3xl">
        {selected && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-3">
              {[['Severity',selected.severity],['Status',selected.status],['Detected',fmtDate(selected.detected_at)],['CERT-In',selected.cert_in_ref||'Not filed']].map(([l,v])=>(
                <div key={l} className="card-sm"><p className="label">{l}</p><p className="text-slate-200 font-medium capitalize">{v||'—'}</p></div>
              ))}
            </div>
            <div className="card-sm"><p className="label">Description</p><p className="text-slate-300 text-sm">{selected.description||'—'}</p></div>
            <div className="card-sm">
              <p className="font-semibold text-slate-200 mb-3 flex items-center gap-2"><Terminal size={14}/>Execute Containment</p>
              <div className="grid grid-cols-3 gap-3">
                <div><label className="label">Action</label>
                  <select className="select" value={contForm.action} onChange={e=>setContForm(f=>({...f,action:e.target.value}))}>
                    {['block_ip','disable_user','revoke_tokens','quarantine_host','reset_password','freeze_account'].map(a=><option key={a} value={a}>{a.replace(/_/g,' ')}</option>)}
                  </select>
                </div>
                <div><label className="label">Target</label><input className="input" placeholder="IP or User ID" value={contForm.target} onChange={e=>setContForm(f=>({...f,target:e.target.value}))}/></div>
                <div className="flex items-end"><button onClick={contain} disabled={containing||!contForm.target} className="btn-danger w-full">{containing?'…':'Execute'}</button></div>
              </div>
            </div>
            <div className="flex flex-wrap gap-2">
              <button onClick={()=>getSummary(selected.id)} className="btn-secondary"><FileText size={14}/>Executive Summary</button>
              <button onClick={()=>api.post('/api/v1/incidents/notify/cert-in',{incident_id:selected.id,affected_count:100,data_categories:['financial_data']}).then(()=>toast.success('CERT-In notified')).catch(()=>toast.error('Failed'))} className="btn-secondary"><ShieldCheck size={14}/>Notify CERT-In</button>
              <button onClick={()=>api.post('/api/v1/incidents/notify/rbi',{incident_id:selected.id}).then(()=>toast.success('RBI notified')).catch(()=>toast.error('Failed'))} className="btn-secondary"><ShieldCheck size={14}/>Notify RBI</button>
            </div>
            {summary && <div className="card-sm"><p className="label mb-2">Executive Summary</p><pre className="text-xs text-slate-300 whitespace-pre-wrap font-mono max-h-64 overflow-y-auto">{summary.summary}</pre></div>}
          </div>
        )}
      </Modal>
    </div>
  )
}
