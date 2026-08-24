import React, { useState, useEffect } from 'react'
import { Layers, Send, Download } from 'lucide-react'
import api from '../api/client'
import { PageHeader } from '../components/Shared'
import toast from 'react-hot-toast'

export default function SIEM() {
  const [threatId, setThreatId] = useState('')
  const [ocsf, setOcsf]         = useState(null)
  const [cef, setCef]           = useState(null)
  const [dispResult, setDisp]   = useState(null)
  const [threats, setThreats]   = useState([])

  useEffect(() => {
    api.get('/api/v1/threats/?limit=20').then(r=>setThreats(r.data)).catch(()=>{})
  }, [])

  const getOCSF = async () => {
    if(!threatId) return toast.error('Select a threat first')
    try { const { data } = await api.get(`/api/v1/siem/format/ocsf/${threatId}`); setOcsf(data); setCef(null) }
    catch { toast.error('OCSF failed') }
  }
  const getCEF = async () => {
    if(!threatId) return toast.error('Select a threat first')
    try { const { data } = await api.get(`/api/v1/siem/format/cef/${threatId}`); setCef(data.cef); setOcsf(null) }
    catch { toast.error('CEF failed') }
  }
  const dispatch = async () => {
    if(!threatId) return toast.error('Select a threat first')
    try { const { data } = await api.post('/api/v1/siem/dispatch', { threat_id: threatId }); setDisp(data); toast.success('Dispatched to SIEMs') }
    catch { toast.error('Dispatch failed') }
  }

  const CONNECTORS = [
    { name:'Splunk ES', logo:'🔴', protocol:'HTTP Event Collector', format:'CIM OCSF', env:'SPLUNK_HEC_URL' },
    { name:'IBM QRadar', logo:'🔵', protocol:'REST API + CEF Syslog', format:'QRadar DSM', env:'QRADAR_HOST' },
    { name:'MS Sentinel', logo:'🟦', protocol:'Log Analytics API', format:'OCSF custom table', env:'SENTINEL_WORKSPACE_ID' },
    { name:'XSOAR', logo:'🟠', protocol:'Webhook REST', format:'JSON incident', env:'XSOAR_WEBHOOK_URL' },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="SIEM Integration" sub="Splunk · IBM QRadar · Microsoft Sentinel · CEF · OCSF 1.0"/>
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {CONNECTORS.map(c=>(
          <div key={c.name} className="card text-center">
            <div className="text-3xl mb-2">{c.logo}</div>
            <p className="text-sm font-semibold text-slate-200">{c.name}</p>
            <p className="text-xs text-slate-500 mt-1">{c.protocol}</p>
            <p className="text-xs font-mono text-slate-600 mt-1">{c.env}</p>
          </div>
        ))}
      </div>
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">Event Formatter & Dispatcher</h3>
        <div className="flex flex-wrap gap-3 mb-4">
          <select className="select flex-1 min-w-48" value={threatId} onChange={e=>setThreatId(e.target.value)}>
            <option value="">Select a threat…</option>
            {threats.map(t=><option key={t.id} value={t.id}>{t.threat_type?.replace(/_/g,' ')} — {t.source_ip} ({t.severity})</option>)}
          </select>
          <button onClick={getOCSF} disabled={!threatId} className="btn-secondary"><Layers size={14}/>OCSF</button>
          <button onClick={getCEF}  disabled={!threatId} className="btn-secondary"><Layers size={14}/>CEF</button>
          <button onClick={dispatch}disabled={!threatId} className="btn-primary"><Send size={14}/>Dispatch</button>
        </div>
        {dispResult && (
          <div className="p-4 bg-slate-800 rounded-lg mb-4">
            <p className="text-sm font-semibold text-slate-200 mb-2">Dispatch Results:</p>
            {Object.entries(dispResult.dispatch_results||{}).map(([k,v])=>(
              <div key={k} className="flex justify-between text-sm py-1">
                <span className="capitalize text-slate-400">{k}</span>
                <span className={v.success?'text-success-400':'text-danger-400'}>{v.success?'✓ Sent':'✗ Failed'}</span>
              </div>
            ))}
          </div>
        )}
        {ocsf && <><p className="label mb-2">OCSF 1.0 Format</p><pre className="text-xs text-slate-300 bg-slate-950 rounded-lg p-4 overflow-auto max-h-96 font-mono">{JSON.stringify(ocsf,null,2)}</pre></>}
        {cef  && <><p className="label mb-2">CEF Format</p><pre className="text-xs text-slate-300 bg-slate-950 rounded-lg p-4 overflow-auto font-mono break-all">{cef}</pre></>}
      </div>
    </div>
  )
}
