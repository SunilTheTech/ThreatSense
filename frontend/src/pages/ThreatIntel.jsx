import React, { useState, useEffect } from 'react'
import { Globe, AlertOctagon, Database, Download, RefreshCw } from 'lucide-react'
import api from '../api/client'
import { PageHeader, DataTable, ScoreBar } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

export default function ThreatIntel() {
  const [enrichForm, setEnrichForm] = useState({ value:'103.21.58.1', ioc_type:'ip' })
  const [credForm, setCredForm]     = useState({ email:'' })
  const [iocs, setIocs]             = useState([])
  const [enrichRes, setEnrichRes]   = useState(null)
  const [credRes, setCredRes]       = useState(null)
  const [loading, setLoading]       = useState(true)

  const loadIocs = async () => {
    setLoading(true)
    try { const { data } = await api.get('/api/v1/threat-intel/iocs?limit=100'); setIocs(data) }
    catch {} finally { setLoading(false) }
  }
  useEffect(() => { loadIocs() }, [])

  const enrich = async () => {
    try { const { data } = await api.post('/api/v1/threat-intel/enrich', enrichForm); setEnrichRes(data); toast.success(data.is_malicious?'⚠ Malicious IOC!':'✅ IOC clean') }
    catch(e) { toast.error(e.response?.data?.detail || 'Enrichment failed') }
  }
  const checkCred = async () => {
    try { const { data } = await api.post('/api/v1/threat-intel/credentials/check', credForm); setCredRes(data) }
    catch(e) { toast.error('Credential check failed') }
  }

  const cols = [
    { key:'ioc_type', header:'Type', render:v=><span className="badge-blue uppercase text-xs">{v}</span> },
    { key:'value', header:'Value', render:v=><span className="font-mono text-xs">{v}</span> },
    { key:'source', header:'Source' },
    { key:'severity', header:'Severity', render:v=><span className={v==='high'||v==='critical'?'badge-red':v==='medium'?'badge-yellow':'badge-green'}>{v}</span> },
    { key:'confidence', header:'Confidence', render:v=><ScoreBar score={v}/> },
    { key:'hit_count', header:'Hits' },
    { key:'expiry', header:'Expires', render:v=>fmtDate(v) },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="Threat Intelligence" sub="IOC enrichment · STIX/TAXII · Credential exposure · CERT-In feeds">
        <button className="btn-secondary" onClick={()=>exportCSV(iocs,'iocs.csv')}><Download size={14}/>CSV</button>
        <button className="btn-secondary" onClick={()=>exportPDF({title:'IOC Report',columns:[{key:'ioc_type',header:'Type'},{key:'value',header:'Value'},{key:'source',header:'Source'},{key:'severity',header:'Severity'}],rows:iocs,filename:'ioc_report.pdf'})}><Download size={14}/>PDF</button>
      </PageHeader>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2"><Globe size={15} className="text-primary-400"/>IOC Enrichment</h3>
          <div className="grid grid-cols-3 gap-3 mb-4">
            <div className="col-span-2"><label className="label">IOC Value</label><input className="input" value={enrichForm.value} onChange={e=>setEnrichForm(f=>({...f,value:e.target.value}))}/></div>
            <div><label className="label">Type</label>
              <select className="select" value={enrichForm.ioc_type} onChange={e=>setEnrichForm(f=>({...f,ioc_type:e.target.value}))}>
                {['ip','domain','url','hash_md5','hash_sha256','email'].map(t=><option key={t}>{t}</option>)}
              </select>
            </div>
          </div>
          <button onClick={enrich} className="btn-primary w-full"><Globe size={14}/>Enrich IOC</button>
          {enrichRes && (
            <div className={`mt-4 p-4 rounded-lg border ${enrichRes.is_malicious?'bg-danger-500/10 border-danger-500/30':'bg-success-500/10 border-success-500/30'}`}>
              <div className="flex justify-between items-center mb-2">
                <span className="font-bold">{enrichRes.is_malicious?'🚨 Malicious':'✅ Clean'}</span>
                <span className="font-mono">{(enrichRes.confidence*100).toFixed(0)}% confidence</span>
              </div>
              {enrichRes.sources_hit?.length>0 && <p className="text-xs text-slate-400">Sources: {enrichRes.sources_hit.join(', ')}</p>}
              {enrichRes.threat_types?.length>0 && <div className="flex flex-wrap gap-1 mt-2">{enrichRes.threat_types.map(t=><span key={t} className="badge-red text-xs">{t}</span>)}</div>}
            </div>
          )}
        </div>
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2"><AlertOctagon size={15} className="text-primary-400"/>Credential Exposure Check</h3>
          <div className="mb-4"><label className="label">Email Address</label><input className="input" type="email" value={credForm.email} onChange={e=>setCredForm(f=>({...f,email:e.target.value}))}/></div>
          <button onClick={checkCred} className="btn-primary w-full">Check HIBP</button>
          {credRes && (
            <div className={`mt-4 p-4 rounded-lg border ${credRes.breach_count>0?'bg-danger-500/10 border-danger-500/30':'bg-success-500/10 border-success-500/30'}`}>
              <p className="font-bold">{credRes.breach_count>0?`🚨 ${credRes.breach_count} breach(es) found`:'✅ No exposures'}</p>
              {credRes.has_password_leak && <p className="text-danger-400 text-sm mt-1">⚠ Password leak — force reset required!</p>}
            </div>
          )}
        </div>
      </div>
      <div className="card">
        <div className="flex items-center justify-between mb-4">
          <h3 className="font-semibold text-slate-200 flex items-center gap-2"><Database size={15}/>Active IOC Database</h3>
          <button onClick={loadIocs} className="btn-secondary py-1"><RefreshCw size={13}/>Refresh</button>
        </div>
        <DataTable columns={cols} data={iocs} loading={loading} emptyMsg="No IOCs — ingest a feed via POST /api/v1/threat-intel/feeds/ingest"/>
      </div>
    </div>
  )
}
