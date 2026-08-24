import React, { useState, useEffect } from 'react'
import { FileCheck, Download, RefreshCw, ShieldCheck, AlertTriangle, Play, CheckCircle } from 'lucide-react'
import api from '../api/client'
import { StatCard, DataTable, PageHeader, Modal } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

const FRAMEWORKS = [
  { id:'PCI_DSS', name:'PCI-DSS v4.0', score:87, color:'bg-success-500', desc:'Payment card industry data security standard' },
  { id:'RBI_CSF',  name:'RBI Cyber Security Framework', score:74, color:'bg-primary-500', desc:'Reserve Bank of India guidelines' },
  { id:'SWIFT_CSP',name:'SWIFT CSP', score:65, color:'bg-yellow-500', desc:'Customer Security Programme mandatory controls' },
  { id:'DPDP',     name:'DPDP Act 2023', score:70, color:'bg-orange-500', desc:'Digital Personal Data Protection Act' },
  { id:'ISO27001', name:'ISO 27001', score:80, color:'bg-success-500', desc:'Information security management system' },
  { id:'SOC2',     name:'SOC 2 Type II', score:78, color:'bg-success-500', desc:'Service organisation controls' },
]

const AUDIT_ACTIONS = ['login','logout','file_access','privilege_change','admin_action','data_export','config_change','account_created']

export default function Compliance() {
  const [auditLogs, setAuditLogs] = useState([])
  const [dsrs, setDsrs]           = useState([])
  const [chainStatus, setChain]   = useState(null)
  const [loading, setLoading]     = useState(true)
  const [genLoading, setGen]      = useState(false)
  const [pciReport, setPci]       = useState(null)
  const [dsr, setDsr] = useState({ subject_id:'', subject_email:'', request_type:'access' })
  const [auditForm, setAuditForm] = useState({ actor_id:'admin', actor_type:'user', action:'login', resource_type:'auth', resource_id:'session-001', outcome:'success', ip_address:'10.0.0.1' })

  const load = async () => {
    setLoading(true)
    try {
      const [chain, overdue] = await Promise.all([
        api.get('/api/v1/compliance/audit/verify'),
        api.get('/api/v1/compliance/dpdp/overdue'),
      ])
      setChain(chain.data); setDsrs(overdue.data?.overdue || [])
    } catch {} finally { setLoading(false) }
  }

  useEffect(() => { load() }, [])

  const writeAudit = async () => {
    try {
      await api.post('/api/v1/compliance/audit/log', auditForm)
      toast.success('Audit event logged to immutable chain')
      load()
    } catch(e) { toast.error('Audit log failed') }
  }

  const genPCI = async () => {
    setGen(true)
    try {
      const end = new Date().toISOString()
      const start = new Date(Date.now() - 90*24*60*60*1000).toISOString()
      const { data } = await api.post('/api/v1/compliance/reports/pci-dss', { period_start: start, period_end: end })
      setPci(data); toast.success(`PCI-DSS Score: ${data.score}%`)
    } catch(e) { toast.error('Report generation failed') }
    finally { setGen(false) }
  }

  const createDSR = async () => {
    try {
      await api.post('/api/v1/compliance/dpdp/dsr', dsr)
      toast.success('DSR created — 30-day statutory clock started')
      load()
    } catch(e) { toast.error('DSR creation failed') }
  }

  const dsrCols = [
    { key:'id', header:'DSR ID', render:v=><span className="font-mono text-xs text-slate-400">{v?.slice(0,12)}…</span> },
    { key:'subject_id', header:'Subject' },
    { key:'request_type', header:'Type', render:v=><span className="badge-blue capitalize">{v}</span> },
    { key:'due_by', header:'Due By', render:v=>fmtDate(v) },
    { key:'status', header:'Status', render:v=><span className={v==='pending'?'badge-yellow':'badge-green'}>{v}</span> },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="Compliance & Regulatory" sub="PCI-DSS v4.0 · RBI CSF · DPDP Act 2023 · Immutable audit trail">
        <button className="btn-secondary" onClick={()=>exportPDF({ title:'Compliance Dashboard', columns:[{key:'id',header:'Framework'},{key:'name',header:'Name'},{key:'score',header:'Score'}], rows:FRAMEWORKS.map(f=>({id:f.id,name:f.name,score:f.score+'%'})), filename:'compliance.pdf', summary:[{label:'Frameworks',value:6},{label:'Avg Score',value:Math.round(FRAMEWORKS.reduce((a,f)=>a+f.score,0)/FRAMEWORKS.length)+'%'}] })}><Download size={14}/>PDF</button>
      </PageHeader>

      {/* Framework scores */}
      <div className="grid grid-cols-2 lg:grid-cols-3 gap-4">
        {FRAMEWORKS.map(f => (
          <div key={f.id} className="card">
            <div className="flex items-start justify-between mb-2">
              <div>
                <p className="text-sm font-semibold text-slate-200">{f.name}</p>
                <p className="text-xs text-slate-500 mt-0.5">{f.desc}</p>
              </div>
              <span className="text-2xl font-bold text-slate-100">{f.score}%</span>
            </div>
            <div className="h-2 bg-slate-800 rounded-full overflow-hidden">
              <div className={`h-full rounded-full ${f.color}`} style={{ width:`${f.score}%` }}/>
            </div>
            <p className="text-xs text-slate-500 mt-1">{f.score>=80?'✓ Compliant':f.score>=60?'⚠ Partial':'✗ Gaps found'}</p>
          </div>
        ))}
      </div>

      {/* Chain integrity + PCI */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-3 flex items-center gap-2"><ShieldCheck size={15} className="text-success-400"/>Audit Chain Integrity</h3>
          {chainStatus ? (
            <div className={`p-3 rounded-lg border ${chainStatus.valid?'bg-success-500/10 border-success-500/30':'bg-danger-500/10 border-danger-500/30'}`}>
              <div className="flex items-center gap-2 mb-2">
                {chainStatus.valid ? <CheckCircle size={18} className="text-success-400"/> : <AlertTriangle size={18} className="text-danger-400"/>}
                <span className="font-semibold">{chainStatus.valid?'Chain Intact':'Chain Compromised!'}</span>
              </div>
              <p className="text-xs text-slate-400">{chainStatus.checked?.toLocaleString()} records verified via SHA-256 hash chain</p>
              {chainStatus.broken_at && <p className="text-xs text-danger-400 mt-1">Breach detected at record ID: {chainStatus.broken_at}</p>}
            </div>
          ) : (
            <div className="h-20 bg-slate-800 rounded animate-pulse"/>
          )}
          <button className="btn-secondary mt-3 w-full" onClick={load}><RefreshCw size={14}/>Re-verify Chain</button>
        </div>

        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-3 flex items-center gap-2"><FileCheck size={15} className="text-primary-400"/>PCI-DSS v4.0 Report</h3>
          {pciReport ? (
            <div className="space-y-2">
              <div className="flex justify-between items-center">
                <span className="text-slate-400 text-sm">Overall Score</span>
                <span className="text-2xl font-bold text-slate-100">{pciReport.score}%</span>
              </div>
              <div className="flex justify-between text-xs text-slate-400">
                <span>Controls met: {pciReport.controls_met} / {pciReport.total_controls}</span>
                <span className={pciReport.chain_integrity?.valid?'text-success-400':'text-danger-400'}>{pciReport.chain_integrity?.valid?'Chain OK':'Chain issue!'}</span>
              </div>
              {pciReport.gaps?.length>0 && (
                <div className="mt-2 max-h-28 overflow-y-auto space-y-1">
                  {pciReport.gaps.slice(0,4).map((g,i)=>(
                    <div key={i} className="text-xs p-2 bg-warning-500/10 border border-warning-500/20 rounded">
                      <span className="font-mono text-warning-400">{g.control}</span> — {g.description?.slice(0,60)}…
                    </div>
                  ))}
                </div>
              )}
              <button className="btn-secondary w-full mt-2" onClick={()=>exportPDF({title:'PCI-DSS v4.0 Compliance Report',columns:[{key:'control',header:'Control'},{key:'risk',header:'Risk'},{key:'description',header:'Description'}],rows:pciReport.gaps||[],filename:'pci_dss_report.pdf',summary:[{label:'Score',value:pciReport.score+'%'},{label:'Controls Met',value:pciReport.controls_met},{label:'Gaps',value:pciReport.gaps?.length||0}]})}><Download size={14}/>Export PDF</button>
            </div>
          ) : (
            <button onClick={genPCI} disabled={genLoading} className="btn-primary w-full"><Play size={14}/>{genLoading?'Generating…':'Generate PCI-DSS Report'}</button>
          )}
        </div>
      </div>

      {/* Write audit event */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-3">Write Immutable Audit Event</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-3">
          {[['Actor ID','actor_id'],['Actor Type','actor_type'],['Resource Type','resource_type'],['Resource ID','resource_id'],['Outcome','outcome'],['IP Address','ip_address']].map(([l,k])=>(
            k==='action' ? null :
            <div key={k}>
              <label className="label">{l}</label>
              <input className="input" value={auditForm[k]} onChange={e=>setAuditForm(f=>({...f,[k]:e.target.value}))}/>
            </div>
          ))}
          <div>
            <label className="label">Action</label>
            <select className="select" value={auditForm.action} onChange={e=>setAuditForm(f=>({...f,action:e.target.value}))}>
              {AUDIT_ACTIONS.map(a=><option key={a} value={a}>{a}</option>)}
            </select>
          </div>
        </div>
        <button onClick={writeAudit} className="btn-primary"><ShieldCheck size={14}/>Log to Immutable Chain</button>
      </div>

      {/* DPDP DSR */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-3">DPDP Act 2023 — Data Subject Requests</h3>
        <div className="flex flex-wrap gap-3 mb-4">
          <input className="input flex-1 min-w-36" placeholder="Subject ID" value={dsr.subject_id} onChange={e=>setDsr(f=>({...f,subject_id:e.target.value}))}/>
          <input className="input flex-1 min-w-36" placeholder="Subject Email" type="email" value={dsr.subject_email} onChange={e=>setDsr(f=>({...f,subject_email:e.target.value}))}/>
          <select className="select w-36" value={dsr.request_type} onChange={e=>setDsr(f=>({...f,request_type:e.target.value}))}>
            {['access','correction','erasure','portability'].map(t=><option key={t} value={t}>{t}</option>)}
          </select>
          <button onClick={createDSR} className="btn-primary"><FileCheck size={14}/>Create DSR</button>
        </div>
        {dsrs.length>0 && (
          <div>
            <p className="text-xs text-danger-400 mb-2 font-semibold">⚠ {dsrs.length} OVERDUE DSR(s) — Statutory 30-day deadline breached!</p>
            <DataTable columns={dsrCols} data={dsrs} loading={loading} emptyMsg="No overdue DSRs"/>
          </div>
        )}
        {dsrs.length===0 && !loading && <p className="text-sm text-success-400 text-center py-4">✓ No overdue DSRs</p>}
      </div>
    </div>
  )
}
