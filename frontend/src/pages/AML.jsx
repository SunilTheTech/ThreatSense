// ════════════════════════════════════════════════════════
// AML PAGE
// ════════════════════════════════════════════════════════
import React, { useState, useEffect } from 'react'
import { Landmark, Download, RefreshCw, Search, Play, FileText } from 'lucide-react'
import api from '../api/client'
import { StatCard, DataTable, PageHeader, StatusBadge, Modal } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

export function AML() {
  const [cases, setCases] = useState([])
  const [loading, setLoading] = useState(true)
  const [screening, setScreening] = useState(false)
  const [screenResult, setScreenResult] = useState(null)
  const [sar, setSar] = useState(null)
  const [party, setParty] = useState({ name:'', pan:'' })
  const [txn, setTxn] = useState({ txn_reference:`TXN-${Date.now()}`, sender_account:'ACC001', receiver_account:'ACC002', amount:950000, currency:'INR', channel:'NEFT', party_name:'', party_pan:'' })

  const load = async () => {
    setLoading(true)
    try { const { data } = await api.get('/api/v1/aml/cases?limit=100'); setCases(data) }
    catch {} finally { setLoading(false) }
  }

  useEffect(() => { load() }, [])

  const screen = async () => {
    setScreening(true)
    try {
      const { data } = await api.post('/api/v1/aml/screen-transaction', txn)
      setScreenResult(data)
      toast.success(`AML Score: ${(data.aml_score*100).toFixed(0)}% — ${data.flagged?'FLAGGED':'Clean'}`)
      load()
    } catch(e) { toast.error('Screening failed: '+(e.response?.data?.detail||e.message)) }
    finally { setScreening(false) }
  }

  const screenName = async () => {
    try {
      const { data } = await api.post('/api/v1/aml/watchlist/screen', { name: party.name, identifiers:{ pan: party.pan } })
      setScreenResult(data)
      toast.success(`Watchlist: ${data.hits} match(es) found`)
    } catch(e) { toast.error('Watchlist screening failed') }
  }

  const genSar = async id => {
    try {
      const { data } = await api.get(`/api/v1/aml/cases/${id}/sar`)
      setSar(data)
    } catch { toast.error('SAR generation failed') }
  }

  const cols = [
    { key:'case_number', header:'Case #', render:v=><span className="font-mono text-primary-400 text-xs">{v}</span> },
    { key:'subject_account', header:'Subject Account' },
    { key:'subject_name', header:'Subject Name' },
    { key:'typologies', header:'Typologies', render:v=><div className="flex flex-wrap gap-1">{(v||[]).slice(0,2).map(t=><span key={t} className="badge-yellow text-xs">{t}</span>)}</div> },
    { key:'total_amount', header:'Total Amount', render:v=>`₹${(v||0).toLocaleString('en-IN')}` },
    { key:'status', header:'Status', render:v=><StatusBadge status={v}/> },
    { key:'created_at', header:'Created', render:v=>fmtDate(v) },
    { key:'id', header:'', render:(_,row)=><button className="btn-secondary py-1 px-2 text-xs" onClick={e=>{e.stopPropagation();genSar(row.id)}}><FileText size={12}/>SAR</button> },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="AML & Transaction Monitoring" sub="FATF typology rules · Watchlist screening · SAR generation">
        <button className="btn-secondary" onClick={()=>exportCSV(cases,'aml_cases.csv')}><Download size={14}/>CSV</button>
        <button className="btn-secondary" onClick={()=>exportPDF({title:'AML Cases Report',columns:[{key:'case_number',header:'Case'},{key:'subject_account',header:'Account'},{key:'total_amount',header:'Amount'},{key:'status',header:'Status'},{key:'created_at',header:'Date'}],rows:cases,filename:'aml_report.pdf',summary:[{label:'Total Cases',value:cases.length},{label:'Open',value:cases.filter(c=>c.status==='open').length}]})}><Download size={14}/>PDF</button>
        <button className="btn-primary" onClick={load}><RefreshCw size={14}/>Refresh</button>
      </PageHeader>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Total Cases" value={cases.length} icon={Landmark} color="primary" loading={loading}/>
        <StatCard label="Open" value={cases.filter(c=>c.status==='open').length} icon={Landmark} color="red" loading={loading}/>
        <StatCard label="SAR Filed" value={cases.filter(c=>c.status==='sar_filed').length} icon={Landmark} color="yellow" loading={loading}/>
        <StatCard label="Closed" value={cases.filter(c=>c.status==='closed_false_positive').length} icon={Landmark} color="green" loading={loading}/>
      </div>

      {/* Transaction screening */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2"><Play size={15} className="text-primary-400"/>Transaction AML Screen</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
          {[['Sender Account','sender_account'],['Receiver Account','receiver_account'],['Amount (INR)','amount'],['Channel','channel'],['Party Name','party_name'],['Party PAN','party_pan']].map(([l,k])=>(
            <div key={k}>
              <label className="label">{l}</label>
              <input className="input" type={k==='amount'?'number':'text'} value={txn[k]} onChange={e=>setTxn(f=>({...f,[k]:k==='amount'?+e.target.value:e.target.value}))}/>
            </div>
          ))}
        </div>
        <button onClick={screen} disabled={screening} className="btn-primary"><Play size={14}/>{screening?'Screening…':'Screen Transaction'}</button>

        {screenResult && (
          <div className={`mt-4 p-4 rounded-lg border ${screenResult.flagged?'bg-danger-500/10 border-danger-500/30':'bg-success-500/10 border-success-500/30'}`}>
            <div className="flex items-center justify-between mb-2">
              <span className="font-semibold">{screenResult.flagged?'🚨 FLAGGED':'✅ Clean'}</span>
              <span className="text-lg font-bold">{(screenResult.aml_score*100).toFixed(1)}%</span>
            </div>
            {screenResult.typologies?.length>0&&(
              <div className="mt-2">
                <p className="label mb-1">Typologies matched</p>
                {screenResult.typologies.map(t=>(
                  <div key={t.id} className="flex items-center justify-between text-xs py-1 border-b border-slate-700">
                    <span className="text-slate-300">{t.name}</span>
                    <span className="badge-red">{(t.score*100).toFixed(0)}%</span>
                  </div>
                ))}
              </div>
            )}
            {screenResult.watchlist_hits?.length>0&&(
              <div className="mt-2"><p className="label text-danger-400">⚠ Watchlist hits: {screenResult.watchlist_hits.length}</p></div>
            )}
          </div>
        )}
      </div>

      {/* Name screening */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-3 flex items-center gap-2"><Search size={15}/>Watchlist Name Screening</h3>
        <div className="flex gap-3">
          <input className="input flex-1" placeholder="Full name to screen…" value={party.name} onChange={e=>setParty(f=>({...f,name:e.target.value}))}/>
          <input className="input w-36" placeholder="PAN (optional)" value={party.pan} onChange={e=>setParty(f=>({...f,pan:e.target.value}))}/>
          <button onClick={screenName} className="btn-primary flex-shrink-0"><Search size={14}/>Screen</button>
        </div>
        {screenResult?.matches&&(
          <div className="mt-3 space-y-2">
            {screenResult.matches.length===0?<p className="text-sm text-success-400">✓ No matches found</p>:screenResult.matches.map((m,i)=>(
              <div key={i} className="p-3 bg-danger-500/10 border border-danger-500/30 rounded-lg">
                <div className="flex justify-between items-start">
                  <p className="font-medium text-sm text-slate-200">{m.entity}</p>
                  <span className="badge-red text-xs">{(m.score*100).toFixed(0)}% match</span>
                </div>
                <p className="text-xs text-slate-400 mt-1">Source: {m.source} · {m.match_type} {m.is_pep&&'· PEP'}</p>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">AML Cases</h3>
        <DataTable columns={cols} data={cases} loading={loading}/>
      </div>

      {/* SAR Modal */}
      <Modal open={!!sar} onClose={()=>setSar(null)} title={`SAR — ${sar?.case_number}`} width="max-w-3xl">
        {sar&&(
          <div>
            <div className="flex gap-2 mb-4">
              <button className="btn-primary" onClick={()=>{const blob=new Blob([sar.sar_text],{type:'text/plain'});const u=URL.createObjectURL(blob);const a=document.createElement('a');a.href=u;a.download=`SAR_${sar.case_number}.txt`;a.click()}}><Download size={14}/>Download SAR</button>
            </div>
            <pre className="text-xs text-slate-300 bg-slate-950 rounded-lg p-4 overflow-auto max-h-96 whitespace-pre-wrap font-mono">{sar.sar_text}</pre>
          </div>
        )}
      </Modal>
    </div>
  )
}

export default AML
