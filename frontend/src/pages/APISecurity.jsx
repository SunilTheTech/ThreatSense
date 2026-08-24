import React, { useState, useEffect } from 'react'
import { Lock, Bot, Play, Download, RefreshCw } from 'lucide-react'
import api from '../api/client'
import { PageHeader, DataTable, ScoreBar } from '../components/Shared'
import { exportCSV, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

export default function APISecurity() {
  const [apiForm, setApiForm] = useState({ endpoint:'/api/v1/transactions', method:'GET', headers:{ authorization:'Bearer token123', 'user-agent':'Mozilla/5.0' }, params:{}, ip_address:'103.21.58.1', client_id:'client001', api_key_id:'key001' })
  const [botForm, setBotForm] = useState({ user_agent:'Mozilla/5.0', timing_variance_ms:50, mouse_entropy:0.0, scroll_events:0, asn_type:'datacenter', is_aa_agent:false })
  const [apiRes, setApiRes] = useState(null)
  const [botRes, setBotRes] = useState(null)
  const [events, setEvents] = useState([])

  useEffect(() => {
    api.get('/api/v1/api-security/abuse-events?limit=50').then(r => setEvents(r.data)).catch(()=>{})
  }, [])

  const checkApi = async () => {
    try { const { data } = await api.post('/api/v1/api-security/check', apiForm); setApiRes(data) }
    catch(e) { toast.error(e.response?.data?.detail || 'API check failed') }
  }
  const botScore = async () => {
    try { const { data } = await api.post('/api/v1/api-security/bot-score', botForm); setBotRes(data) }
    catch(e) { toast.error(e.response?.data?.detail || 'Bot scoring failed') }
  }

  const cols = [
    { key:'created_at', header:'Time', render:v=>fmtDate(v) },
    { key:'endpoint', header:'Endpoint', render:v=><span className="font-mono text-xs">{v}</span> },
    { key:'abuse_type', header:'Type', render:v=><span className="badge-yellow capitalize">{v?.replace(/_/g,' ')}</span> },
    { key:'abuse_score', header:'Score', render:v=><ScoreBar score={v}/> },
    { key:'action_taken', header:'Action', render:v=><span className={v==='block'?'badge-red':v==='throttle'?'badge-yellow':'badge-green'}>{v}</span> },
    { key:'ip_address', header:'IP' },
  ]

  return (
    <div className="space-y-5">
      <PageHeader title="API Security" sub="Abuse detection · Bot scoring · FAPI 2.0 validation">
        <button className="btn-secondary" onClick={()=>exportCSV(events,'api_abuse.csv')}><Download size={14}/>CSV</button>
      </PageHeader>
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2"><Lock size={15} className="text-primary-400"/>API Abuse Checker</h3>
          <div className="grid grid-cols-2 gap-3 mb-4">
            <div><label className="label">Endpoint</label><input className="input" value={apiForm.endpoint} onChange={e=>setApiForm(f=>({...f,endpoint:e.target.value}))}/></div>
            <div><label className="label">Method</label>
              <select className="select" value={apiForm.method} onChange={e=>setApiForm(f=>({...f,method:e.target.value}))}>
                {['GET','POST','PUT','PATCH','DELETE'].map(m=><option key={m}>{m}</option>)}
              </select>
            </div>
            <div><label className="label">Client IP</label><input className="input" value={apiForm.ip_address} onChange={e=>setApiForm(f=>({...f,ip_address:e.target.value}))}/></div>
            <div><label className="label">Client ID</label><input className="input" value={apiForm.client_id} onChange={e=>setApiForm(f=>({...f,client_id:e.target.value}))}/></div>
          </div>
          <button onClick={checkApi} className="btn-primary w-full"><Play size={14}/>Check Request</button>
          {apiRes && (
            <div className={`mt-4 p-4 rounded-lg border ${apiRes.is_abuse?'bg-danger-500/10 border-danger-500/30':'bg-success-500/10 border-success-500/30'}`}>
              <div className="flex justify-between items-center mb-2">
                <span className="font-bold">{apiRes.is_abuse?'🚨 Abuse Detected':'✅ Normal'}</span>
                <span className={apiRes.action==='block'?'badge-red':apiRes.action==='throttle'?'badge-yellow':'badge-green'}>{apiRes.action}</span>
              </div>
              <ScoreBar score={apiRes.score}/>
              <p className="text-xs text-slate-400 mt-2">{apiRes.reason}</p>
            </div>
          )}
        </div>
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2"><Bot size={15} className="text-primary-400"/>Bot Scorer</h3>
          <div className="grid grid-cols-2 gap-3 mb-4">
            {[['Timing Variance (ms)','timing_variance_ms','number'],['Mouse Entropy','mouse_entropy','number'],['Scroll Events','scroll_events','number'],['ASN Type','asn_type','text']].map(([l,k,t])=>(
              <div key={k}><label className="label">{l}</label>
                <input className="input" type={t} value={botForm[k]} onChange={e=>setBotForm(f=>({...f,[k]:t==='number'?+e.target.value:e.target.value}))}/>
              </div>
            ))}
          </div>
          <button onClick={botScore} className="btn-primary w-full"><Bot size={14}/>Score Bot Signals</button>
          {botRes && (
            <div className={`mt-4 p-4 rounded-lg border ${botRes.is_bot?'bg-danger-500/10 border-danger-500/30':'bg-success-500/10 border-success-500/30'}`}>
              <div className="flex justify-between items-center mb-2">
                <span className="font-bold">{botRes.is_bot?'🤖 Bot Detected':'👤 Human'}</span>
                <span className="badge-slate capitalize">{botRes.category}</span>
              </div>
              <ScoreBar score={botRes.confidence}/>
            </div>
          )}
        </div>
      </div>
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">API Abuse Events</h3>
        <DataTable columns={cols} data={events} loading={false}/>
      </div>
    </div>
  )
}
