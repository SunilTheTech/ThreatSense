// ── FRAUD PAGE ────────────────────────────────────────────────────────────────
import React, { useState, useEffect } from 'react'
import { CreditCard, Download, RefreshCw, Play, CheckCircle } from 'lucide-react'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'
import api from '../api/client'
import { StatCard, DataTable, PageHeader, StatusBadge, ScoreBar, Modal } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

export default function Fraud() {
  const [events, setEvents]   = useState([])
  const [summary, setSummary] = useState(null)
  const [loading, setLoading] = useState(true)
  const [scoring, setScoring] = useState(false)
  const [result, setResult]   = useState(null)
  const [txn, setTxn] = useState({
    transaction_id: `TXN-${Date.now()}`, account_id:'ACC001',
    card_bin:'411111', card_last4:'1234', amount:50000,
    currency:'INR', merchant_id:'MER001', merchant_mcc:'5411',
    channel:'CNP', ip_address:'103.21.58.1', device_id:'DEV001',
    geo_country:'IN', geo_city:'Mumbai', geo_lat:19.07, geo_lon:72.87,
  })

  const load = async () => {
    setLoading(true)
    try {
      const [e, s] = await Promise.all([api.get('/api/v1/fraud/events?limit=100'), api.get('/api/v1/fraud/summary')])
      setEvents(e.data); setSummary(s.data)
    } catch {} finally { setLoading(false) }
  }

  useEffect(() => { load() }, [])

  const score = async () => {
    setScoring(true)
    try {
      const { data } = await api.post('/api/v1/fraud/score', { ...txn, transaction_id:`TXN-${Date.now()}` })
      setResult(data); toast.success(`Decision: ${data.decision.toUpperCase()} (score: ${(data.overall_score*100).toFixed(0)}%)`)
      load()
    } catch(e) { toast.error('Scoring failed: ' + (e.response?.data?.detail || e.message)) }
    finally { setScoring(false) }
  }

  const cols = [
    { key:'created_at', header:'Time', render:v=>fmtDate(v) },
    { key:'account_id', header:'Account' },
    { key:'amount', header:'Amount', render:v=>`₹${(v||0).toLocaleString('en-IN')}` },
    { key:'fraud_type', header:'Type', render:v=><span className="capitalize">{v?.replace(/_/g,' ')}</span> },
    { key:'fraud_score', header:'Score', render:v=><ScoreBar score={v}/> },
    { key:'decision', header:'Decision', render:v=><StatusBadge status={v}/> },
    { key:'is_confirmed', header:'Confirmed', render:v=>v?<span className="badge-red">Yes</span>:<span className="badge-slate">No</span> },
  ]

  const barData = summary?.by_type ? Object.entries(summary.by_type).map(([k,v])=>({ name:k.replace(/_/g,' '), count:v })) : []

  return (
    <div className="space-y-5">
      <PageHeader title="Fraud Detection" sub="Real-time card & transaction fraud scoring">
        <button className="btn-secondary" onClick={()=>exportCSV(events,'fraud.csv')}><Download size={14}/>CSV</button>
        <button className="btn-secondary" onClick={()=>exportPDF({ title:'Fraud Report', columns:[ {key:'created_at',header:'Time'},{key:'account_id',header:'Account'},{key:'amount',header:'Amount'},{key:'fraud_type',header:'Type'},{key:'decision',header:'Decision'} ], rows:events, filename:'fraud.pdf', summary:[{label:'Total',value:summary?.total_events||0},{label:'Confirmed',value:summary?.confirmed_fraud||0},{label:'Declined',value:summary?.total_declined||0}] })}><Download size={14}/>PDF</button>
        <button className="btn-primary" onClick={load}><RefreshCw size={14}/>Refresh</button>
      </PageHeader>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Total Scored" value={summary?.total_events??'—'} icon={CreditCard} color="primary" loading={loading}/>
        <StatCard label="Confirmed Fraud" value={summary?.confirmed_fraud??'—'} icon={CreditCard} color="red" loading={loading}/>
        <StatCard label="Declined" value={summary?.total_declined??'—'} icon={CreditCard} color="orange" loading={loading}/>
        <StatCard label="Under Review" value={summary?.total_reviewed??'—'} icon={CreditCard} color="yellow" loading={loading}/>
      </div>

      {/* Scorer */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2"><Play size={15} className="text-primary-400"/>Live Fraud Scorer</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-4">
          {[['Amount (INR)','amount','number'],['Card BIN','card_bin','text'],['Card Last4','card_last4','text'],['Source IP','ip_address','text'],['Account ID','account_id','text'],['Channel','channel','text'],['Country','geo_country','text'],['MCC','merchant_mcc','text']].map(([l,k,t])=>(
            <div key={k}>
              <label className="label">{l}</label>
              <input className="input" type={t} value={txn[k]} onChange={e=>setTxn(f=>({...f,[k]:t==='number'?+e.target.value:e.target.value}))}/>
            </div>
          ))}
        </div>
        <button onClick={score} disabled={scoring} className="btn-primary">
          <Play size={14}/>{scoring?'Scoring…':'Score Transaction'}
        </button>

        {result && (
          <div className={`mt-4 p-4 rounded-lg border ${result.decision==='decline'?'bg-danger-500/10 border-danger-500/30':result.decision==='review'?'bg-warning-500/10 border-warning-500/30':'bg-success-500/10 border-success-500/30'}`}>
            <div className="flex items-center justify-between mb-3">
              <span className="font-bold text-lg capitalize">{result.decision}</span>
              <span className="text-2xl font-bold">{(result.overall_score*100).toFixed(1)}%</span>
            </div>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-sm">
              {[['Velocity',result.feature_scores?.velocity],['Device',result.device_risk],['Rules',result.feature_scores?.rules],['Geo',result.geo_risk]].map(([l,v])=>(
                <div key={l} className="card-sm">
                  <p className="label">{l}</p>
                  <ScoreBar score={v}/>
                </div>
              ))}
            </div>
            {result.rules_fired?.length > 0 && (
              <div className="mt-3">
                <p className="label mb-1">Rules triggered</p>
                <div className="flex flex-wrap gap-1">
                  {result.rules_fired.map(r=><span key={r} className="badge-red text-xs">{r}</span>)}
                </div>
              </div>
            )}
            <p className="text-xs text-slate-400 mt-3">{result.explanation}</p>
          </div>
        )}
      </div>

      {/* By type bar */}
      {barData.length>0 && (
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4">Fraud Events by Type</h3>
          <ResponsiveContainer width="100%" height={160}>
            <BarChart data={barData} margin={{left:-20}}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b"/>
              <XAxis dataKey="name" tick={{fontSize:10,fill:'#64748b'}} tickLine={false}/>
              <YAxis tick={{fontSize:10,fill:'#64748b'}} tickLine={false} axisLine={false}/>
              <Tooltip contentStyle={{background:'#1e293b',border:'1px solid #334155',borderRadius:'8px',fontSize:'12px'}}/>
              <Bar dataKey="count" fill="#6366f1" radius={[4,4,0,0]}/>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}

      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">Fraud Events</h3>
        <DataTable columns={cols} data={events} loading={loading}/>
      </div>
    </div>
  )
}
