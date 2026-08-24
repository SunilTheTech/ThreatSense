import React, { useState } from 'react'
import { Fingerprint, ShieldCheck, Smartphone, Play, Download } from 'lucide-react'
import api from '../api/client'
import { PageHeader, ScoreBar } from '../components/Shared'
import toast from 'react-hot-toast'

export default function Identity() {
  const [mfaForm, setMfa] = useState({ user_id:'usr-001', device_id:'DEV001', ip_address:'103.21.58.1', geo:{ country:'SG', lat:1.35, lon:103.8 } })
  const [ztForm,  setZt]  = useState({ user_id:'usr-001', endpoint:'/api/v1/compliance', device_id:'DEV001', ip_address:'103.21.58.1', user_risk:0.3, device_risk:0.2, session_age_m:120 })
  const [upiForm, setUpi] = useState({ mobile:'9876543210', device_id:'DEV001' })
  const [mfaRes,  setMfaRes]  = useState(null)
  const [ztRes,   setZtRes]   = useState(null)
  const [upiRes,  setUpiRes]  = useState(null)

  const decideMFA = async () => {
    try {
      const { data } = await api.post('/api/v1/identity/mfa/decide', mfaForm)
      setMfaRes(data)
      toast.success(`MFA decision: ${data.method.toUpperCase()}`)
    } catch(e) { toast.error(e.response?.data?.detail || 'MFA decision failed') }
  }

  const evalZT = async () => {
    try {
      const { data } = await api.post('/api/v1/identity/zero-trust/evaluate', ztForm)
      setZtRes(data)
      toast.success(data.allowed ? 'Access Granted' : 'Access Blocked')
    } catch(e) { toast.error(e.response?.data?.detail || 'Zero Trust eval failed') }
  }

  const checkSim = async () => {
    try {
      const { data } = await api.post('/api/v1/identity/upi/check-sim-swap', upiForm)
      setUpiRes(data)
    } catch(e) { toast.error('SIM-swap check failed') }
  }

  const MFA_COLORS = { none:'badge-green', otp:'badge-blue', totp:'badge-yellow', biometric:'badge-red' }

  return (
    <div className="space-y-5">
      <PageHeader title="Identity & Zero Trust" sub="Adaptive MFA · Zero Trust per-request · UPI fraud monitoring"/>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Adaptive MFA */}
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2">
            <Fingerprint size={15} className="text-primary-400"/>Adaptive MFA Engine
          </h3>
          <div className="grid grid-cols-2 gap-3 mb-4">
            {[['User ID','user_id'],['Device ID','device_id'],['IP Address','ip_address']].map(([l,k])=>(
              <div key={k}>
                <label className="label">{l}</label>
                <input className="input" value={mfaForm[k]}
                  onChange={e=>setMfa(f=>({...f,[k]:e.target.value}))}/>
              </div>
            ))}
            <div>
              <label className="label">Geo Country</label>
              <input className="input" value={mfaForm.geo.country}
                onChange={e=>setMfa(f=>({...f,geo:{...f.geo,country:e.target.value}}))}/>
            </div>
          </div>
          <button onClick={decideMFA} className="btn-primary w-full">
            <Play size={14}/>Decide MFA Level
          </button>
          {mfaRes && (
            <div className="mt-4 p-4 bg-slate-800 rounded-lg space-y-3">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-slate-200">Decision</span>
                <span className={MFA_COLORS[mfaRes.method]||'badge-slate'}>
                  {mfaRes.method?.toUpperCase()}
                </span>
              </div>
              <div className="space-y-1.5 text-sm">
                <div className="flex justify-between">
                  <span className="text-slate-400">Risk Score</span>
                  <span className="font-mono">{(mfaRes.risk_score*100).toFixed(1)}%</span>
                </div>
                <ScoreBar score={mfaRes.risk_score}/>
                <div className="flex justify-between">
                  <span className="text-slate-400">Session TTL</span>
                  <span>{mfaRes.session_ttl_min} min</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">MFA Required</span>
                  <span className={mfaRes.mfa_required?'text-danger-400':'text-success-400'}>
                    {mfaRes.mfa_required?'Yes':'No'}
                  </span>
                </div>
              </div>
              <p className="text-xs text-slate-500 border-t border-slate-700 pt-2">{mfaRes.reason}</p>
            </div>
          )}
        </div>

        {/* Zero Trust */}
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2">
            <ShieldCheck size={15} className="text-primary-400"/>Zero Trust Evaluator
          </h3>
          <div className="grid grid-cols-2 gap-3 mb-4">
            {[['User ID','user_id','text'],['Endpoint','endpoint','text'],
              ['Device ID','device_id','text'],['IP Address','ip_address','text'],
              ['User Risk (0–1)','user_risk','number'],['Device Risk (0–1)','device_risk','number'],
              ['Session Age (min)','session_age_m','number']
            ].map(([l,k,t])=>(
              <div key={k}>
                <label className="label">{l}</label>
                <input className="input" type={t}
                  step={t==='number'?'0.05':undefined} min={0} max={t==='number'&&k.includes('risk')?1:undefined}
                  value={ztForm[k]}
                  onChange={e=>setZt(f=>({...f,[k]:t==='number'?+e.target.value:e.target.value}))}/>
              </div>
            ))}
          </div>
          <button onClick={evalZT} className="btn-primary w-full">
            <ShieldCheck size={14}/>Evaluate Access
          </button>
          {ztRes && (
            <div className={`mt-4 p-4 rounded-lg border ${ztRes.allowed
              ?'bg-success-500/10 border-success-500/30'
              :'bg-danger-500/10 border-danger-500/30'}`}>
              <div className="flex items-center justify-between mb-2">
                <span className="font-bold text-lg">
                  {ztRes.allowed?'✅ Granted':'🚫 Denied'}
                </span>
                <span className="font-mono text-lg">
                  {(ztRes.trust_score*100).toFixed(0)}%
                </span>
              </div>
              {ztRes.require_mfa && (
                <p className="text-warning-400 text-sm mb-2">⚠ Step-up MFA required</p>
              )}
              <p className="text-xs text-slate-400">{ztRes.reason}</p>
              <p className="text-xs text-slate-600 mt-1 font-mono">Audit: {ztRes.audit_ref}</p>
            </div>
          )}
        </div>
      </div>

      {/* UPI Fraud */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4 flex items-center gap-2">
          <Smartphone size={15} className="text-primary-400"/>UPI Fraud Detection
        </h3>
        <div className="flex flex-wrap gap-3 mb-4">
          <div className="flex-1 min-w-36">
            <label className="label">Mobile Number</label>
            <input className="input" placeholder="10-digit mobile"
              value={upiForm.mobile}
              onChange={e=>setUpi(f=>({...f,mobile:e.target.value}))}/>
          </div>
          <div className="flex-1 min-w-36">
            <label className="label">Device ID</label>
            <input className="input"
              value={upiForm.device_id}
              onChange={e=>setUpi(f=>({...f,device_id:e.target.value}))}/>
          </div>
          <div className="flex items-end">
            <button onClick={checkSim} className="btn-primary">
              <Smartphone size={14}/>Check SIM-Swap
            </button>
          </div>
        </div>
        {upiRes && (
          <div className={`p-4 rounded-lg border ${upiRes.sim_swap_suspected
            ?'bg-danger-500/10 border-danger-500/30'
            :'bg-success-500/10 border-success-500/30'}`}>
            <p className="font-semibold mb-3">
              {upiRes.sim_swap_suspected?'🚨 SIM-Swap Suspected':'✅ No SIM-Swap Detected'}
            </p>
            <div className="grid grid-cols-3 gap-4 text-sm">
              <div>
                <p className="label">Devices (24h)</p>
                <p className="text-slate-200 font-bold text-xl">{upiRes.distinct_devices_24h}</p>
              </div>
              <div>
                <p className="label mb-1">Risk Score</p>
                <ScoreBar score={upiRes.risk_score}/>
              </div>
              <div>
                <p className="label">Action</p>
                <p className="text-slate-300 capitalize text-xs mt-1">
                  {upiRes.action?.replace(/_/g,' ')}
                </p>
              </div>
            </div>
          </div>
        )}

        {/* UPI quick reference */}
        <div className="mt-4 grid grid-cols-1 md:grid-cols-3 gap-3">
          {[
            { title:'SIM-Swap Detection', desc:'Detects same mobile used on multiple devices within 24h — a strong signal of SIM swap fraud.' },
            { title:'VPA Enumeration', desc:'Flags automated UPI VPA lookups exceeding 50/hour from a single device — bot-driven account harvesting.' },
            { title:'Collect Fraud', desc:'Alerts when >5 pending collect requests target the same VPA — common in fraudulent payment request scams.' },
          ].map(c=>(
            <div key={c.title} className="card-sm">
              <p className="text-sm font-semibold text-slate-200 mb-1">{c.title}</p>
              <p className="text-xs text-slate-500">{c.desc}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
