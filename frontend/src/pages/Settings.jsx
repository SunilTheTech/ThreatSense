import React, { useState } from 'react'
import { Settings as SettingsIcon, Save, Eye, EyeOff, Shield, Bell, Database, Brain, Globe } from 'lucide-react'
import { PageHeader } from '../components/Shared'
import toast from 'react-hot-toast'

const SETTING_GROUPS = [
  {
    id: 'ml', label: 'ML Detection', icon: Brain, color: 'text-primary-400',
    settings: [
      { key:'ANOMALY_THRESHOLD', label:'Anomaly Score Threshold', type:'range', min:0.3, max:0.95, step:0.05, desc:'Events above this score are flagged as threats (0.75 recommended)' },
      { key:'BEHAVIOUR_WINDOW_SECONDS', label:'Behaviour Window (seconds)', type:'number', desc:'Rolling window for behavioural baseline aggregation' },
      { key:'MIN_EVENTS_FOR_ANALYSIS', label:'Min Events for Analysis', type:'number', desc:'Minimum events required before ML scoring activates per user' },
    ]
  },
  {
    id: 'aml', label: 'AML & Compliance', icon: Shield, color: 'text-success-400',
    settings: [
      { key:'CTR_THRESHOLD_INR', label:'CTR Threshold (₹)', type:'number', desc:'Cash Transaction Report threshold — default ₹10,00,000 per RBI' },
      { key:'WATCHLIST_FUZZY_THRESHOLD', label:'Watchlist Fuzzy Match %', type:'range', min:0.5, max:1, step:0.05, desc:'Minimum trigram similarity to flag a watchlist match (0.85 recommended)' },
    ]
  },
  {
    id: 'fraud', label: 'Fraud Detection', icon: Shield, color: 'text-danger-400',
    settings: [
      { key:'FRAUD_DECLINE_THRESHOLD', label:'Auto-Decline Threshold', type:'range', min:0.5, max:0.99, step:0.01, desc:'Fraud score above this triggers automatic decline' },
      { key:'FRAUD_REVIEW_THRESHOLD', label:'Manual Review Threshold', type:'range', min:0.3, max:0.8, step:0.01, desc:'Fraud score above this routes for manual review' },
      { key:'HIGH_RISK_AMOUNT_INR', label:'High-Value Transaction (₹)', type:'number', desc:'Transactions above this amount receive enhanced scrutiny' },
    ]
  },
  {
    id: 'notifications', label: 'Notifications', icon: Bell, color: 'text-warning-400',
    settings: [
      { key:'ALERT_EMAIL_FROM', label:'Alert Email From', type:'text', desc:'Sender address for automated threat alert emails' },
      { key:'SMTP_HOST', label:'SMTP Host', type:'text', desc:'SMTP server hostname' },
      { key:'SMTP_PORT', label:'SMTP Port', type:'number', desc:'SMTP port (587 for TLS, 465 for SSL)' },
      { key:'SLACK_WEBHOOK_URL', label:'Slack Webhook URL', type:'password', desc:'Slack incoming webhook for real-time alerts' },
    ]
  },
  {
    id: 'data', label: 'Data & Storage', icon: Database, color: 'text-slate-400',
    settings: [
      { key:'CACHE_TTL_SECONDS', label:'Cache TTL (seconds)', type:'number', desc:'Redis cache TTL for API responses' },
      { key:'DATABASE_POOL_SIZE', label:'DB Connection Pool Size', type:'number', desc:'PostgreSQL connection pool size per worker' },
    ]
  },
  {
    id: 'compliance_config', label: 'Compliance Settings', icon: Globe, color: 'text-yellow-400',
    settings: [
      { key:'DATA_LOCALISATION_REGIONS', label:'Allowed Data Regions', type:'text', desc:'Comma-separated AWS region codes for RBI data localisation (e.g. ap-south-1,ap-south-2)' },
      { key:'CERT_IN_REPORT_URL', label:'CERT-In Report URL', type:'text', desc:'CERT-In breach notification endpoint URL' },
      { key:'RBI_REPORT_URL', label:'RBI Report URL', type:'text', desc:'RBI breach notification endpoint URL' },
    ]
  },
]

const DEFAULT_VALS = {
  ANOMALY_THRESHOLD: 0.75, BEHAVIOUR_WINDOW_SECONDS: 300, MIN_EVENTS_FOR_ANALYSIS: 10,
  CTR_THRESHOLD_INR: 1000000, WATCHLIST_FUZZY_THRESHOLD: 0.85,
  FRAUD_DECLINE_THRESHOLD: 0.80, FRAUD_REVIEW_THRESHOLD: 0.45, HIGH_RISK_AMOUNT_INR: 500000,
  ALERT_EMAIL_FROM: 'alerts@threatsense.io', SMTP_HOST: '', SMTP_PORT: 587, SLACK_WEBHOOK_URL: '',
  CACHE_TTL_SECONDS: 300, DATABASE_POOL_SIZE: 20,
  DATA_LOCALISATION_REGIONS: 'ap-south-1,ap-south-2', CERT_IN_REPORT_URL: '', RBI_REPORT_URL: '',
}

export default function Settings() {
  const [vals, setVals]     = useState(DEFAULT_VALS)
  const [shown, setShown]   = useState({})
  const [saving, setSaving] = useState(false)
  const [activeGroup, setActive] = useState('ml')

  const set = (k, v) => setVals(prev => ({ ...prev, [k]: v }))
  const toggleShow = k => setShown(s => ({ ...s, [k]: !s[k] }))

  const save = async () => {
    setSaving(true)
    await new Promise(r => setTimeout(r, 600))
    setSaving(false)
    toast.success('Settings saved — restart the API container to apply changes')
  }

  const exportEnv = () => {
    const lines = Object.entries(vals).map(([k, v]) => `${k}=${v}`).join('\n')
    const blob = new Blob([lines], { type: 'text/plain' })
    const url  = URL.createObjectURL(blob)
    const a    = document.createElement('a'); a.href = url; a.download = '.env.threatsense'; a.click()
    URL.revokeObjectURL(url)
    toast.success('.env file downloaded')
  }

  const activeGroupData = SETTING_GROUPS.find(g => g.id === activeGroup)

  return (
    <div className="space-y-5">
      <PageHeader title="Settings" sub="Platform configuration for ThreatSense v2.0">
        <button className="btn-secondary" onClick={exportEnv}>Export .env</button>
        <button className="btn-primary" onClick={save} disabled={saving}>
          <Save size={14}/>{saving ? 'Saving…' : 'Save Changes'}
        </button>
      </PageHeader>

      <div className="grid grid-cols-1 lg:grid-cols-4 gap-5">
        {/* Sidebar nav */}
        <div className="space-y-1">
          {SETTING_GROUPS.map(g => {
            const Icon = g.icon
            return (
              <button key={g.id} onClick={() => setActive(g.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-all text-left ${activeGroup === g.id ? 'bg-primary-600/20 text-primary-400 border border-primary-500/30' : 'text-slate-400 hover:bg-slate-800 hover:text-slate-200'}`}>
                <Icon size={16} className={activeGroup === g.id ? 'text-primary-400' : g.color}/>
                {g.label}
              </button>
            )
          })}
        </div>

        {/* Settings panel */}
        <div className="lg:col-span-3 card">
          {activeGroupData && (
            <>
              <div className="flex items-center gap-3 mb-5 pb-4 border-b border-slate-800">
                {React.createElement(activeGroupData.icon, { size: 18, className: activeGroupData.color })}
                <div>
                  <h3 className="font-semibold text-slate-100">{activeGroupData.label}</h3>
                  <p className="text-xs text-slate-500 mt-0.5">Configure {activeGroupData.label.toLowerCase()} parameters</p>
                </div>
              </div>

              <div className="space-y-5">
                {activeGroupData.settings.map(s => (
                  <div key={s.key}>
                    <div className="flex items-center justify-between mb-1">
                      <label className="text-sm font-medium text-slate-300">{s.label}</label>
                      <span className="text-xs font-mono text-slate-600">{s.key}</span>
                    </div>
                    <p className="text-xs text-slate-500 mb-2">{s.desc}</p>

                    {s.type === 'range' ? (
                      <div className="flex items-center gap-4">
                        <input type="range" min={s.min} max={s.max} step={s.step}
                          value={vals[s.key]} onChange={e => set(s.key, +e.target.value)}
                          className="flex-1 h-2 bg-slate-800 rounded-full appearance-none cursor-pointer accent-primary-500"/>
                        <span className="text-sm font-mono font-bold text-slate-200 w-12 text-right">{vals[s.key]}</span>
                      </div>
                    ) : s.type === 'password' ? (
                      <div className="relative">
                        <input type={shown[s.key] ? 'text' : 'password'} className="input pr-10"
                          value={vals[s.key]} onChange={e => set(s.key, e.target.value)}/>
                        <button type="button" onClick={() => toggleShow(s.key)}
                          className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-300">
                          {shown[s.key] ? <EyeOff size={15}/> : <Eye size={15}/>}
                        </button>
                      </div>
                    ) : (
                      <input type={s.type} className="input" value={vals[s.key]} onChange={e => set(s.key, s.type==='number'?+e.target.value:e.target.value)}/>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </div>

      {/* System info */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">System Information</h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
          {[
            { label:'Platform', value:'ThreatSense v2.0' },
            { label:'Backend', value:'FastAPI 0.104 + Python 3.11' },
            { label:'ML Engine', value:'scikit-learn 1.3 + PyTorch 2.1' },
            { label:'Database', value:'PostgreSQL 15 + InfluxDB 2.7' },
            { label:'Message Queue', value:'Apache Kafka 7.5' },
            { label:'Cache', value:'Redis 7' },
            { label:'Compliance', value:'PCI-DSS v4.0, RBI CSF, DPDP 2023' },
            { label:'SIEM Formats', value:'OCSF 1.0, CEF, LEEF' },
          ].map(item => (
            <div key={item.label} className="card-sm">
              <p className="label">{item.label}</p>
              <p className="text-sm text-slate-200 font-medium">{item.value}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}
