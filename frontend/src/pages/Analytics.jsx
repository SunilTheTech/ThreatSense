import React, { useState, useEffect } from 'react'
import { BarChart3, Download, RefreshCw, FileText, Table } from 'lucide-react'
import {
  AreaChart, Area, BarChart, Bar, LineChart, Line,
  PieChart, Pie, Cell, XAxis, YAxis, CartesianGrid,
  Tooltip, Legend, ResponsiveContainer
} from 'recharts'
import api from '../api/client'
import { PageHeader, StatCard, DataTable, SeverityBadge } from '../components/Shared'
import { exportCSV, exportPDF, fmtDate } from '../utils/export'
import toast from 'react-hot-toast'

const COLORS = ['#6366f1','#22c55e','#f59e0b','#ef4444','#8b5cf6','#06b6d4','#f97316','#ec4899']

const REPORT_TYPES = [
  { id:'threat_summary',  label:'Threat Summary',      desc:'All detected threats with severity breakdown' },
  { id:'fraud_analysis',  label:'Fraud Analysis',      desc:'Card fraud events, scores, and decisions' },
  { id:'aml_cases',       label:'AML Cases',           desc:'Anti-money laundering case register' },
  { id:'compliance',      label:'Compliance Report',   desc:'PCI-DSS, RBI, DPDP coverage matrix' },
  { id:'risk_scores',     label:'User Risk Scores',    desc:'Top risk-ranked users and departments' },
  { id:'incident_log',    label:'Incident Log',        desc:'Security incidents with CERT-In status' },
  { id:'ioc_summary',     label:'IOC Summary',         desc:'Threat intelligence indicators' },
  { id:'api_abuse',       label:'API Abuse Log',       desc:'API security events and bot detections' },
]

export default function Analytics() {
  const [timeline, setTimeline]   = useState([])
  const [geo, setGeo]             = useState([])
  const [riskUsers, setRiskUsers] = useState([])
  const [threats, setThreats]     = useState([])
  const [fraudEvents, setFraud]   = useState([])
  const [iocs, setIocs]           = useState([])
  const [incidents, setIncidents] = useState([])
  const [amlCases, setAml]        = useState([])
  const [loading, setLoading]     = useState(true)
  const [days, setDays]           = useState(7)
  const [genLoading, setGenLoading] = useState('')

  const load = async () => {
    setLoading(true)
    try {
      const [t, g, r, th, f, i, inc, aml] = await Promise.all([
        api.get(`/api/v1/analytics/timeline?days=${days}`),
        api.get('/api/v1/analytics/geo?hours=168'),
        api.get('/api/v1/analytics/risk-scores?limit=10'),
        api.get('/api/v1/threats/?limit=500'),
        api.get('/api/v1/fraud/events?limit=200').catch(()=>({data:[]})),
        api.get('/api/v1/threat-intel/iocs?limit=200').catch(()=>({data:[]})),
        api.get('/api/v1/incidents/?limit=100').catch(()=>({data:[]})),
        api.get('/api/v1/aml/cases?limit=100').catch(()=>({data:[]})),
      ])
      setTimeline(t.data); setGeo(g.data); setRiskUsers(r.data)
      setThreats(th.data); setFraud(f.data); setIocs(i.data)
      setIncidents(inc.data); setAml(aml.data)
    } catch(e) { toast.error('Failed to load analytics') }
    finally { setLoading(false) }
  }

  useEffect(() => { load() }, [days])

  // ── Computed data ──────────────────────────────────────────────
  const threatByType = threats.reduce((acc, t) => {
    const k = t.threat_type?.replace(/_/g,' ') || 'unknown'
    acc[k] = (acc[k]||0)+1; return acc
  }, {})
  const typeData = Object.entries(threatByType).map(([name,value])=>({name,value}))

  const severityData = ['critical','high','medium','low'].map(s=>({
    name: s, value: threats.filter(t=>t.severity===s).length
  }))

  const fraudDecisions = ['approve','review','decline'].map(d=>({
    name: d, value: fraudEvents.filter(f=>f.decision===d).length
  }))

  const iocBySeverity = iocs.reduce((acc,i)=>{ acc[i.severity]=(acc[i.severity]||0)+1; return acc },{})
  const iocData = Object.entries(iocBySeverity).map(([name,value])=>({name,value}))

  // ── Export functions ───────────────────────────────────────────
  const genReport = async (type) => {
    setGenLoading(type)
    await new Promise(r => setTimeout(r, 400))
    try {
      switch(type) {
        case 'threat_summary':
          exportPDF({
            title: 'Threat Summary Report',
            subtitle: `Generated ${new Date().toLocaleDateString()} — ThreatSense v2.0`,
            filename: 'threat_summary.pdf',
            summary: [
              { label:'Total Threats', value: threats.length },
              { label:'Critical',      value: threats.filter(t=>t.severity==='critical').length },
              { label:'High',          value: threats.filter(t=>t.severity==='high').length },
              { label:'Open',          value: threats.filter(t=>t.status==='open').length },
            ],
            columns: [
              { key:'threat_type',      header:'Threat Type' },
              { key:'severity',         header:'Severity' },
              { key:'status',           header:'Status' },
              { key:'source_ip',        header:'Source IP' },
              { key:'confidence_score', header:'Confidence' },
              { key:'mitre_technique',  header:'MITRE ATT&CK' },
              { key:'created_at',       header:'Detected At' },
            ],
            rows: threats.map(t=>({...t, created_at: fmtDate(t.created_at), confidence_score: t.confidence_score?(t.confidence_score*100).toFixed(0)+'%':'—'})),
          }); break

        case 'fraud_analysis':
          exportPDF({
            title: 'Fraud Detection Report',
            subtitle: `${fraudEvents.length} events analysed`,
            filename: 'fraud_analysis.pdf',
            summary: [
              { label:'Total Events', value: fraudEvents.length },
              { label:'Declined',     value: fraudEvents.filter(f=>f.decision==='decline').length },
              { label:'Reviewed',     value: fraudEvents.filter(f=>f.decision==='review').length },
              { label:'Confirmed',    value: fraudEvents.filter(f=>f.is_confirmed).length },
            ],
            columns: [
              { key:'created_at',   header:'Time' },
              { key:'account_id',   header:'Account' },
              { key:'amount',       header:'Amount (INR)' },
              { key:'fraud_type',   header:'Fraud Type' },
              { key:'fraud_score',  header:'Score' },
              { key:'decision',     header:'Decision' },
              { key:'is_confirmed', header:'Confirmed' },
            ],
            rows: fraudEvents.map(f=>({...f, created_at:fmtDate(f.created_at), amount:`₹${(f.amount||0).toLocaleString('en-IN')}`, fraud_score:f.fraud_score?(f.fraud_score*100).toFixed(0)+'%':'—', is_confirmed:f.is_confirmed?'Yes':'No'})),
          }); break

        case 'aml_cases':
          exportPDF({
            title: 'AML Case Register',
            subtitle: 'Anti-Money Laundering — Suspicious Activity Report Register',
            filename: 'aml_cases.pdf',
            summary: [
              { label:'Total Cases', value: amlCases.length },
              { label:'Open',        value: amlCases.filter(c=>c.status==='open').length },
              { label:'SAR Filed',   value: amlCases.filter(c=>c.status==='sar_filed').length },
            ],
            columns: [
              { key:'case_number',     header:'Case Number' },
              { key:'subject_account', header:'Subject Account' },
              { key:'subject_name',    header:'Subject Name' },
              { key:'total_amount',    header:'Total Amount' },
              { key:'status',          header:'Status' },
              { key:'created_at',      header:'Created' },
            ],
            rows: amlCases.map(c=>({...c, created_at:fmtDate(c.created_at), total_amount:`₹${(c.total_amount||0).toLocaleString('en-IN')}`})),
          }); break

        case 'risk_scores':
          exportPDF({
            title: 'User Risk Score Report',
            subtitle: `Top ${riskUsers.length} risk-ranked users`,
            filename: 'user_risk_scores.pdf',
            summary: [{ label:'Users Ranked', value: riskUsers.length }],
            columns: [
              { key:'username',   header:'Username' },
              { key:'department', header:'Department' },
              { key:'risk_score', header:'Risk Score' },
            ],
            rows: riskUsers.map(u=>({...u, risk_score:(u.risk_score*100).toFixed(1)+'%'})),
          }); break

        case 'incident_log':
          exportPDF({
            title: 'Security Incident Log',
            subtitle: 'Incident register with regulatory notification status',
            filename: 'incident_log.pdf',
            summary: [
              { label:'Total', value: incidents.length },
              { label:'CERT-In Filed', value: incidents.filter(i=>i.cert_in_ref).length },
              { label:'RBI Filed', value: incidents.filter(i=>i.rbi_ref).length },
            ],
            columns: [
              { key:'incident_number', header:'Incident #' },
              { key:'title',           header:'Title' },
              { key:'severity',        header:'Severity' },
              { key:'status',          header:'Status' },
              { key:'cert_in_ref',     header:'CERT-In Ref' },
              { key:'rbi_ref',         header:'RBI Ref' },
              { key:'detected_at',     header:'Detected' },
            ],
            rows: incidents.map(i=>({...i, detected_at:fmtDate(i.detected_at), title:(i.title||'').slice(0,50)})),
          }); break

        case 'ioc_summary':
          exportPDF({
            title: 'Threat Intelligence IOC Report',
            filename: 'ioc_summary.pdf',
            summary: [{ label:'Total IOCs', value: iocs.length }, { label:'High Severity', value: iocs.filter(i=>i.severity==='high').length }],
            columns: [
              { key:'ioc_type',   header:'Type' },
              { key:'value',      header:'Value' },
              { key:'source',     header:'Source' },
              { key:'severity',   header:'Severity' },
              { key:'confidence', header:'Confidence' },
              { key:'hit_count',  header:'Hits' },
            ],
            rows: iocs.map(i=>({...i, confidence:i.confidence?(i.confidence*100).toFixed(0)+'%':'—'})),
          }); break

        case 'compliance':
          exportPDF({
            title: 'Compliance Coverage Report',
            subtitle: 'PCI-DSS v4.0 · RBI CSF · DPDP Act 2023 · ISO 27001',
            filename: 'compliance_report.pdf',
            summary: [],
            columns: [
              { key:'framework', header:'Framework' },
              { key:'score',     header:'Coverage %' },
              { key:'status',    header:'Status' },
              { key:'notes',     header:'Key Controls' },
            ],
            rows: [
              { framework:'PCI-DSS v4.0',                  score:'87%', status:'Compliant',  notes:'Req 7,8,10,11 — logging, access, audit' },
              { framework:'RBI Cyber Security Framework',   score:'74%', status:'Partial',    notes:'SOC, vuln mgmt, data localisation' },
              { framework:'SWIFT CSP',                      score:'65%', status:'Partial',    notes:'Mandatory controls 1–6 covered' },
              { framework:'GDPR / DPDP Act 2023',           score:'70%', status:'Partial',    notes:'Consent, DSR, breach notification' },
              { framework:'FAPI 2.0 / Open Banking',        score:'55%', status:'In Progress',notes:'OAuth 2.1 PAR, DPoP, PKCE' },
              { framework:'ISO 27001 / SOC 2 Type II',      score:'80%', status:'Compliant',  notes:'A.12, A.16, A.18 — ops, incident, audit' },
              { framework:'PMLA 2002 / FATF',               score:'75%', status:'Compliant',  notes:'Typologies, SAR, CRR, watchlist' },
            ],
          }); break

        case 'api_abuse':
          exportPDF({
            title: 'API Abuse & Security Report',
            filename: 'api_abuse_report.pdf',
            summary: [],
            columns: [
              { key:'endpoint',    header:'Endpoint' },
              { key:'abuse_type',  header:'Abuse Type' },
              { key:'abuse_score', header:'Score' },
              { key:'action_taken',header:'Action' },
              { key:'ip_address',  header:'IP' },
              { key:'created_at',  header:'Time' },
            ],
            rows: [],
          }); break
      }
      toast.success('Report generated!')
    } catch(e) { toast.error('Export failed: '+e.message) }
    finally { setGenLoading('') }
  }

  const genCSV = async (type) => {
    const dataMap = {
      threat_summary: threats.map(t=>({...t,created_at:fmtDate(t.created_at)})),
      fraud_analysis: fraudEvents.map(f=>({...f,created_at:fmtDate(f.created_at)})),
      aml_cases: amlCases.map(c=>({...c,created_at:fmtDate(c.created_at)})),
      risk_scores: riskUsers,
      incident_log: incidents.map(i=>({...i,detected_at:fmtDate(i.detected_at)})),
      ioc_summary: iocs,
    }
    const d = dataMap[type]
    if(d?.length) exportCSV(d, `${type}.csv`)
    else toast.error('No data to export')
  }

  return (
    <div className="space-y-6">
      <PageHeader title="Analytics & Reporting" sub="Executive dashboards, compliance exports, and downloadable reports">
        <select className="select w-28 py-1.5" value={days} onChange={e=>setDays(+e.target.value)}>
          {[7,14,30,60,90].map(d=><option key={d} value={d}>{d} days</option>)}
        </select>
        <button className="btn-primary" onClick={load}><RefreshCw size={14}/>Refresh</button>
      </PageHeader>

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Threats Detected" value={threats.length} icon={BarChart3} color="red" loading={loading}/>
        <StatCard label="Fraud Events" value={fraudEvents.length} icon={BarChart3} color="orange" loading={loading}/>
        <StatCard label="AML Cases" value={amlCases.length} icon={BarChart3} color="yellow" loading={loading}/>
        <StatCard label="Active IOCs" value={iocs.length} icon={BarChart3} color="primary" loading={loading}/>
      </div>

      {/* Timeline */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">Threat Timeline — {days} Day View</h3>
        <ResponsiveContainer width="100%" height={220}>
          <AreaChart data={timeline} margin={{left:-20,right:0}}>
            <defs>
              {['critical','high','medium','low'].map((k,i)=>(
                <linearGradient key={k} id={`g${k}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={COLORS[i+3]} stopOpacity={0.3}/>
                  <stop offset="95%" stopColor={COLORS[i+3]} stopOpacity={0}/>
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b"/>
            <XAxis dataKey="date" tick={{fontSize:10,fill:'#64748b'}} tickLine={false}/>
            <YAxis tick={{fontSize:10,fill:'#64748b'}} tickLine={false} axisLine={false}/>
            <Tooltip contentStyle={{background:'#1e293b',border:'1px solid #334155',borderRadius:'8px',fontSize:'12px'}}/>
            <Legend wrapperStyle={{fontSize:'11px'}}/>
            {['critical','high','medium','low'].map((k,i)=>(
              <Area key={k} type="monotone" dataKey={k} stackId="1" stroke={COLORS[i+3]} fill={`url(#g${k})`} strokeWidth={1.5}/>
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>

      {/* Charts row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4">By Severity</h3>
          <ResponsiveContainer width="100%" height={170}>
            <BarChart data={severityData} margin={{left:-20}}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b"/>
              <XAxis dataKey="name" tick={{fontSize:10,fill:'#64748b'}} tickLine={false}/>
              <YAxis tick={{fontSize:10,fill:'#64748b'}} tickLine={false} axisLine={false}/>
              <Tooltip contentStyle={{background:'#1e293b',border:'1px solid #334155',borderRadius:'8px',fontSize:'12px'}}/>
              <Bar dataKey="value" radius={[4,4,0,0]}>
                {severityData.map((_,i)=><Cell key={i} fill={COLORS[i+3]}/>)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4">Fraud Decisions</h3>
          <ResponsiveContainer width="100%" height={170}>
            <PieChart>
              <Pie data={fraudDecisions} cx="50%" cy="50%" innerRadius={45} outerRadius={70} paddingAngle={3} dataKey="value">
                {fraudDecisions.map((_,i)=><Cell key={i} fill={COLORS[i]}/>)}
              </Pie>
              <Tooltip contentStyle={{background:'#1e293b',border:'1px solid #334155',borderRadius:'8px',fontSize:'12px'}}/>
            </PieChart>
          </ResponsiveContainer>
          <div className="flex justify-around text-xs">
            {fraudDecisions.map((d,i)=>(
              <div key={d.name} className="text-center">
                <div className="w-2 h-2 rounded-full mx-auto mb-1" style={{background:COLORS[i]}}/>
                <p className="text-slate-400 capitalize">{d.name}</p>
                <p className="font-bold text-slate-200">{d.value}</p>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <h3 className="font-semibold text-slate-200 mb-4">IOC by Severity</h3>
          <ResponsiveContainer width="100%" height={170}>
            <BarChart data={iocData} layout="vertical" margin={{left:10,right:10}}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b"/>
              <XAxis type="number" tick={{fontSize:10,fill:'#64748b'}} tickLine={false} axisLine={false}/>
              <YAxis type="category" dataKey="name" tick={{fontSize:10,fill:'#64748b'}} width={50}/>
              <Tooltip contentStyle={{background:'#1e293b',border:'1px solid #334155',borderRadius:'8px',fontSize:'12px'}}/>
              <Bar dataKey="value" radius={[0,4,4,0]}>
                {iocData.map((_,i)=><Cell key={i} fill={COLORS[i]}/>)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Risk users */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">User Risk Scores</h3>
        <ResponsiveContainer width="100%" height={180}>
          <BarChart data={riskUsers.map(u=>({name:u.username,risk:(u.risk_score*100).toFixed(1),dept:u.department}))} margin={{left:-20}}>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b"/>
            <XAxis dataKey="name" tick={{fontSize:9,fill:'#64748b'}} tickLine={false}/>
            <YAxis tick={{fontSize:10,fill:'#64748b'}} tickLine={false} axisLine={false} domain={[0,100]}/>
            <Tooltip contentStyle={{background:'#1e293b',border:'1px solid #334155',borderRadius:'8px',fontSize:'12px'}} formatter={v=>[`${v}%`,'Risk']}/>
            <Bar dataKey="risk" fill="#ef4444" radius={[4,4,0,0]}/>
          </BarChart>
        </ResponsiveContainer>
      </div>

      {/* Report Downloads */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-1">Report Generation</h3>
        <p className="text-sm text-slate-400 mb-5">Download any report as a formatted PDF or raw CSV</p>
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          {REPORT_TYPES.map(r=>(
            <div key={r.id} className="card-sm hover:border-slate-600 transition-colors">
              <div className="flex items-start gap-2 mb-3">
                <FileText size={16} className="text-primary-400 flex-shrink-0 mt-0.5"/>
                <div>
                  <p className="text-sm font-semibold text-slate-200">{r.label}</p>
                  <p className="text-xs text-slate-500 mt-0.5">{r.desc}</p>
                </div>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={()=>genReport(r.id)}
                  disabled={genLoading===r.id}
                  className="btn-secondary flex-1 justify-center py-1.5 text-xs">
                  {genLoading===r.id?'…':<><Download size={12}/>PDF</>}
                </button>
                <button
                  onClick={()=>genCSV(r.id)}
                  className="btn-secondary flex-1 justify-center py-1.5 text-xs">
                  <Table size={12}/>CSV
                </button>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Geo table */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">Geographic Event Distribution</h3>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead><tr className="border-b border-slate-800">
              {['Country','Total Events','Threat Events','Threat %'].map(h=><th key={h} className="th">{h}</th>)}
            </tr></thead>
            <tbody>
              {geo.slice(0,15).map((g,i)=>(
                <tr key={i} className="table-row">
                  <td className="td font-medium">{g.country}</td>
                  <td className="td">{g.events?.toLocaleString()}</td>
                  <td className="td text-danger-400">{g.threats?.toLocaleString()}</td>
                  <td className="td">
                    <div className="flex items-center gap-2">
                      <div className="flex-1 h-1.5 bg-slate-800 rounded-full overflow-hidden">
                        <div className="h-full bg-danger-500 rounded-full" style={{width:`${g.events?Math.min((g.threats/g.events)*100,100):0}%`}}/>
                      </div>
                      <span className="text-xs w-10 text-right">{g.events?((g.threats/g.events)*100).toFixed(1):0}%</span>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          <div className="flex justify-end mt-3 gap-2">
            <button className="btn-secondary py-1 text-xs" onClick={()=>exportCSV(geo,'geo_distribution.csv')}><Download size={12}/>CSV</button>
            <button className="btn-secondary py-1 text-xs" onClick={()=>exportPDF({title:'Geographic Distribution Report',columns:[{key:'country',header:'Country'},{key:'events',header:'Events'},{key:'threats',header:'Threats'}],rows:geo,filename:'geo_report.pdf'})}><Download size={12}/>PDF</button>
          </div>
        </div>
      </div>
    </div>
  )
}
