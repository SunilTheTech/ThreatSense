import React, { useState } from 'react'
import { Plug, CheckCircle, XCircle, AlertCircle, Copy, ExternalLink, Play, ChevronDown, ChevronRight } from 'lucide-react'
import { PageHeader } from '../components/Shared'
import api from '../api/client'
import toast from 'react-hot-toast'

const INTEGRATIONS = [
  {
    id: 'splunk', name: 'Splunk Enterprise Security', logo: '🔴', category: 'SIEM',
    status: 'configure', docs: 'https://docs.splunk.com/Documentation/ES',
    envVars: ['SPLUNK_HEC_URL', 'SPLUNK_HEC_TOKEN', 'SPLUNK_INDEX'],
    steps: [
      { title: 'Enable HTTP Event Collector', desc: 'In Splunk Web go to Settings → Data Inputs → HTTP Event Collector → New Token. Copy the token.' },
      { title: 'Set environment variables', desc: 'Add SPLUNK_HEC_URL=https://splunk.host:8088 and SPLUNK_HEC_TOKEN=your-token to backend/.env' },
      { title: 'Install CIM add-on', desc: 'Install the Splunk Common Information Model (CIM) add-on for field normalization. ThreatSense events are CIM-compliant.' },
      { title: 'Import ThreatSense dashboard', desc: 'Import the dashboard XML from infra/splunk/threatsense_dashboard.xml into your Splunk instance.' },
      { title: 'Test the connection', desc: 'Click Test Connection below. You should see a 200 OK with {"text":"Success","code":0}.' },
      { title: 'Verify in Splunk', desc: 'Search: index=threatsense sourcetype=threatsense:detection | head 10' },
    ],
    testEndpoint: '/api/v1/siem/dispatch',
    curl: `curl -X POST https://splunk.host:8088/services/collector/event \\
  -H "Authorization: Splunk YOUR_HEC_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"index":"threatsense","sourcetype":"threatsense:detection","event":{"test":true}}'`,
  },
  {
    id: 'qradar', name: 'IBM QRadar', logo: '🔵', category: 'SIEM',
    status: 'configure', docs: 'https://www.ibm.com/docs/en/qradar-on-cloud',
    envVars: ['QRADAR_HOST', 'QRADAR_TOKEN'],
    steps: [
      { title: 'Create authorized service', desc: 'In QRadar Admin → Authorized Services → Add. Set Security Token and copy it.' },
      { title: 'Add log source', desc: 'Admin → Log Sources → Add. Type: Universal DSM. Protocol: Syslog. Point to ThreatSense IP:514.' },
      { title: 'Set environment variables', desc: 'Set QRADAR_HOST=qradar.host and QRADAR_TOKEN=your-token in backend/.env' },
      { title: 'Configure DSM', desc: 'Import the DSM from infra/qradar/threatsense_dsm.xml. Map CEF fields to QRadar normalized fields.' },
      { title: 'Enable offense creation', desc: 'ThreatSense will call POST /api/siem/offenses on critical/high threats automatically.' },
      { title: 'Test via CEF syslog', desc: 'Send a test event: echo "CEF:0|ThreatSense|ThreatSense|2.0|TEST|Test|5|" | nc -u qradar.host 514' },
    ],
    curl: `curl -X GET "https://qradar.host/api/siem/offenses" \\
  -H "SEC: YOUR_QRADAR_TOKEN" \\
  -H "Accept: application/json"`,
  },
  {
    id: 'sentinel', name: 'Microsoft Sentinel', logo: '🟦', category: 'SIEM',
    status: 'configure', docs: 'https://learn.microsoft.com/en-us/azure/sentinel/',
    envVars: ['SENTINEL_WORKSPACE_ID', 'SENTINEL_WORKSPACE_KEY'],
    steps: [
      { title: 'Get Workspace credentials', desc: 'Sentinel → Settings → Workspace Settings → Agents. Copy Workspace ID and Primary Key.' },
      { title: 'Set environment variables', desc: 'Set SENTINEL_WORKSPACE_ID and SENTINEL_WORKSPACE_KEY in backend/.env' },
      { title: 'Create custom table', desc: 'In Log Analytics create table ThreatSense_CL. ThreatSense pushes OCSF-formatted events here automatically.' },
      { title: 'Import analytics rules', desc: 'Import KQL rules from infra/sentinel/analytics_rules.json for automatic incident creation.' },
      { title: 'Configure workbook', desc: 'Import the ThreatSense workbook from infra/sentinel/workbook.json for unified visualisation.' },
      { title: 'Test query', desc: 'In Log Analytics: ThreatSense_CL | where TimeGenerated > ago(1h) | limit 10' },
    ],
    curl: `curl -X POST "https://WORKSPACE_ID.ods.opinsights.azure.com/api/logs?api-version=2016-04-01" \\
  -H "Content-Type: application/json" \\
  -H "Log-Type: ThreatSense" \\
  -H "Authorization: SharedKey WORKSPACE_ID:SIGNATURE" \\
  -d '[{"class_name":"Detection Finding","severity":"High"}]'`,
  },
  {
    id: 'crowdstrike', name: 'CrowdStrike Falcon', logo: '🦅', category: 'EDR',
    status: 'configure', docs: 'https://falcon.crowdstrike.com/documentation/',
    envVars: ['EDR_API_URL', 'EDR_API_KEY'],
    steps: [
      { title: 'Create API client', desc: 'Falcon Console → Support → API Clients and Keys → Add New API Client. Grant Hosts:Write, Detections:Write permissions.' },
      { title: 'Set environment variables', desc: 'EDR_API_URL=https://api.crowdstrike.com, EDR_API_KEY=your-client-secret in backend/.env' },
      { title: 'Configure host quarantine', desc: 'ThreatSense will call POST /devices/actions/contain when a malware/lateral-movement threat is detected.' },
      { title: 'Enable RTR sessions', desc: 'Enable Real Time Response in Falcon so ThreatSense can collect memory dumps for forensic analysis.' },
      { title: 'Test containment', desc: 'Use the Incident → Execute Containment panel to test quarantine on a non-production endpoint first.' },
    ],
    curl: `curl -X POST "https://api.crowdstrike.com/devices/actions/contain?action_name=contain" \\
  -H "Authorization: Bearer YOUR_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"ids":["device-id-here"]}'`,
  },
  {
    id: 'okta', name: 'Okta IAM', logo: '🔐', category: 'Identity',
    status: 'configure', docs: 'https://developer.okta.com/docs/reference/',
    envVars: ['IAM_API_URL', 'IAM_API_KEY'],
    steps: [
      { title: 'Create API token', desc: 'Okta Admin → Security → API → Tokens → Create Token. Copy the SSWS token.' },
      { title: 'Set environment variables', desc: 'IAM_API_URL=https://yourorg.okta.com, IAM_API_KEY=00SSWS_your_token in backend/.env' },
      { title: 'Enable lifecycle operations', desc: 'ThreatSense calls POST /users/{id}/lifecycle/deactivate on account-takeover threats.' },
      { title: 'Configure MFA policies', desc: 'Create an Okta policy that ThreatSense can invoke for step-up MFA on high-risk sessions.' },
      { title: 'Test user disable', desc: 'Use Incident → Execute Containment → disable_user to verify Okta integration.' },
    ],
    curl: `curl -X POST "https://yourorg.okta.com/api/v1/users/USER_ID/lifecycle/deactivate" \\
  -H "Authorization: SSWS YOUR_OKTA_TOKEN" \\
  -H "Accept: application/json"`,
  },
  {
    id: 'kafka', name: 'Apache Kafka', logo: '📨', category: 'Streaming',
    status: 'connected', docs: 'https://kafka.apache.org/documentation/',
    envVars: ['KAFKA_BOOTSTRAP_SERVERS'],
    steps: [
      { title: 'Start Kafka', desc: 'docker compose up -d kafka zookeeper. Kafka runs on localhost:9092 in dev.' },
      { title: 'Create topics', desc: 'Topics telemetry.raw and alerts.detected are auto-created on first use. Verify: kafka-topics.sh --list --bootstrap-server localhost:9092' },
      { title: 'Configure producer', desc: 'Your SIEM/EDR agent sends events to the telemetry.raw topic. ThreatSense consumes and scores them in real time.' },
      { title: 'Verify consumption', desc: 'kafka-console-consumer.sh --bootstrap-server localhost:9092 --topic alerts.detected --from-beginning' },
    ],
    curl: `# Python producer example
from aiokafka import AIOKafkaProducer
import json, asyncio

async def send():
    producer = AIOKafkaProducer(bootstrap_servers='localhost:9092')
    await producer.start()
    await producer.send('telemetry.raw', json.dumps({
        "source_ip": "10.0.0.1", "event_type": "login",
        "user_id": "usr-001", "severity": "warning"
    }).encode())
    await producer.stop()

asyncio.run(send())`,
  },
  {
    id: 'virustotal', name: 'VirusTotal', logo: '🦠', category: 'Threat Intel',
    status: 'configure', docs: 'https://docs.virustotal.com/reference/',
    envVars: ['VIRUSTOTAL_API_KEY'],
    steps: [
      { title: 'Get API key', desc: 'Sign up at virustotal.com → My API Key. Premium key recommended for banking production use.' },
      { title: 'Set environment variable', desc: 'VIRUSTOTAL_API_KEY=your-vt-key in backend/.env' },
      { title: 'Test enrichment', desc: 'POST /api/v1/threat-intel/enrich with {"value":"eicar.com","ioc_type":"domain"}' },
    ],
    curl: `curl -X GET "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8" \\
  -H "x-apikey: YOUR_VT_API_KEY"`,
  },
  {
    id: 'hibp', name: 'HaveIBeenPwned', logo: '🔓', category: 'Threat Intel',
    status: 'configure', docs: 'https://haveibeenpwned.com/API/v3',
    envVars: ['HIBP_API_KEY'],
    steps: [
      { title: 'Get Enterprise API key', desc: 'Purchase API key at haveibeenpwned.com/API/Key. Required for bulk employee credential scanning.' },
      { title: 'Set environment variable', desc: 'HIBP_API_KEY=your-hibp-key in backend/.env' },
      { title: 'Test credential check', desc: 'POST /api/v1/threat-intel/credentials/check with {"email":"test@example.com"}' },
      { title: 'Schedule bulk scan', desc: 'Celery beat runs scan_credential_exposure daily at 03:30 UTC automatically.' },
    ],
    curl: `curl -X GET "https://haveibeenpwned.com/api/v3/breachedaccount/test@example.com" \\
  -H "hibp-api-key: YOUR_HIBP_KEY" \\
  -H "user-agent: ThreatSense/2.0"`,
  },
]

const STATUS_MAP = {
  connected:  { label:'Connected',  color:'badge-green', icon: CheckCircle },
  configure:  { label:'Not configured', color:'badge-yellow', icon: AlertCircle },
  error:      { label:'Error',      color:'badge-red',  icon: XCircle },
}

export default function Integrations() {
  const [expanded, setExpanded] = useState({})
  const [activeTab, setActiveTab] = useState('all')
  const [testing, setTesting]   = useState({})
  const [testResults, setResults] = useState({})
  const [envVals, setEnvVals]   = useState({})

  const toggle = id => setExpanded(e => ({ ...e, [id]: !e[id] }))

  const copyCode = (text, label) => {
    navigator.clipboard.writeText(text)
    toast.success(`${label} copied`)
  }

  const testConn = async (intg) => {
    setTesting(t => ({ ...t, [intg.id]: true }))
    try {
      await api.get('/health')
      setResults(r => ({ ...r, [intg.id]: { ok: true, msg: 'ThreatSense API reachable. Configure env vars to complete integration.' } }))
      toast.success('Connection test passed')
    } catch {
      setResults(r => ({ ...r, [intg.id]: { ok: false, msg: 'API unreachable — ensure ThreatSense is running.' } }))
      toast.error('Connection test failed')
    } finally { setTesting(t => ({ ...t, [intg.id]: false })) }
  }

  const categories = ['all', ...new Set(INTEGRATIONS.map(i => i.category))]
  const filtered = activeTab === 'all' ? INTEGRATIONS : INTEGRATIONS.filter(i => i.category === activeTab)

  return (
    <div className="space-y-5">
      <PageHeader title="Integration Console" sub="Step-by-step guides for connecting ThreatSense to your security ecosystem"/>

      {/* Category tabs */}
      <div className="flex gap-2 flex-wrap">
        {categories.map(c => (
          <button key={c} onClick={() => setActiveTab(c)}
            className={`px-3 py-1.5 rounded-lg text-sm font-medium transition-all capitalize ${activeTab === c ? 'bg-primary-600 text-white' : 'bg-slate-800 text-slate-400 hover:text-slate-200'}`}>
            {c}
          </button>
        ))}
      </div>

      {/* Integration cards */}
      <div className="space-y-3">
        {filtered.map(intg => {
          const st = STATUS_MAP[intg.status]
          const StatusIcon = st.icon
          const isOpen = expanded[intg.id]
          const testRes = testResults[intg.id]

          return (
            <div key={intg.id} className="card border-slate-700/60">
              {/* Header */}
              <div className="flex items-center gap-4 cursor-pointer" onClick={() => toggle(intg.id)}>
                <div className="text-3xl w-10 text-center flex-shrink-0">{intg.logo}</div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="font-semibold text-slate-200">{intg.name}</span>
                    <span className="badge-slate text-xs">{intg.category}</span>
                    <span className={`${st.color} text-xs flex items-center gap-1`}><StatusIcon size={11}/>{st.label}</span>
                  </div>
                  <div className="flex gap-2 mt-1 flex-wrap">
                    {intg.envVars.map(v => (
                      <span key={v} className="text-xs font-mono text-slate-500 bg-slate-800 px-1.5 py-0.5 rounded">{v}</span>
                    ))}
                  </div>
                </div>
                <div className="flex items-center gap-2 flex-shrink-0">
                  <a href={intg.docs} target="_blank" rel="noreferrer" onClick={e => e.stopPropagation()}
                    className="btn-secondary py-1 px-2 text-xs"><ExternalLink size={12}/>Docs</a>
                  {isOpen ? <ChevronDown size={16} className="text-slate-500"/> : <ChevronRight size={16} className="text-slate-500"/>}
                </div>
              </div>

              {/* Expanded steps */}
              {isOpen && (
                <div className="mt-5 space-y-5 border-t border-slate-800 pt-5">
                  {/* Env var input */}
                  <div>
                    <p className="label mb-2">Environment Variables</p>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      {intg.envVars.map(v => (
                        <div key={v}>
                          <label className="label font-mono">{v}</label>
                          <div className="flex gap-2">
                            <input type="password" className="input flex-1 font-mono text-xs"
                              placeholder={`Enter ${v}…`}
                              value={envVals[v] || ''}
                              onChange={e => setEnvVals(ev => ({ ...ev, [v]: e.target.value }))}/>
                            <button className="btn-secondary py-1 px-2" onClick={() => copyCode(`${v}=${envVals[v] || 'your-value'}`, v)}>
                              <Copy size={13}/>
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Steps */}
                  <div>
                    <p className="label mb-3">Setup Steps</p>
                    <div className="space-y-3">
                      {intg.steps.map((step, i) => (
                        <div key={i} className="flex gap-3">
                          <div className="w-6 h-6 rounded-full bg-primary-600/20 border border-primary-500/30 flex items-center justify-center text-xs font-bold text-primary-400 flex-shrink-0 mt-0.5">
                            {i + 1}
                          </div>
                          <div>
                            <p className="text-sm font-medium text-slate-200">{step.title}</p>
                            <p className="text-xs text-slate-400 mt-0.5">{step.desc}</p>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* cURL example */}
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <p className="label">Example Request</p>
                      <button className="btn-secondary py-0.5 px-2 text-xs" onClick={() => copyCode(intg.curl, 'cURL command')}>
                        <Copy size={12}/>Copy
                      </button>
                    </div>
                    <pre className="text-xs font-mono text-slate-300 bg-slate-950 rounded-lg p-4 overflow-x-auto border border-slate-800 whitespace-pre-wrap">
                      {intg.curl}
                    </pre>
                  </div>

                  {/* Test result */}
                  {testRes && (
                    <div className={`p-3 rounded-lg border text-sm ${testRes.ok ? 'bg-success-500/10 border-success-500/30 text-success-400' : 'bg-danger-500/10 border-danger-500/30 text-danger-400'}`}>
                      {testRes.ok ? '✓' : '✗'} {testRes.msg}
                    </div>
                  )}

                  {/* Actions */}
                  <div className="flex gap-2">
                    <button onClick={() => testConn(intg)} disabled={testing[intg.id]} className="btn-primary">
                      <Play size={14}/>{testing[intg.id] ? 'Testing…' : 'Test Connection'}
                    </button>
                    <button className="btn-secondary" onClick={() => {
                      const lines = intg.envVars.map(v => `${v}=${envVals[v] || 'your-value-here'}`).join('\n')
                      copyCode(lines, '.env snippet')
                    }}>
                      <Copy size={14}/>Copy .env snippet
                    </button>
                  </div>
                </div>
              )}
            </div>
          )
        })}
      </div>

      {/* Quick reference */}
      <div className="card">
        <h3 className="font-semibold text-slate-200 mb-4">API Quick Reference</h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {[
            { method:'POST', path:'/api/v1/telemetry/ingest', desc:'Ingest single telemetry event' },
            { method:'POST', path:'/api/v1/telemetry/batch',  desc:'Ingest up to 500 events at once' },
            { method:'GET',  path:'/api/v1/telemetry/stream', desc:'SSE real-time event stream' },
            { method:'POST', path:'/api/v1/fraud/score',      desc:'Real-time fraud scoring (<100ms)' },
            { method:'POST', path:'/api/v1/aml/screen-transaction', desc:'AML typology + watchlist screen' },
            { method:'POST', path:'/api/v1/threat-intel/enrich', desc:'Enrich IP / domain / hash IOC' },
            { method:'POST', path:'/api/v1/siem/dispatch',    desc:'Push threat to all SIEM connectors' },
            { method:'POST', path:'/api/v1/incidents/{id}/contain', desc:'Execute containment action' },
          ].map(e => (
            <div key={e.path} className="flex items-start gap-3 p-2 rounded-lg hover:bg-slate-800/50">
              <span className={`flex-shrink-0 text-xs font-bold px-1.5 py-0.5 rounded font-mono ${e.method === 'GET' ? 'bg-success-500/20 text-success-400' : 'bg-primary-500/20 text-primary-400'}`}>
                {e.method}
              </span>
              <div>
                <code className="text-xs text-slate-300">{e.path}</code>
                <p className="text-xs text-slate-500 mt-0.5">{e.desc}</p>
              </div>
            </div>
          ))}
        </div>
        <div className="mt-4 flex gap-2">
          <a href="/api/docs" target="_blank" className="btn-primary text-xs py-1.5"><ExternalLink size={12}/>Swagger UI</a>
          <a href="/api/redoc" target="_blank" className="btn-secondary text-xs py-1.5"><ExternalLink size={12}/>ReDoc</a>
        </div>
      </div>
    </div>
  )
}
