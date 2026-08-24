import React from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import { useAuth, AuthProvider } from './hooks/useAuth'
import Layout from './components/Layout'
import Login from './pages/Login'
import Dashboard from './pages/Dashboard'
import Telemetry from './pages/Telemetry'
import Threats from './pages/Threats'
import Fraud from './pages/Fraud'
import AML from './pages/AML'
import Compliance from './pages/Compliance'
import Identity from './pages/Identity'
import APISecurity from './pages/APISecurity'
import ThreatIntel from './pages/ThreatIntel'
import SIEM from './pages/SIEM'
import Incidents from './pages/Incidents'
import Analytics from './pages/Analytics'
import Integrations from './pages/Integrations'
import Settings from './pages/Settings'

function PrivateRoute({ children }) {
  const { token } = useAuth()
  return token ? children : <Navigate to="/login" replace />
}

function AppRoutes() {
  const { token } = useAuth()
  return (
    <Routes>
      <Route path="/login" element={token ? <Navigate to="/" replace /> : <Login />} />
      <Route path="/" element={<PrivateRoute><Layout /></PrivateRoute>}>
        <Route index element={<Dashboard />} />
        <Route path="telemetry"   element={<Telemetry />} />
        <Route path="threats"     element={<Threats />} />
        <Route path="fraud"       element={<Fraud />} />
        <Route path="aml"         element={<AML />} />
        <Route path="compliance"  element={<Compliance />} />
        <Route path="identity"    element={<Identity />} />
        <Route path="api-security"element={<APISecurity />} />
        <Route path="threat-intel"element={<ThreatIntel />} />
        <Route path="siem"        element={<SIEM />} />
        <Route path="incidents"   element={<Incidents />} />
        <Route path="analytics"   element={<Analytics />} />
        <Route path="integrations"element={<Integrations />} />
        <Route path="settings"    element={<Settings />} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  )
}

export default function App() {
  return <AuthProvider><AppRoutes /></AuthProvider>
}
