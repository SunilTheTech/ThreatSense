import React, { useState } from 'react'
import { Outlet, NavLink, useNavigate } from 'react-router-dom'
import { useAuth } from '../hooks/useAuth'
import {
  LayoutDashboard, Radio, ShieldAlert, CreditCard, Landmark,
  FileCheck, Fingerprint, Lock, Globe, Layers, Siren,
  BarChart3, Plug, Settings, LogOut, ChevronLeft, ChevronRight,
  Bell, User, Shield
} from 'lucide-react'

const NAV = [
  { to:'/',            icon:LayoutDashboard, label:'Dashboard',       group:'Core' },
  { to:'/telemetry',  icon:Radio,           label:'Telemetry',        group:'Core' },
  { to:'/threats',    icon:ShieldAlert,     label:'Threats',          group:'Core' },
  { to:'/fraud',      icon:CreditCard,      label:'Fraud Detection',  group:'Modules' },
  { to:'/aml',        icon:Landmark,        label:'AML Monitor',      group:'Modules' },
  { to:'/compliance', icon:FileCheck,       label:'Compliance',       group:'Modules' },
  { to:'/identity',   icon:Fingerprint,     label:'Identity & ZT',    group:'Modules' },
  { to:'/api-security',icon:Lock,           label:'API Security',     group:'Modules' },
  { to:'/threat-intel',icon:Globe,          label:'Threat Intel',     group:'Modules' },
  { to:'/siem',       icon:Layers,          label:'SIEM',             group:'Modules' },
  { to:'/incidents',  icon:Siren,           label:'Incidents',        group:'Modules' },
  { to:'/analytics',  icon:BarChart3,       label:'Analytics',        group:'Reports' },
  { to:'/integrations',icon:Plug,           label:'Integrations',     group:'Reports' },
  { to:'/settings',   icon:Settings,        label:'Settings',         group:'Config' },
]

const GROUPS = ['Core','Modules','Reports','Config']

export default function Layout() {
  const { user, logout } = useAuth()
  const [collapsed, setCollapsed] = useState(false)
  const navigate = useNavigate()

  return (
    <div className="flex h-screen overflow-hidden bg-slate-950">
      {/* Sidebar */}
      <aside className={`flex flex-col bg-slate-900 border-r border-slate-800 transition-all duration-200 ${collapsed ? 'w-16' : 'w-60'} flex-shrink-0`}>
        {/* Logo */}
        <div className="flex items-center gap-3 px-4 py-4 border-b border-slate-800">
          <div className="w-8 h-8 bg-primary-600 rounded-lg flex items-center justify-center flex-shrink-0">
            <Shield size={16} className="text-white"/>
          </div>
          {!collapsed && <div>
            <div className="text-sm font-bold text-slate-100">ThreatSense</div>
            <div className="text-xs text-slate-500">v2.0 Banking</div>
          </div>}
        </div>

        {/* Nav */}
        <nav className="flex-1 overflow-y-auto py-3 px-2 space-y-0.5">
          {GROUPS.map(group => {
            const items = NAV.filter(n => n.group === group)
            return (
              <div key={group}>
                {!collapsed && <div className="px-2 py-1.5 text-xs font-semibold text-slate-600 uppercase tracking-wider mt-2">{group}</div>}
                {items.map(({ to, icon:Icon, label }) => (
                  <NavLink key={to} to={to} end={to==='/'}>
                    {({ isActive }) => (
                      <div className={isActive ? 'nav-item-active' : 'nav-item-inactive'} title={collapsed ? label : ''}>
                        <Icon size={17} className="flex-shrink-0"/>
                        {!collapsed && <span className="truncate">{label}</span>}
                      </div>
                    )}
                  </NavLink>
                ))}
              </div>
            )
          })}
        </nav>

        {/* User + collapse */}
        <div className="border-t border-slate-800 p-3 space-y-2">
          {!collapsed && user && (
            <div className="flex items-center gap-2 px-2 py-1.5">
              <div className="w-7 h-7 rounded-full bg-primary-600/30 flex items-center justify-center text-xs font-bold text-primary-400 flex-shrink-0">
                {(user.full_name || user.username || 'U')[0].toUpperCase()}
              </div>
              <div className="min-w-0">
                <div className="text-xs font-medium text-slate-200 truncate">{user.full_name || user.username}</div>
                <div className="text-xs text-slate-500 truncate">{user.role}</div>
              </div>
            </div>
          )}
          <button onClick={logout} className={`nav-item-inactive w-full ${collapsed?'justify-center':''}`} title="Logout">
            <LogOut size={16}/>{!collapsed && 'Logout'}
          </button>
          <button onClick={() => setCollapsed(c => !c)} className="nav-item-inactive w-full justify-center">
            {collapsed ? <ChevronRight size={16}/> : <ChevronLeft size={16}/>}
          </button>
        </div>
      </aside>

      {/* Main */}
      <div className="flex-1 flex flex-col overflow-hidden">
        {/* Topbar */}
        <header className="h-14 bg-slate-900 border-b border-slate-800 flex items-center justify-between px-6 flex-shrink-0">
          <div className="text-sm text-slate-400">
            <span className="text-slate-600">ThreatSense</span>
            <span className="mx-2 text-slate-700">/</span>
            <span className="text-slate-300 font-medium capitalize">
              {location.pathname.replace('/','')||'Dashboard'}
            </span>
          </div>
          <div className="flex items-center gap-3">
            <div className="flex items-center gap-1.5 text-xs text-success-400 bg-success-500/10 border border-success-500/20 px-2.5 py-1 rounded-full">
              <div className="w-1.5 h-1.5 rounded-full bg-success-400 animate-pulse"/>
              Live
            </div>
            <button className="w-8 h-8 flex items-center justify-center rounded-lg hover:bg-slate-800 text-slate-400 relative">
              <Bell size={16}/>
              <span className="absolute top-1 right-1 w-2 h-2 bg-danger-500 rounded-full"/>
            </button>
            <div className="w-8 h-8 rounded-full bg-primary-600/30 flex items-center justify-center text-xs font-bold text-primary-400">
              {(user?.full_name || user?.username || 'U')[0].toUpperCase()}
            </div>
          </div>
        </header>

        {/* Page content */}
        <main className="flex-1 overflow-y-auto p-6">
          <Outlet/>
        </main>
      </div>
    </div>
  )
}
