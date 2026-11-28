import { useState, useEffect } from 'react'
import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom'
import CommandCenter from './pages/CommandCenter'
import FindingsQueue from './pages/FindingsQueue'
import FindingDetail from './pages/FindingDetail'
import Settings from './pages/Settings'
import AuditLog from './pages/AuditLog'

const navItems = [
  {
    to: '/',
    label: 'Command Center',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12l2 2 4-4m5.618-4.016A11.955 11.955 0 0112 2.944a11.955 11.955 0 01-8.618 3.04A12.02 12.02 0 003 9c0 5.591 3.824 10.29 9 11.622 5.176-1.332 9-6.03 9-11.622 0-1.042-.133-2.052-.382-3.016z" />
      </svg>
    ),
  },
  {
    to: '/findings',
    label: 'Findings',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
      </svg>
    ),
  },
  {
    to: '/settings',
    label: 'Autonomy Settings',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10.325 4.317c.426-1.756 2.924-1.756 3.35 0a1.724 1.724 0 002.573 1.066c1.543-.94 3.31.826 2.37 2.37a1.724 1.724 0 001.065 2.572c1.756.426 1.756 2.924 0 3.35a1.724 1.724 0 00-1.066 2.573c.94 1.543-.826 3.31-2.37 2.37a1.724 1.724 0 00-2.572 1.065c-.426 1.756-2.924 1.756-3.35 0a1.724 1.724 0 00-2.573-1.066c-1.543.94-3.31-.826-2.37-2.37a1.724 1.724 0 00-1.065-2.572c-1.756-.426-1.756-2.924 0-3.35a1.724 1.724 0 001.066-2.573c-.94-1.543.826-3.31 2.37-2.37.996.608 2.296.07 2.572-1.065z" />
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 12a3 3 0 11-6 0 3 3 0 016 0z" />
      </svg>
    ),
  },
  {
    to: '/audit',
    label: 'Audit Log',
    icon: (
      <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2m-3 7h3m-3 4h3m-6-4h.01M9 16h.01" />
      </svg>
    ),
  },
]

export default function App() {
  const [, setToken] = useState(() => localStorage.getItem('api_token') || '')
  const [inputVal, setInputVal] = useState('')
  const [showPrompt, setShowPrompt] = useState(() => !localStorage.getItem('api_token'))
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  useEffect(() => {
    const handleUnauthorized = () => {
      setInputVal('')
      setErrorMessage('Your current API token was rejected (401 Unauthorized). Please enter your valid API_TOKEN from your .env file to continue.')
      setShowPrompt(true)
    }
    window.addEventListener('auth:unauthorized', handleUnauthorized)
    return () => window.removeEventListener('auth:unauthorized', handleUnauthorized)
  }, [])

  const handleSaveToken = (e: React.FormEvent) => {
    e.preventDefault()
    if (inputVal.trim()) {
      localStorage.setItem('api_token', inputVal.trim())
      setToken(inputVal.trim())
      setErrorMessage(null)
      setShowPrompt(false)
      window.location.reload()
    }
  }

  return (
    <BrowserRouter>
      <div className="flex h-screen bg-gray-50 overflow-hidden relative">
        {/* API Token Prompt Modal when no token exists */}
        {showPrompt && (
          <div
            className="fixed inset-0 z-50 bg-black/60 backdrop-blur-sm flex items-center justify-center p-4"
            onClick={(e) => {
              if (e.target === e.currentTarget) setShowPrompt(false)
            }}
          >
            <div className="relative bg-white rounded-lg shadow-xl max-w-md w-full p-6 border border-gray-200">
              <button
                type="button"
                onClick={() => setShowPrompt(false)}
                className="absolute top-4 right-4 text-gray-400 hover:text-gray-600 p-1 rounded-md hover:bg-gray-100 transition-colors"
                title="Close"
                aria-label="Close"
              >
                <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
                </svg>
              </button>

              <div className="flex items-center gap-3 mb-4">
                <div className="p-2.5 bg-gray-100 rounded-md text-gray-700">
                  <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
                  </svg>
                </div>
                <div>
                  <h3 className="text-base font-semibold text-gray-900">API Authentication Required</h3>
                  <p className="text-xs text-gray-500">Sealer Security Dashboard</p>
                </div>
              </div>
              <p className="text-sm text-gray-600 mb-5">
                Enter your <code className="bg-gray-100 px-1.5 py-0.5 rounded text-xs font-mono text-gray-800">API_TOKEN</code> to authenticate and manage security actions.
              </p>
              {errorMessage && (
                <div className="mb-4 p-3 bg-red-50 border border-red-200 rounded-md flex items-start gap-2.5 text-xs text-red-800">
                  <svg className="w-4 h-4 text-red-500 mt-0.5 flex-shrink-0" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                    <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z" />
                  </svg>
                  <div>
                    <span className="font-semibold block mb-0.5">Authentication Failed</span>
                    {errorMessage}
                  </div>
                </div>
              )}
              <form onSubmit={handleSaveToken} className="space-y-4">
                <div>
                  <label className="block text-xs font-medium text-gray-700 mb-1">Bearer Token</label>
                  <input
                    type="password"
                    value={inputVal}
                    onChange={(e) => setInputVal(e.target.value)}
                    placeholder="Enter API token..."
                    className="w-full px-3.5 py-2.5 rounded-md border border-gray-300 text-sm focus:ring-1 focus:ring-gray-900 focus:border-gray-900 focus:outline-none font-mono"
                    autoFocus
                  />
                </div>
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setShowPrompt(false)}
                    className="px-3.5 py-2 text-sm text-gray-600 hover:bg-gray-100 rounded-md transition-colors"
                  >
                    Continue as Guest
                  </button>
                  <button
                    type="submit"
                    className="px-4 py-2 text-sm font-medium text-white bg-gray-950 hover:bg-gray-800 rounded-md transition-colors"
                  >
                    Authenticate
                  </button>
                </div>
              </form>
            </div>
          </div>
        )}
        {/* Sidebar */}
        <aside className="w-60 bg-gray-950 text-white flex flex-col flex-shrink-0">
          {/* Logo */}
          <div className="px-5 py-5 border-b border-gray-800">
            <div className="flex items-center gap-2.5">
              <div className="rounded-lg bg-gray-800 p-1.5">
                <svg className="w-5 h-5 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
                </svg>
              </div>
              <div>
                <p className="text-sm font-bold leading-none">Sealer</p>
                <p className="text-xs text-gray-500 mt-0.5">Security Agent</p>
              </div>
            </div>
          </div>

          {/* Navigation */}
          <nav className="flex-1 px-3 py-4 space-y-1">
            {navItems.map(({ to, label, icon }) => (
              <NavLink
                key={to}
                to={to}
                end={to === '/'}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-gray-800 text-white'
                      : 'text-gray-400 hover:bg-gray-800 hover:text-white'
                  }`
                }
              >
                {icon}
                {label}
              </NavLink>
            ))}
          </nav>

          {/* Footer */}
          <div className="px-5 py-4 border-t border-gray-800 flex flex-col gap-2">
            <button
              type="button"
              onClick={() => {
                setInputVal(localStorage.getItem('api_token') || '')
                setErrorMessage(null)
                setShowPrompt(true)
              }}
              className="flex items-center gap-2 text-xs text-gray-400 hover:text-white transition-colors text-left"
            >
              <svg className="w-3.5 h-3.5 text-gray-400" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
              </svg>
              <span>Update API Token</span>
            </button>
            <p className="text-xs text-gray-600">Never merges. Always logged.</p>
          </div>
        </aside>

        {/* Main content */}
        <main className="flex-1 overflow-y-auto">
          <div className="max-w-5xl mx-auto px-6 py-8">
            <Routes>
              <Route path="/" element={<CommandCenter />} />
              <Route path="/findings" element={<FindingsQueue />} />
              <Route path="/findings/:id" element={<FindingDetail />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="/audit" element={<AuditLog />} />
            </Routes>
          </div>
        </main>
      </div>
    </BrowserRouter>
  )
}
