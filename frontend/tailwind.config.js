export default {
  content: ['./index.html','./src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        primary: { 50:'#eef2ff',100:'#e0e7ff',500:'#6366f1',600:'#4f46e5',700:'#4338ca',900:'#312e81' },
        danger:  { 50:'#fef2f2',100:'#fee2e2',500:'#ef4444',600:'#dc2626',700:'#b91c1c' },
        warning: { 50:'#fffbeb',100:'#fef3c7',500:'#f59e0b',600:'#d97706' },
        success: { 50:'#f0fdf4',100:'#dcfce7',500:'#22c55e',600:'#16a34a' },
        slate:   { 800:'#1e293b',850:'#172033',900:'#0f172a',950:'#080f1f' }
      }
    }
  },
  plugins: []
}
