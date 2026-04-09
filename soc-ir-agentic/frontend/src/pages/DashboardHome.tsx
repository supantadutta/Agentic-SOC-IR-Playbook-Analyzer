import { useEffect, useState } from 'react'
import { api } from '../services/api'

export default function DashboardHome() {
  const [summary, setSummary] = useState<any>({})
  useEffect(() => { api.get('/analytics/summary').then(r => setSummary(r.data)).catch(() => {}) }, [])
  return <div className='p-4'><h1 className='text-2xl font-bold'>SOC Dashboard</h1><pre>{JSON.stringify(summary, null, 2)}</pre></div>
}
