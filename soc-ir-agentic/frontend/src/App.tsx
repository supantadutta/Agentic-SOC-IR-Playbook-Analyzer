import { Link, Route, Routes } from 'react-router-dom'
import DashboardHome from './pages/DashboardHome'
import FindingsQueue from './pages/FindingsQueue'
import CaseDetail from './pages/CaseDetail'
import PlaybookViewer from './pages/PlaybookViewer'
import DetectionManagement from './pages/DetectionManagement'
import AnalyticsPage from './pages/AnalyticsPage'

export default function App() {
  return (
    <div>
      <nav className='p-3 flex gap-3 bg-slate-900'>
        <Link to='/'>Dashboard</Link><Link to='/findings'>Findings</Link><Link to='/cases/1'>Case</Link><Link to='/playbooks'>Playbooks</Link><Link to='/detections'>Detections</Link><Link to='/analytics'>Analytics</Link>
      </nav>
      <Routes>
        <Route path='/' element={<DashboardHome />} />
        <Route path='/findings' element={<FindingsQueue />} />
        <Route path='/cases/:id' element={<CaseDetail />} />
        <Route path='/playbooks' element={<PlaybookViewer />} />
        <Route path='/detections' element={<DetectionManagement />} />
        <Route path='/analytics' element={<AnalyticsPage />} />
      </Routes>
    </div>
  )
}
