import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import './index.css';
import { initPwaServiceWorker } from './lib/pwaShare.ts';

initPwaServiceWorker();

createRoot(document.getElementById('root')!).render(<App />);
