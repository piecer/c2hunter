import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { BrowserRouter } from 'react-router-dom';
import App from './App';
import { initializeAccountAuthentication } from './authentication';
import './consoleTheme.css';
import './consoleNavigation.css';
import './consoleAnalysis.css';
// Start the fail-closed identity bootstrap before any protected UI mounts.
void initializeAccountAuthentication();

const client = new QueryClient({ defaultOptions: { queries: { staleTime: 10_000, retry: 1, refetchOnWindowFocus: false } } });
createRoot(document.getElementById('root')!).render(<StrictMode><QueryClientProvider client={client}><BrowserRouter><App /></BrowserRouter></QueryClientProvider></StrictMode>);
