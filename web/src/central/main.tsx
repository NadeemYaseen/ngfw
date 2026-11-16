import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import '../design/global.css'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 5_000, refetchOnWindowFocus: false, retry: 1 } },
})

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <CentralAuthProvider>
          <BrowserRouter>
            <CentralApp />
          </BrowserRouter>
        </CentralAuthProvider>
      </ThemeProvider>
    </QueryClientProvider>
  </StrictMode>,
)
