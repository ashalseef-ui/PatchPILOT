import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { ErrorBoundary } from './components/ui/ErrorBoundary.tsx';
import { ThemeProvider } from './theme/ThemeContext.tsx';
import { initThemeBeforeRender } from './theme/themeConfig.ts';
import './index.css';

initThemeBeforeRender();

createRoot(document.getElementById('root')!).render(
  <ErrorBoundary scope="SeefPatchPulse Console">
    <ThemeProvider>
      <App />
    </ThemeProvider>
  </ErrorBoundary>
);
