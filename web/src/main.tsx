import { loadNyuPoses, useAppearance, useTypeScale, UwuLabels } from '@uwusuite/design';
import React from 'react';
import ReactDOM from 'react-dom/client';
import { AdminApp } from './admin/AdminApp';
import { useLook } from './lib/appearance';
import { useLanguage } from './lib/i18n';
import { App } from './portal/App';
import './styles/main.css';

const root = document.getElementById('root');
if (!root) throw new Error('#root missing from index.html');

// Nyu's painted poses are private: only the official image serves them at /nyu/. A build from
// source has none, and then simply shows no Nyu.
void loadNyuPoses('/nyu/', { app: 'ausweis' });

// One app, two places: sign-in and the portal at `/`, the admin portal at `/admin`.
const admin = location.pathname.replace(/\/+$/, '') === '/admin';

/** Keeps <html> on the look the system asks for, unless the profile picked one for this browser. */
function Root() {
  const look = useLook();
  useAppearance(look);
  useTypeScale({ textSize: look.textSize });
  return <UwuLabels labels={useLanguage()}>{admin ? <AdminApp /> : <App />}</UwuLabels>;
}

ReactDOM.createRoot(root).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>,
);
