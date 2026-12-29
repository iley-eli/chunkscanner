import { createRoot } from 'react-dom/client';
import ChunkScanner from './components/ChunkScanner.jsx';
import './styles.css';

createRoot(document.getElementById('root')).render(
  <main>
    <ChunkScanner userId="standalone" />
  </main>,
);
