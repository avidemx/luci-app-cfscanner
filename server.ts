import express, { type Request, type Response } from 'express';
import path from 'node:path';
import { CFScannerService } from './src/scanner.js';
import type { ScannerSettings } from './src/types.js';

const publicDir = path.resolve(process.cwd(), 'public');

const app = express();
const scanner = new CFScannerService();

app.use(express.json());

// rpcd-equivalent JSON API endpoints (mirrors /usr/libexec/rpcd/cfscanner)
app.get('/api/cfscanner/status', (_req: Request, res: Response) => {
  res.json(scanner.getStatus());
});

app.get('/api/cfscanner/results', (_req: Request, res: Response) => {
  res.json(scanner.getResults());
});

app.get('/api/cfscanner/logs', (_req: Request, res: Response) => {
  res.json(scanner.getLogs());
});

app.post('/api/cfscanner/start', (_req: Request, res: Response) => {
  res.json(scanner.start());
});

app.post('/api/cfscanner/stop', async (_req: Request, res: Response) => {
  const result = await scanner.stop();
  res.json(result);
});

app.post('/api/cfscanner/clear_logs', (_req: Request, res: Response) => {
  res.json(scanner.clearLogs());
});

// UCI settings equivalent endpoints (mirrors /etc/config/cfscanner & LuCI settings.js)
app.get('/api/cfscanner/settings', (_req: Request, res: Response) => {
  res.json(scanner.getSettings());
});

app.post('/api/cfscanner/settings', (req: Request, res: Response) => {
  const body = (req.body ?? {}) as Partial<ScannerSettings>;
  const result = scanner.updateSettings(body);
  res.status(result.ok ? 200 : 400).json(result);
});

app.get('/api/cfscanner/subnets', (_req: Request, res: Response) => {
  res.type('text/plain').send(scanner.getBundledSubnets());
});

// Serve static LuCI-equivalent frontend assets
app.use(express.static(publicDir));

app.get('/settings', (_req: Request, res: Response) => {
  res.sendFile(path.join(publicDir, 'settings.html'));
});

app.use('/api', (_req: Request, res: Response) => {
  res.status(404).json({ error: 'Not found' });
});

app.use((_req: Request, res: Response) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

const PORT = 3000;
const HOST = '0.0.0.0';

app.listen(PORT, HOST, () => {
  console.log(`CFScanner web interface listening on http://${HOST}:${PORT}`);
});
