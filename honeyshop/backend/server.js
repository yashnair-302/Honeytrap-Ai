import { app } from './app.js';

const port = Number(process.env.PORT || 4100);
const server = app.listen(port, process.env.HOST || '127.0.0.1', () => {
  console.log(JSON.stringify({ type: 'ready', port: server.address().port }));
});
