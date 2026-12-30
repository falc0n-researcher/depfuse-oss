// Demo app for depfuse reachability. Intentionally small and intentionally
// vulnerable: it exists to show which dependency CVEs the app actually reaches.
const express = require('express');
const report = require('./routes/report');
const login = require('./routes/login');

const app = express();
app.use(express.json());
app.get('/report', report);
app.post('/login', login);
app.use(express.static('public'));

app.listen(3000);
