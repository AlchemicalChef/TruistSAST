// INTENTIONALLY VULNERABLE — SAST self-test fixture. Not real code.
// Excluded from real scans by sast/config.yml. Remove that exclusion to confirm
// semgrep (JS/TS rules) + npm-side checks + the vuln-triager agent.
'use strict';
const { exec } = require('child_process');
const express = require('express');

const app = express();

// CWE-78: OS command injection — untrusted query param into a shell command.
app.get('/ping', (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, stdout) => {
    res.send(stdout);
  });
});

// CWE-94: code injection via eval of request body.
app.post('/calc', express.text(), (req, res) => {
  res.send(String(eval(req.body)));
});

module.exports = app;
