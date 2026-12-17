'use strict';
// Test-only: preloaded into the server under test with  NODE_OPTIONS=--require=test/fake-dns.js
// FAKE_DNS='{"name.test":"169.254.169.254","flip.test":["127.0.0.1","169.254.169.254"]}'
// A list answers differently on each lookup (the last answer repeats), which is how a DNS-rebinding attack behaves.
const dns = require('node:dns');
const map = JSON.parse(process.env.FAKE_DNS || '{}'), counts = {}, orig = dns.lookup;
dns.lookup = function (host, options, cb) {
  if (typeof options === 'function') { cb = options; options = {}; } else if (typeof options === 'number') options = { family: options };
  const rule = map[String(host).toLowerCase()];
  if (rule === undefined) return orig.call(dns, host, options, cb);
  const seq = Array.isArray(rule) ? rule : [rule], n = counts[host] = (counts[host] || 0) + 1, addr = seq[Math.min(n, seq.length) - 1], family = addr.includes(':') ? 6 : 4;
  process.nextTick(() => (options && options.all ? cb(null, [{ address: addr, family }]) : cb(null, addr, family)));
};
