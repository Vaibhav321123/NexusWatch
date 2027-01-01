'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const DW = require('../dnswatch');
const no = code => async () => { throw Object.assign(new Error(code), { code }); };
const resolver = o => ({ resolveNs: async () => ['NS1.example.com.'], resolveMx: async () => [{ priority: 10, exchange: 'mail.example.com' }], resolve4: async () => ['192.0.2.1'], resolve6: no('ENODATA'), resolveTxt: async () => [['v=spf1 ', '-all']], resolveCname: no('ENODATA'), ...o });

test('one lookup reads every record type', async () => {
  const r = await DW.lookupAll(resolver(), 'www.example.com', 'example.com');
  assert.deepEqual(r.records, ['A 192.0.2.1', 'MX 10 mail.example.com', 'NS ns1.example.com', 'TXT v=spf1 -all']);
  assert.equal(r.types.length, 6);
});

test('a first sight or a timeout is not a change; A rotation is recorded without an alert', async () => {
  const first = DW.compare(undefined, await DW.lookupAll(resolver(), 'a.com', 'a.com'));
  assert.equal(first.added.length, 0);
  const slow = DW.compare(first, await DW.lookupAll(resolver({ resolveMx: no('ETIMEOUT') }), 'a.com', 'a.com'));
  assert.deepEqual([slow.added, slow.removed], [[], []]); assert.ok(slow.baseline.includes('MX 10 mail.example.com'));
  const moved = DW.compare(first, await DW.lookupAll(resolver({ resolve4: async () => ['192.0.2.9'] }), 'a.com', 'a.com'));
  assert.equal(moved.added.length, 1); assert.equal(moved.alert, false);
  const taken = DW.compare(first, await DW.lookupAll(resolver({ resolveNs: async () => ['ns.other.net'] }), 'a.com', 'a.com'));
  assert.equal(taken.alert, true);
});
