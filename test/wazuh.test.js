'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const Wazuh = require('../wazuh.js');

function rule(overrides) {
  return Object.assign({
    id: 1, level: 0, frequency: 0, timeframe: 0, maxsize: 0, ignore: 0, noalert: false,
    description: '', groups: [], mitre: [], compliance: {},
    if_sid: [], if_group: [], if_level: null, if_matched_sid: [], if_matched_group: [],
    decoded_as: [], category: null, match: [], regex: [], field: [], program_name: [],
    same_field: [], different_field: [], time: [], weekday: [], options: [], if_fts: false,
    extra: {}, file: 'test.xml', parents: [], children: []
  }, overrides);
}

function decoder(overrides) {
  return Object.assign({
    name: 'd', program_name: null, prematch: null, regex: [], order: [], parent: [],
    type: null, plugin_decoder: null, use_own_name: false, extra: {}, file: 'test.xml', children: []
  }, overrides);
}

// Predecode: BSD syslog and RFC5424.
{
  const ev = Wazuh.predecode('Jan 12 12:01:02 db01 sshd[1811]: Failed password for root', null, 2026);
  assert.equal(ev.programName, 'sshd');
  assert.equal(ev.hostname, 'db01');
  assert.equal(ev.message, 'Failed password for root');
  assert.equal(ev.timestamp.getFullYear(), 2026);
  const rfc = Wazuh.predecode('<34>1 2026-01-12T12:00:00Z host app 1 ID47 - hello');
  assert.equal(rfc.programName, 'app');
  assert.equal(rfc.message, 'hello');
}

// Regex helpers.
assert.equal(Wazuh.compileRe('^user [[:digit:]]+$').test('user 42'), true);
assert.equal(Wazuh.osmatch('accepted|failed', 'Login failed here'), true);
assert.equal(Wazuh.osmatch('^Login|here$', 'Login failed here'), true);
assert.equal(Wazuh.osmatch('^failed$', 'Login failed here'), false);

// Small ruleset: decoder chain, child rule, field condition, frequency and if_matched_sid.
{
  const ruleset = {
    metadata: { counts: { rules: 5, decoders: 2 } },
    decoders: [
      decoder({ name: 'app-root', program_name: 'myapp', prematch: '^user ', type: 'syslog' }),
      decoder({
        name: 'app-login', parent: ['app-root'], type: 'syslog',
        regex: [{ pattern: 'login (ok|failed) (\\S+) from (\\S+)', offset: 'after_prematch' }],
        order: ['status', 'user', 'srcip']
      })
    ],
    rules: [
      rule({ id: 100, level: 0, description: 'Base app event', groups: ['app'], decoded_as: ['app-login'] }),
      rule({ id: 101, level: 10, description: 'Failed login for $(user) from $(srcip)', groups: ['authentication_failed'], if_sid: [100], field: [{ name: 'status', value: '^failed$', negate: false }] }),
      rule({ id: 102, level: 3, description: 'Successful login for $(user)', groups: ['authentication_success'], if_sid: [100], field: [{ name: 'status', value: '^ok$', negate: false }] }),
      rule({ id: 103, level: 12, description: 'Brute force on $(srcip)', groups: ['brute_force'], if_matched_sid: [101], frequency: 3, timeframe: 60 }),
      rule({ id: 104, level: 8, description: 'Any failure follow-up', groups: ['correlation'], if_matched_group: ['authentication_failed'] })
    ]
  };
  const engine = Wazuh.createEngine(ruleset);
  const logs = [
    'Jan 12 12:00:00 h myapp[1]: user login failed alice from 10.0.0.1',
    'Jan 12 12:00:10 h myapp[1]: user login failed alice from 10.0.0.1',
    'Jan 12 12:00:20 h myapp[1]: user login failed alice from 10.0.0.1',
    'Jan 12 12:00:30 h myapp[1]: user login ok bob from 10.0.0.2'
  ].join('\n');
  const result = engine.analyze(logs, { alertLevel: 3, defaultYear: 2026 });
  assert.equal(result.stats.lines_total, 4);
  assert.equal(result.stats.decoded, 4);
  const first = result.events[0];
  assert.equal(first.decoded, true);
  assert.equal(first.decoder, 'app-login');
  assert.equal(first.fields.user, 'alice');
  assert.equal(first.fields.srcip, '10.0.0.1');
  assert.equal(first.fields.src_ip, '10.0.0.1');
  assert.ok(first.matched_rules.some(r => r.id === 100));
  assert.ok(first.matched_rules.some(r => r.id === 101 && r.description === 'Failed login for alice from 10.0.0.1'));
  assert.equal(first.max_level, 10);
  assert.ok(first.matched_rules.some(r => r.id === 104)); // if_matched_group

  // Frequency rule fires only on the third failure, not the first two.
  assert.ok(result.events[0].matched_rules.some(r => r.id === 103 && r.frequency_triggered === false));
  assert.ok(result.events[2].matched_rules.some(r => r.id === 103 && r.frequency_triggered === true));
  assert.equal(result.events[2].max_level, 12);
  assert.equal(result.events[3].fields.status, 'ok');
  assert.equal(result.events[3].max_level, 3);

  // Query language: fields, wildcards, negation, OR, alertsOnly.
  assert.equal(engine.query(result.events, 'src_ip:10.0.0.1 level:>=10').length, 3);
  assert.equal(engine.query(result.events, 'rule.id:101 -level:>=12').length, 2);
  assert.equal(engine.query(result.events, 'status:ok OR status:failed').length, 4);
  assert.equal(engine.query(result.events, 'source:myapp', { alertsOnly: true }).length, 4);
  assert.equal(engine.query(result.events, 'src_ip:10.0.0.*').length, 4);
  assert.equal(engine.query(result.events, 'src_ip:10.0.0.1').length, 3);
}

// Ruleset loader from path and object.
(async () => {
  const dir = path.join(__dirname, '..');
  const loaded = await Wazuh.loadRuleset(path.join(dir, 'wazuh_data.json'));
  assert.equal(loaded.rules.length, 3102);
  assert.equal(loaded.decoders.length, 951);
  const engine = Wazuh.createEngine(loaded);
  const result = engine.analyze(Wazuh.DEMO, { alertLevel: 3, defaultYear: 2026 });
  assert.equal(result.events.length, 26);
  assert.ok(result.stats.decoded >= 24);
  assert.ok(result.stats.alerts > 0);
  assert.ok(result.events.some(e => e.fields.src_ip === '203.0.113.9'));
  console.log('wazuh.js tests passed');
})().catch(err => { console.error(err); process.exit(1); });
