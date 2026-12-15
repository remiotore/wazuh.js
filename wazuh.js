/*!
 * wazuh.js — offline Wazuh ruleset engine for browsers and Node.js.
 * Predecoders (syslog), decoders, rules, SCA/ruleset access and analysis.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else if (typeof define === 'function' && define.amd) define([], factory);
  else root.Wazuh = factory();
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  var VERSION = '0.1.0';

  /* ================= regex helpers ================= */
  var reCache = {};
  function translatePosix(p) {
    return String(p)
      .replace(/\[:alpha:\]/g, 'A-Za-z').replace(/\[:digit:\]/g, '0-9').replace(/\[:alnum:\]/g, 'A-Za-z0-9')
      .replace(/\[:space:\]/g, '\\s').replace(/\[:upper:\]/g, 'A-Z').replace(/\[:lower:\]/g, 'a-z')
      .replace(/\[:xdigit:\]/g, 'A-Fa-f0-9').replace(/\[:punct:\]/g, '\\W').replace(/\(\?P<([A-Za-z_][\w]*)>/g, '(?<$1>');
  }
  function compileRe(p) {
    if (p in reCache) return reCache[p];
    var r = null;
    try { r = new RegExp(translatePosix(p)); } catch (e) { try { r = new RegExp(translatePosix(p).replace(/\\\//g, '/')); } catch (e2) { r = null; } }
    reCache[p] = r; return r;
  }
  function wildcardRe(v) {
    var body = String(v).split('*').map(function (s) { return s.replace(/[.+?^${}()|[\]\\]/g, '\\$&'); }).join('.*');
    return new RegExp('^' + body + '$', 'i');
  }
  // Wazuh osmatch: |-separated substring alternatives, ^/$ anchors, case-insensitive.
  function osmatch(pattern, text) {
    if (pattern === '') return true;
    var haystack = String(text == null ? '' : text).toLowerCase();
    var alternatives = pattern.indexOf('|') !== -1 ? pattern.split('|') : [pattern];
    for (var i = 0; i < alternatives.length; i++) {
      var alt = alternatives[i].toLowerCase();
      var aStart = alt.charAt(0) === '^';
      var aEnd = alt.length > 1 && alt.charAt(alt.length - 1) === '$';
      var core = aStart ? alt.slice(1) : alt;
      if (aEnd) core = core.slice(0, -1);
      if (aStart && aEnd) { if (haystack === core) return true; }
      else if (aStart) { if (haystack.indexOf(core) === 0) return true; }
      else if (aEnd) { if (haystack.length >= core.length && haystack.indexOf(core, haystack.length - core.length) !== -1) return true; }
      else if (haystack.indexOf(core) !== -1) return true;
    }
    return false;
  }

  /* ================= predecode ================= */
  var MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };
  function predecode(line, sourceHint, defaultYear) {
    var raw = line, message = line, programName = sourceHint || null, hostname = null, ts = null, m;
    if ((m = /^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(.*)$/.exec(line))) { // RFC5424
      ts = isNaN(Date.parse(m[3])) ? null : new Date(m[3]); hostname = m[4] === '-' ? null : m[4];
      programName = m[5] === '-' ? programName : m[5]; message = m[8];
      if (message.slice(0, 2) === '- ') message = message.slice(2);
      else if (message.charAt(0) === '[') {
        var sdEnd = message.indexOf(']');
        if (sdEnd >= 0) message = message.slice(sdEnd + 1).replace(/^\s+/, '');
      }
    } else if ((m = /^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)?\s+(.*)$/.exec(line)) && /\dT|\d{2}:\d{2}/.test(line)) {
      var d = new Date(m[1] + 'T' + (m[2] || '00:00:00')); if (!isNaN(d)) ts = d; message = m[3];
    } else if ((m = /^(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s?(.*)$/.exec(line))) {
      var y = defaultYear || new Date().getFullYear();
      ts = new Date(y, MONTHS[m[1].toLowerCase()], +m[2], +m[3], +m[4], +m[5]);
      hostname = m[6]; programName = m[7]; message = m[9];
    } else if ((m = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.*)$/.exec(line))) {
      ts = isNaN(Date.parse(m[1])) ? null : new Date(m[1]); message = m[2];
    }
    if (!programName && sourceHint) programName = sourceHint;
    return { raw: raw, message: message, fullmsg: line, programName: programName, program: programName,
      hostname: hostname, timestamp: ts, source: programName || hostname || sourceHint || 'unknown' };
  }

  /* ================= decoders ================= */
  function flattenJson(data, prefix, out) {
    out = out || {}; prefix = prefix || '';
    if (data && typeof data === 'object' && !Array.isArray(data)) {
      Object.keys(data).forEach(function (k) { flattenJson(data[k], prefix ? prefix + '.' + k : k, out); });
    } else out[prefix || 'data'] = data;
    return out;
  }
  function hitsType(n) { return n.type || null; }

  /* ================= rules helpers ================= */
  function fieldVal(fields, name) {
    if (!fields) return undefined;
    if (name in fields) return fields[name];
    var alias = { srcip: 'src_ip', src_ip: 'srcip', dstip: 'dst_ip', dst_ip: 'dstip', srcport: 'src_port', src_port: 'srcport',
      dstport: 'dst_port', dst_port: 'dstport', program_name: 'program', hostname: 'host' };
    if (alias[name] && alias[name] in fields) return fields[alias[name]];
    return undefined;
  }
  // JSON alerts arrive flattened under "data." (data.srcip, data.src_ip, …), raw syslog decoders don't.
  function eventIp(fields, which) {
    var k = which + '_ip';
    return fieldVal(fields, k) || fields['data.' + k] || fields['data.' + which + 'ip'];
  }
  function parseClock(s) {
    var m = /(\d{1,2})(?::(\d{2}))?\s*(am|pm)?/i.exec(String(s).trim());
    if (!m) return null;
    var h = +m[1] % 12, ap = (m[3] || '').toLowerCase();
    if (ap === 'pm') h += 12;
    return h * 60 + (+m[2] || 0);
  }
  function timeInRange(spec, mins) {
    var parts = spec.split(/\s+-\s+/);
    if (parts.length !== 2) return true;
    var a = parseClock(parts[0]), b = parseClock(parts[1]);
    if (a === null || b === null) return true;
    return a <= b ? (mins >= a && mins <= b) : (mins >= a || mins <= b); // wrap-around range
  }
  function normSameName(s) {
    var n = String(s).replace(/^(same|different)_/, '');
    var map = { source_ip: 'src_ip', srcip: 'src_ip', destination_ip: 'dst_ip', dstip: 'dst_ip', srcport: 'src_port', dstport: 'dst_port' };
    return map[n] || n;
  }
  function expandDesc(desc, fields) {
    return String(desc || '').replace(/\$\(([\w.\-]+)\)/g, function (_, k) { var v = fieldVal(fields, k); return v === undefined ? '' : v; });
  }
  function isAnchorRule(rule) {
    return !(rule.if_sid || []).length && !(rule.if_group || []).length && !(rule.if_matched_sid || []).length &&
      !(rule.if_matched_group || []).length && !(rule.parents || []).length && !(rule.decoded_as || []).length &&
      !(rule.match || []).length && !(rule.regex || []).length && !(rule.field || []).length &&
      !(rule.program_name || []).length && !(rule.same_field || []).length && !(rule.different_field || []).length &&
      !rule.maxsize && !rule.category;
  }
  function matchFieldVal(vals, pat) {
    if (pat.indexOf('*') >= 0) { var re = wildcardRe(pat); return vals.some(function (v) { return v !== undefined && re.test(String(v)); }); }
    return vals.some(function (v) { return v !== undefined && String(v).toLowerCase() === pat.toLowerCase(); });
  }
  function evalTerm(ev, term) {
    var neg = term.charAt(0) === '-'; if (neg) term = term.slice(1);
    var ok;
    var ci = term.indexOf(':');
    if (ci > 0) {
      var field = term.slice(0, ci).toLowerCase(), val = term.slice(ci + 1);
      if (field === 'level') {
        var m = /^(>=|<=|>|<|=)?(\d+)$/.exec(val); var lv = ev.max_level || 0;
        ok = m ? (m[1] === '>=' ? lv >= +m[2] : m[1] === '>' ? lv > +m[2] : m[1] === '<=' ? lv <= +m[2] : m[1] === '<' ? lv < +m[2] : lv === +m[2]) : false;
      } else if (field === 'ip') { ok = matchFieldVal([eventIp(ev.fields, 'src'), eventIp(ev.fields, 'dst')], val) || ev.raw.indexOf(val.replace(/\*.*$/, '')) >= 0; }
      else if (field === 'src_ip' || field === 'srcip') ok = matchFieldVal([eventIp(ev.fields, 'src')], val);
      else if (field === 'dst_ip' || field === 'dstip') ok = matchFieldVal([eventIp(ev.fields, 'dst')], val);
      else if (field === 'rule.id') ok = ev.matched_rules.some(function (r) { return matchFieldVal([r.id], val); });
      else if (field === 'rule.group') ok = ev.matched_rules.some(function (r) { return (r.groups || []).some(function (g) { return matchFieldVal([g], val); }); });
      else if (field === 'rule.mitre') ok = ev.matched_rules.some(function (r) { return (r.mitre || []).some(function (t) { return matchFieldVal([t], val); }); });
      else if (field === 'source') ok = matchFieldVal([ev.source, ev.program], val);
      else if (field === 'decoder') ok = matchFieldVal([ev.decoder].concat(ev.decoder_chain || []), val);
      else if (field === 'file') ok = matchFieldVal([ev.file], val);
      else { var v = fieldVal(ev.fields, field); ok = matchFieldVal([v], val); }
    } else {
      ok = ev.raw.toLowerCase().indexOf(term.toLowerCase()) >= 0 ||
        ev.matched_rules.some(function (r) { return r.description.toLowerCase().indexOf(term.toLowerCase()) >= 0; });
    }
    return neg ? !ok : ok;
  }

  /* ================= indexes ================= */
  function buildIndexes(rs) {
    var ix = { ruleById: [], byId: {}, roots: [], childSid: {}, childGroup: {}, childMSid: {}, childMGroup: {},
      decRoots: [], decChildren: {}, decCache: new Map() };
    (rs.rules || []).forEach(function (r) {
      (ix.byId[r.id] = ix.byId[r.id] || []).push(r);
      // NOTE: `parents` in the generated JSON is just if_sid ∪ if_matched_sid;
      // do not register it as same-event linkage or frequency rules double-count.
      (r.if_sid || []).forEach(function (s) { (ix.childSid[s] = ix.childSid[s] || []).push(r); });
      if (r.if_group && r.if_group.length) r.if_group.forEach(function (g) { (ix.childGroup[g] = ix.childGroup[g] || []).push(r); });
      if (r.if_matched_sid && r.if_matched_sid.length) r.if_matched_sid.forEach(function (s) { (ix.childMSid[s] = ix.childMSid[s] || []).push(r); });
      if (r.if_matched_group && r.if_matched_group.length) r.if_matched_group.forEach(function (g) { (ix.childMGroup[g] = ix.childMGroup[g] || []).push(r); });
      var linked = (r.if_sid || []).length || (r.if_group || []).length;
      r._gateSids = (r.if_matched_sid || []).slice();
      r._gateGroups = (r.if_matched_group || []).slice();
      if (!linked && !r._gateSids.length && !r._gateGroups.length) ix.roots.push(r);
      // if_matched_* rules are evaluated in a post-pass (see matchRules), not as roots:
      // they count only events where the matched rule actually fired.
    });
    (rs.decoders || []).forEach(function (d) {
      d._pm = d.prematch ? compileRe(d.prematch) : null;
      d._pgm = d.program_name ? compileRe(d.program_name) : null;
      d._res = (d.regex || []).map(function (x) { return { re: compileRe(x.pattern), offset: x.offset || null }; });
      if (!d.parent || !d.parent.length) ix.decRoots.push(d);
      (d.parent || []).forEach(function (p) { (ix.decChildren[p] = ix.decChildren[p] || []).push(d); });
    });
    return ix;
  }

  /* ================= engine ================= */
  function makeHist() {
    return { ruleTimes: {}, sidFired: {}, groupFired: {}, prevFields: {}, lastTs: null, fieldSeen: {}, lastFieldVal: {} };
  }

  function createEngine(ruleset, options) {
    if (!ruleset || !Array.isArray(ruleset.rules) || !Array.isArray(ruleset.decoders)) {
      throw new TypeError('Wazuh.createEngine(ruleset) expects { rules: [], decoders: [] }');
    }
    var RS = ruleset;
    if (!RS.sca_policies && RS.sca) RS.sca_policies = RS.sca;
    var idx = buildIndexes(RS);
    var hist = makeHist();
    options = options || {};

    function matchNode(node, ev, inherited) {
      if (node._pgm) { if (!ev.programName || !node._pgm.test(ev.programName)) return null; }
      var msg = ev.message, prematchEnd = null;
      if (node._pm) { var pm = node._pm.exec(msg.slice(inherited)); if (!pm) return null; prematchEnd = inherited + pm.index + pm[0].length; }
      var fields = {};
      if (node.type === 'json' || /^json_decoder$/i.test(node.plugin_decoder || '')) {
        try { Object.assign(fields, flattenJson(JSON.parse(msg.slice(inherited)))); } catch (e) { return null; }
        return { fields: fields, end: inherited };
      }
      if (!node._res.length) {
        if (!node._pgm && !node._pm) return null;
        return { fields: fields, end: inherited }; // prematch-only gate: children inherit offset (upstream semantics)
      }
      var cursor = 0, regexOffset = inherited, lastEnd = inherited;
      for (var i = 0; i < node._res.length; i++) {
        var spec = node._res[i]; if (!spec.re) return null;
        var start = spec.offset === 'after_prematch' ? (prematchEnd !== null ? prematchEnd : inherited)
          : spec.offset === 'after_regex' ? regexOffset : inherited;
        var mm = spec.re.exec(msg.slice(start)); if (!mm) return null;
        for (var g = 1; g < mm.length; g++) {
          var fname = cursor < (node.order || []).length ? node.order[cursor] : null; cursor++;
          if (mm[g] != null && fname) fields[fname] = mm[g];
        }
        lastEnd = start + mm.index + mm[0].length; regexOffset = lastEnd;
      }
      return { fields: fields, end: lastEnd };
    }

    function decodeWith(node, ev, offset, fields, chain, depth) {
      if (depth > 12) return { fields: fields, chain: chain, types: chain._t || [], end: offset };
      chain.push(node.name);
      var kids = idx.decChildren[node.name] || [], best = null;
      for (var i = 0; i < kids.length; i++) {
        var hit = matchNode(kids[i], ev, offset);
        if (!hit) continue;
        var merged = Object.assign({}, fields, hit.fields);
        var subChain = chain.slice(); subChain._t = (chain._t || []).concat([hitsType(kids[i])]);
        var sub = decodeWith(kids[i], ev, hit.end, merged, subChain, depth + 1);
        if (!best || sub.chain.length > best.chain.length) best = sub;
      }
      return best || { fields: fields, chain: chain, types: chain._t || [], end: offset };
    }

    function decodeEvent(ev) {
      var key = (ev.programName || '') + '\0' + ev.message;
      var cached = idx.decCache.get(key);
      if (cached) return cached;
      var result = { fields: {}, chain: [], decoded: false, decoder: null, type: null };
      for (var i = 0; i < idx.decRoots.length; i++) {
        var hit = matchNode(idx.decRoots[i], ev, 0);
        if (!hit) continue;
        var rootChain = []; rootChain._t = [idx.decRoots[i].type || null];
        var sub = decodeWith(idx.decRoots[i], ev, hit.end, Object.assign({}, hit.fields), rootChain, 0);
        result = { fields: sub.fields, chain: sub.chain, decoded: true,
          decoder: sub.chain[sub.chain.length - 1] || idx.decRoots[i].name,
          type: (sub.types && sub.types[sub.types.length - 1]) || idx.decRoots[i].type || null };
        if (sub.chain.length > 1) break; // deep chain found
      }
      if (idx.decCache.size > 20000) idx.decCache.clear();
      idx.decCache.set(key, result);
      return result;
    }

    function condPass(rule, ev, fields, chainSet) {
      var i, c, v;
      for (i = 0; (rule.decoded_as || []).length && i < rule.decoded_as.length; i++) if (!chainSet[rule.decoded_as[i]]) return false;
      if (rule.category && rule.category !== (ev.decoder_type || 'syslog')) return false;
      for (i = 0; i < (rule.program_name || []).length; i++) {
        c = rule.program_name[i]; var pv = ev.programName || '';
        var okp = c.negate ? pv.toLowerCase().indexOf(String(c.value).toLowerCase()) < 0 : pv.toLowerCase().indexOf(String(c.value).toLowerCase()) >= 0;
        if (!okp) return false;
      }
      for (i = 0; i < (rule.match || []).length; i++) {
        c = rule.match[i];
        var okm = osmatch(String(c.value), ev.message) || osmatch(String(c.value), ev.fullmsg);
        if (c.negate ? okm : !okm) return false;
      }
      for (i = 0; i < (rule.regex || []).length; i++) {
        c = rule.regex[i]; var re = compileRe(c.value); var okr = re ? re.test(ev.fullmsg) : false;
        if (c.negate ? okr : !okr) return false;
      }
      for (i = 0; i < (rule.field || []).length; i++) {
        c = rule.field[i]; v = fieldVal(fields, c.name);
        var rev = compileRe(c.value); var okf = v !== undefined && rev ? rev.test(String(v)) : (v !== undefined && String(v) === String(c.value));
        if (c.negate ? okf : !okf) return false;
      }
      for (i = 0; i < (rule.same_field || []).length; i++) {
        var sf = normSameName(rule.same_field[i]);
        var sv = fieldVal(fields, sf);
        if (sv === undefined || !(hist.fieldSeen && hist.fieldSeen[sf] && hist.fieldSeen[sf][sv])) return false;
      }
      for (i = 0; i < (rule.different_field || []).length; i++) {
        var df = normSameName(rule.different_field[i]);
        var dv = fieldVal(fields, df);
        if (dv !== undefined && hist.lastFieldVal && hist.lastFieldVal[df] !== undefined && hist.lastFieldVal[df] === dv) return false;
      }
      // maxsize: rule only applies to events at least this many bytes long.
      if (rule.maxsize && ev.raw.length < rule.maxsize) return false;
      if (ev.timestamp) {
        var mins = ev.timestamp.getHours() * 60 + ev.timestamp.getMinutes();
        for (i = 0; i < (rule.time || []).length; i++) { if (!timeInRange(String(rule.time[i]), mins)) return false; }
        for (i = 0; i < (rule.weekday || []).length; i++) {
          var wd = String(rule.weekday[i]).toLowerCase(), day = ev.timestamp.getDay();
          if (wd === 'weekends' && !(day === 0 || day === 6)) return false;
          if (wd === 'weekdays' && (day === 0 || day === 6)) return false;
        }
      }
      return true;
    }

    function freqKey(rule, fields) {
      var parts = [rule.id];
      (rule.same_field || []).forEach(function (s) { var v = fieldVal(fields, normSameName(s)); parts.push(v === undefined ? '' : v); });
      return parts.join('|');
    }
    function freqTriggered(rule, ev, fields) {
      if (!rule.frequency || rule.frequency <= 1) return true;
      var key = freqKey(rule, fields);
      var arr = (hist.ruleTimes[key] = hist.ruleTimes[key] || []);
      var now = ev.epoch !== null && ev.epoch !== undefined ? ev.epoch : ev._counter;
      arr.push(now);
      if (!rule.timeframe) return arr.length >= rule.frequency;
      var win = rule.timeframe * 1000, n = 0;
      for (var i = arr.length - 1; i >= 0; i--) { if (now - arr[i] <= win) n++; else break; }
      return n >= rule.frequency;
    }

    function matchRules(ev, dec) {
      var fired = [], firedIds = {}, firedGroups = {}, queue = [], qi = 0;
      var chainSet = {}; (dec.chain || []).forEach(function (c) { chainSet[c] = 1; });
      function tryRule(rule, parentLevel) {
        if (firedIds[rule.id]) return;
        if (rule.if_level && parentLevel !== null && parentLevel !== undefined) {
          var lv = rule.if_level; // {op,value} or number in other generators
          var op = lv.op || '>=', val = lv.value !== undefined ? lv.value : lv;
          var ok = op === '>=' ? parentLevel >= val : op === '>' ? parentLevel > val : op === '<=' ? parentLevel <= val : op === '<' ? parentLevel < val : parentLevel === val;
          if (!ok) return;
        }
        if (!condPass(rule, ev, dec.fields, chainSet)) return;
        var trig = freqTriggered(rule, ev, dec.fields);
        var entry = { id: rule.id, level: rule.level, description: expandDesc(rule.description, dec.fields), groups: rule.groups || [],
          mitre: rule.mitre || [], noalert: !!rule.noalert, frequency_triggered: trig, file: rule.file || '',
          alert: false, _rule: rule, _anchor: isAnchorRule(rule) };
        firedIds[rule.id] = entry; fired.push(entry);
        (rule.groups || []).forEach(function (g) { firedGroups[g] = Math.max(firedGroups[g] || 0, rule.level); hist.groupFired[g] = true; });
        hist.sidFired[rule.id] = true;
        queue.push(entry);
      }
      var i;
      for (i = 0; i < idx.roots.length; i++) {
        var r = idx.roots[i];
        if (r._gateSids && r._gateSids.length && !r._gateSids.some(function (s) { return hist.sidFired[s]; })) continue;
        if (r._gateGroups && r._gateGroups.length && !r._gateGroups.some(function (g) { return hist.groupFired[g]; }) &&
            !(r._gateSids && r._gateSids.length && r._gateSids.some(function (s) { return hist.sidFired[s]; }))) continue;
        tryRule(r, null);
      }
      function drain() {
        while (qi < queue.length) {
          var parent = queue[qi++]._rule;
          (idx.childSid[parent.id] || []).forEach(function (c) { tryRule(c, parent.level); });
          (parent.groups || []).forEach(function (g) {
            (idx.childGroup[g] || []).forEach(function (c) { tryRule(c, parent.level); });
          });
        }
      }
      drain();
      // if_matched_* post-pass: fire only when the matched rule fired on THIS event
      // (frequency rules then count matched events, as upstream does).
      var matchedCands = {};
      Object.keys(firedIds).forEach(function (sid) {
        (idx.childMSid[sid] || []).forEach(function (c) { matchedCands[c.id] = c; });
      });
      Object.keys(firedGroups).forEach(function (g) {
        (idx.childMGroup[g] || []).forEach(function (c) { matchedCands[c.id] = c; });
      });
      Object.keys(matchedCands).forEach(function (id) { tryRule(matchedCands[id], null); });
      drain();
      return fired;
    }

    function normalizeSources(input) {
      if (typeof input === 'string') return [{ name: 'input', text: input }];
      if (Array.isArray(input)) return input.map(function (s) {
        if (typeof s === 'string') return { name: 'input', text: s };
        return { name: (s && s.name) || 'input', text: String(s && s.text != null ? s.text : '') };
      });
      return [];
    }

    function analyze(input, runOptions) {
      runOptions = runOptions || {};
      var alertLevel = runOptions.alertLevel !== undefined ? +runOptions.alertLevel : (options.alertLevel !== undefined ? +options.alertLevel : 3);
      if (isNaN(alertLevel)) alertLevel = 3;
      var defYear = runOptions.defaultYear !== undefined ? +runOptions.defaultYear : (options.defaultYear !== undefined ? +options.defaultYear : new Date().getFullYear());
      if (isNaN(defYear)) defYear = new Date().getFullYear();
      var hint = runOptions.sourceHint || runOptions.hint || options.sourceHint || options.hint || null;
      var sources = normalizeSources(input);
      hist = makeHist();
      idx.decCache.clear();

      var evList = [], counter = 0, evidence = [];
      var st = { lines_total: 0, decoded: 0, alerts: 0, by_level: {}, sources: {}, rules_fired: {}, rules_fired_level: {}, mitre: {}, ips: {} };
      sources.forEach(function (src) {
        var lines = String(src.text).split(/\r?\n/);
        var out = [];
        for (var i = 0; i < lines.length; i++) {
          var line = lines[i];
          if (!line.trim()) continue;
          var n = counter++;
          var ev = predecode(line, hint, defYear);
          ev.index = n; ev.file = src.name; ev.line_no = i + 1;
          ev.epoch = ev.timestamp ? ev.timestamp.getTime() : null;
          ev._counter = n; ev._prevFields = hist.prevFields;
          var dec = decodeEvent(ev);
          ev.decoded = dec.decoded; ev.decoder = dec.decoder; ev.decoder_chain = dec.chain; ev.fields = dec.fields;
          ev.decoder_type = dec.type;
          // normalize ip aliases for query/network
          ['src_ip', 'dst_ip', 'srcip', 'dstip'].forEach(function (k) { if (dec.fields[k] !== undefined) dec.fields[k === 'srcip' ? 'src_ip' : k === 'dstip' ? 'dst_ip' : k] = dec.fields[k]; });
          var fired = matchRules(ev, dec);
          ev.matched_rules = fired; ev.alert = false; ev.max_level = 0;
          fired.forEach(function (f) {
            var isAlert = f.level > 0 && !f.noalert && !f._anchor && f.level >= alertLevel && f.frequency_triggered;
            f.alert = isAlert;
            if (isAlert) { ev.alert = true; ev.max_level = Math.max(ev.max_level, f.level);
              st.rules_fired[f.id] = (st.rules_fired[f.id] || 0) + 1; st.rules_fired_level[f.id] = f.level;
              (f.mitre || []).forEach(function (t) { st.mitre[t] = (st.mitre[t] || 0) + 1; }); }
          });
          hist.prevFields = dec.fields;
          Object.keys(dec.fields).forEach(function (k) {
            var v = String(dec.fields[k]);
            (hist.fieldSeen[k] = hist.fieldSeen[k] || {})[v] = 1;
            hist.lastFieldVal[k] = v;
          });
          st.lines_total++; if (dec.decoded) st.decoded++; if (ev.alert) { st.alerts++; st.by_level[ev.max_level] = (st.by_level[ev.max_level] || 0) + 1; }
          st.sources[ev.source] = (st.sources[ev.source] || 0) + 1;
          ['src', 'dst'].forEach(function (k) { var ip = eventIp(dec.fields, k); if (ip) st.ips[ip] = (st.ips[ip] || 0) + 1; });
          out.push(ev);
        }
        evidence.push({ name: src.name, lines: lines.length });
        evList = evList.concat(out);
      });
      evList.sort(function (a, b) { return (a.epoch === null ? 1e15 + a.index : a.epoch) - (b.epoch === null ? 1e15 + b.index : b.epoch) || a.index - b.index; });
      var first = null, last = null;
      evList.forEach(function (e) { if (e.epoch !== null) { if (first === null || e.epoch < first) first = e.epoch; if (last === null || e.epoch > last) last = e.epoch; } });
      st.time_range = [first, last]; st.alert_level = alertLevel; st.generated_at = new Date().toISOString();
      st.rules_loaded = RS.rules.length; st.decoders_loaded = RS.decoders.length;
      return { events: evList, stats: st, evidence: evidence };
    }

    function query(events, q, queryOptions) {
      queryOptions = queryOptions || {};
      var alertsOnly = !!queryOptions.alertsOnly;
      var groups = String(q || '').trim() ? String(q).split(/\s+OR\s+/i) : [''];
      return events.filter(function (ev) {
        if (alertsOnly && !ev.alert) return false;
        return groups.some(function (g) {
          var terms = g.trim() ? g.trim().split(/\s+/) : [];
          return terms.every(function (t) { return evalTerm(ev, t); });
        });
      });
    }

    function reset() {
      hist = makeHist();
      idx.decCache.clear();
    }

    return {
      ruleset: RS, index: idx, options: options,
      predecode: predecode, decodeEvent: decodeEvent, matchRules: matchRules,
      analyze: analyze, query: query, reset: reset
    };
  }

  /* ================= ruleset loading ================= */
  function loadRuleset(source) {
    if (source && typeof source === 'object') return Promise.resolve(source);
    return Promise.resolve().then(function () {
      var target = String(source);
      var isNode = typeof process !== 'undefined' && process.versions && process.versions.node && typeof require === 'function';
      if (isNode && !/^https?:\/\//i.test(target)) {
        return JSON.parse(require('fs').readFileSync(target, 'utf8'));
      }
      if (typeof fetch === 'function') {
        return fetch(target).then(function (r) {
          if (!r.ok) throw new Error('HTTP ' + r.status);
          return r.json();
        });
      }
      if (typeof require === 'function') {
        return JSON.parse(require('fs').readFileSync(target, 'utf8'));
      }
      throw new Error('No fetch or fs available to load ' + source);
    });
  }

  var DEMO = [
    'Jan 12 12:00:05 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:00 +0000] "GET /.git/config HTTP/1.1" 403 287',
    'Jan 12 12:00:10 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:05 +0000] "GET /.env HTTP/1.1" 403 287',
    'Jan 12 12:00:15 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:10 +0000] "GET /admin HTTP/1.1" 403 287',
    'Jan 12 12:00:23 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:18 +0000] "POST /login HTTP/1.1" 401 128',
    'Jan 12 12:00:27 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:26 +0000] "POST /login HTTP/1.1" 401 128',
    'Jan 12 12:00:29 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:27 +0000] "POST /login HTTP/1.1" 401 128',
    'Jan 12 12:00:33 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:32 +0000] "POST /login HTTP/1.1" 401 128',
    'Jan 12 12:00:37 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:36 +0000] "POST /login HTTP/1.1" 401 128',
    'Jan 12 12:00:41 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:40 +0000] "POST /login HTTP/1.1" 401 128',
    'Jan 12 12:00:50 web01 nginx[0]: 203.0.113.9 - - [12/Jan/2026:12:00:49 +0000] "GET /../../etc/passwd HTTP/1.1" 400 0',
    'Jan 12 12:01:02 db01 sshd[1811]: Failed password for root from 203.0.113.9 port 57669 ssh2',
    'Jan 12 12:01:06 db01 sshd[1811]: Failed password for invalid user admin from 203.0.113.9 port 57671 ssh2',
    'Jan 12 12:01:11 db01 sshd[1811]: Failed password for root from 203.0.113.9 port 57673 ssh2',
    'Jan 12 12:01:17 db01 sshd[1811]: Failed password for root from 203.0.113.9 port 57680 ssh2',
    'Jan 12 12:01:24 db01 sshd[1811]: Failed password for ubuntu from 203.0.113.9 port 57684 ssh2',
    'Jan 12 12:01:31 db01 sshd[1811]: Failed password for root from 203.0.113.9 port 57690 ssh2',
    'Jan 12 12:01:38 db01 sshd[1811]: Failed password for root from 203.0.113.9 port 57695 ssh2',
    'Jan 12 12:01:45 db01 sshd[1811]: Accepted password for deploy from 198.51.100.7 port 50122 ssh2',
    'Jan 12 12:02:01 db01 sudo[2044]: deploy : TTY=pts/0 ; PWD=/home/deploy ; USER=root ; COMMAND=/bin/cat /etc/shadow',
    'Jan 12 12:02:03 fw01 kernel[0]: DROP IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TTL=64 PROTO=TCP SPT=57701 DPT=22',
    'Jan 12 12:02:05 fw01 kernel[0]: DROP IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TTL=64 PROTO=TCP SPT=57702 DPT=23',
    'Jan 12 12:02:07 fw01 kernel[0]: DROP IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TTL=64 PROTO=TCP SPT=57703 DPT=445',
    'Jan 12 12:02:11 fw01 kernel[0]: DROP IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TTL=64 PROTO=TCP SPT=57704 DPT=3389',
    'Jan 12 12:02:15 fw01 kernel[0]: DROP IN=eth0 OUT= SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TTL=64 PROTO=TCP SPT=57705 DPT=3306',
    'Jan 12 12:02:20 db01 sshd[1811]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9 user=root',
    'Jan 12 12:02:30 web01 nginx[0]: 198.51.100.77 - - [12/Jan/2026:12:02:29 +0000] "GET /app?id=1 union select password HTTP/1.1" 200 512'
  ].join('\n') + '\n';

  return {
    version: VERSION,
    createEngine: createEngine,
    loadRuleset: loadRuleset,
    predecode: predecode,
    compileRe: compileRe,
    translatePosix: translatePosix,
    osmatch: osmatch,
    fieldVal: fieldVal,
    eventIp: eventIp,
    expandDesc: expandDesc,
    buildIndexes: buildIndexes,
    DEMO: DEMO
  };
});
