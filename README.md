# wazuh.js

Offline Wazuh ruleset engine in JavaScript. It bundles the Wazuh logic needed to predecode syslog, evaluate decoders, match rules (including `if_sid`, `if_group`, `if_matched_*`, frequency, `time`/`weekday`, `maxsize` and `same_field`/`different_field`) and query the resulting events — in the browser, Node.js, or via CDN.

No network calls are made unless you call `loadRuleset(url)` yourself. Works with the Wazuh 4.x ruleset JSON produced by `wazuh_to_json.py` (`wazuh_data.json`, included in the package).

## CDN

```html
<script src="https://cdn.jsdelivr.net/npm/wazuh.js/wazuh.js"></script>
<script>
  (async () => {
    const ruleset = await Wazuh.loadRuleset('https://cdn.jsdelivr.net/npm/wazuh.js/wazuh_data.json');
    const engine = Wazuh.createEngine(ruleset);
    const { events, stats } = engine.analyze(logText, { alertLevel: 3, defaultYear: 2026 });
    console.log(stats.alerts, events);
  })();
</script>
```

The UMD build exposes `window.Wazuh` (also usable with AMD/RequireJS and `require`).

## npm

```bash
npm install wazuh.js
```

CommonJS:

```js
const Wazuh = require('wazuh.js');
const ruleset = require('wazuh.js/wazuh_data.json');
const engine = Wazuh.createEngine(ruleset);
const result = engine.analyze(logs, { alertLevel: 3 });
```

ESM (default import):

```js
import Wazuh from 'wazuh.js';
import ruleset from 'wazuh.js/wazuh_data.json' with { type: 'json' };
```

## API

### `Wazuh.createEngine(ruleset, options?)`

Builds an engine from a ruleset object (`{ rules: [], decoders: [], sca_policies?: [] }`). Returns:

- `engine.analyze(input, options?)` — `input` is a log string or `[{ name, text }]`. Options: `alertLevel` (default `3`), `defaultYear`, `sourceHint` / `hint`. Returns `{ events, stats, evidence }`.
- `engine.query(events, query, options?)` — query language with field terms (`src_ip:`, `dst_ip:`, `level:>=10`, `rule.id:`, `rule.group:`, `rule.mitre:`, `source:`, `decoder:`, `file:`, any decoded field), `*` wildcards, `-` negation, `OR`, and `{ alertsOnly: true }`.
- `engine.predecode(line, sourceHint?, defaultYear?)`
- `engine.decodeEvent(event)`
- `engine.matchRules(event, decoded)`
- `engine.reset()` — clears frequency/history state and the decoder cache.
- `engine.ruleset`, `engine.index` — loaded ruleset and compiled indexes.

Each analyzed event contains the raw line, parsed syslog fields, decoded `fields`, `decoder`/`decoder_chain`, `decoder_type`, `matched_rules`, `alert`, `max_level`, `file`, `line_no`, `index`, `epoch` and `timestamp`.

### Top-level helpers

- `Wazuh.predecode(line, sourceHint?, defaultYear?)` — syslog/ISO/RFC5424 predecoder.
- `Wazuh.loadRuleset(object | url | filePath)` — Promise resolving to the ruleset JSON.
- `Wazuh.compileRe(pattern)` / `Wazuh.translatePosix(pattern)` — POSIX-class-aware regex compilation.
- `Wazuh.osmatch(pattern, text)` — Wazuh osmatch semantics.
- `Wazuh.fieldVal(fields, name)`, `Wazuh.eventIp(fields, 'src'|'dst')`, `Wazuh.expandDesc(desc, fields)`.
- `Wazuh.buildIndexes(ruleset)`.
- `Wazuh.DEMO` — sample incident log text.

## Exports and ruleset

The package ships `wazuh_data.json` (Wazuh 4.x rules, decoders, SCA policies). You can also regenerate it with `wazuh_to_json.py`:

```bash
python3 wazuh_to_json.py --rules-dir rules --decoders-dir decoders --sca-dir sca --output wazuh_data.json
```

## Development

```bash
npm test
```

MIT licensed.
