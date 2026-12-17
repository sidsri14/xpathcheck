# xpathcheck

Audit XPath query code for the shapes behind XPath injection: concatenated
predicates, f-string and `.format`/`%` expressions, raw request values
passed as XPath, dynamic lxml `.xpath()` calls, boolean probe payloads,
and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/xpathcheck.js check <file>
node bin/xpathcheck.js check <file> --json --fail-on-high
node bin/xpathcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| Z001 | high | XPath predicate shape + `"..." +` concatenation |
| Z002 | high | XPath predicate shape + `f"...{value}"` f-string |
| Z003 | high | XPath shape on a line mentioning request/query/params/input |
| Z004 | medium | XPath predicate shape + `.format(` |
| Z005 | medium | XPath predicate shape + `"..." % x` |
| Z006 | medium | `.xpath(` called with a non-literal argument |
| Z007 | low | `' or '1'='1` boolean probe payload |
| Z008 | low | file declares itself an example |

`#`/`//`/`/*` comments and `xpathcheck:ignore` exempt line-scoped rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/xpathcheck.js check examples/sloppy.js
score=88 high=1 medium=0 low=1 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (literal XPath
stays silent, commented lines stay silent), multi-finding aggregation,
scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no XML is parsed, no query is
  evaluated, nothing is executed.
- Cannot track data flow across assignments, or what escaping the
  XML library already applies upstream.
- A clean report means no obvious XPath injection shape, not "queries
  are safe".

## License

MIT
