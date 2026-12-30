# precision

75 small apps with a known answer to one question: does the app call the
advisory's vulnerable function? `TestGoldenPrecision` (in `internal/scan`)
scans each one offline and compares depfuse's verdict with that answer.

| Apps | Depfuse's verdict |
|------|-------------------|
| 55 call the vulnerable function | 53 stay open, **2 wrongly SUPPRESSED** |
| 20 do not | 16 SUPPRESSED, 4 kept open |

A wrongly suppressed finding hides a real problem, so it is the error that
matters most. A finding kept open only costs the reader time.

These apps were written to cover many ways of loading and calling a package,
the odd ones included. The numbers say which code patterns depfuse handles, not
how often it is wrong on real projects, where plain imports dominate.

## The labels

They come from running the apps, not from reading them:

```bash
node scripts/check-precision-labels.mjs
```

runs every app against stub packages that record which functions are called,
and compares the record with the app's `called:` line. Nothing is downloaded
and no vulnerable code runs.

## Known errors

Wrongly suppressed (`wronglyHidden` in the test):

- `require-concatenated`: `require('lod' + 'ash')`. The package name is nowhere
  in the project. A computed name is caught when a JSON, YAML or TOML file names
  the package (`require-from-json`).
- `express-computed`: `res[action]()`, where the method name is computed and
  the object is not traced to the package. On the package's own binding
  (`_[name]()`) it is caught (`computed-variable`).

Kept open (`keptOpen` in the test):

- `no-comment-only`: a comment holds `require('lodash')`.
- `no-dead-function`: the call is in a function that nothing calls.
- `no-dev-script`: only a build script calls it, and the package is a
  devDependency.
- `no-own-method`: the app's own object has a method of the same name.

A change that fixes one of these must remove it from the list; a change that
adds one must explain it here.

## Adding an app

One file in `cases/`:

```
# What the case shows
vulnerable: CVE-2021-23337 template
called: yes
deps: lodash@4.17.20
-- index.js --
require('lodash').template('hi')
```

- `deps`, `dev`: `name@version`, `alias=name@version`, or `a@1.0.0>b@2.0.0`
  when `a` depends on `b`.
- `run`: what to run when it is not `index.*`: a file, or `npm start`.
- A new package needs a stub in `scripts/check-precision-labels.mjs` and its
  OSV record in `osv/`.

OSV records are GitHub advisories (CC-BY 4.0) from the OSV npm export of
2026-12-30.
