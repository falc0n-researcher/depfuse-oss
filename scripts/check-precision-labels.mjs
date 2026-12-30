// Checks the labels in testdata/precision by running every case.
//
// Each case is a small app. It runs against stub packages that record which
// functions are called, so "called: yes" is something that happened, not an
// opinion. No package is downloaded and nothing vulnerable runs.
//
//   node scripts/check-precision-labels.mjs     (Node 23.6 or newer, for .ts)
import { execFile } from 'node:child_process'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const casesDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '../testdata/precision/cases')

// Callable, constructible objects whose every use is logged by member name.
const recorder = `
const log = name => require('fs').appendFileSync(process.env.CALL_LOG, name + '\\n')
const rec = name => new Proxy(function () {}, {
  apply: (t, self, args) => {
    log(name)
    // Routers run their handlers at once, with recorded request and response.
    for (const a of args) if (name === 'get' && typeof a === 'function') a(rec('req'), rec('res'))
    return rec('result')
  },
  construct: () => rec('instance'),
  get: (t, key) => typeof key === 'symbol' || key === 'then' ? undefined
    : key in Function.prototype ? Reflect.get(t, key) : rec(key),
})
`
// Real properties, so destructuring, spread and ES named imports see them.
const lib = names => recorder +
  `const base = function () { return rec('result') }\n` +
  names.map(n => `base.${n} = rec('${n}')\n`).join('') + 'module.exports = base\n' +
  names.map(n => `module.exports.${n} = base.${n}\n`).join('')
const one = name => recorder + `module.exports = rec('${name}')\n`

const lodash = ['chain', 'chunk', 'omit', 'template']
const stubs = {
  lodash: {
    'index.js': lib(lodash), 'fp.js': lib(lodash),
    'template.js': one('template'), 'chunk.js': one('chunk'),
  },
  jsonwebtoken: { 'index.js': lib(['sign', 'verify', 'decode']) },
  'js-yaml': { 'index.js': lib(['load', 'dump']) },
  cookie: { 'index.js': lib(['parse', 'serialize']) },
  express: { 'index.js': one('express') },
  'adm-zip': { 'index.js': one('adm-zip') },
  'calls-lodash': { 'index.js': "exports.render = s => require('lodash').template(s)\n" },
}

function parse(text) {
  const [head, ...rest] = text.split(/^-- (.+) --\n/m)
  const files = {}
  for (let i = 0; i < rest.length; i += 2) files[rest[i]] = rest[i + 1]
  const meta = Object.fromEntries([...head.matchAll(/^(\w+): (.*)$/gm)].map(m => [m[1], m[2]]))
  return { meta, files }
}

const write = (root, name, body) => {
  const p = path.join(root, name)
  fs.mkdirSync(path.dirname(p), { recursive: true })
  fs.writeFileSync(p, body)
}

async function check(file) {
  const { meta, files } = parse(fs.readFileSync(path.join(casesDir, file), 'utf8'))
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'precision-'))
  try {
    for (const [name, body] of Object.entries(files)) write(root, name, body)
    for (const spec of `${meta.deps ?? ''} ${meta.dev ?? ''}`.trim().split(/[ >]+/)) {
      const [, as, real, version] = spec.match(/^(?:(.+)=)?(.+)@(.+)$/)
      for (const [name, body] of Object.entries(stubs[real])) {
        // Only the vulnerable version counts, so a fixed copy logs elsewhere.
        const fixed = real === 'lodash' && version !== '4.17.20'
        write(root, `node_modules/${as ?? real}/${name}`, fixed ? body.replace('process.env.CALL_LOG', "'/dev/null'") : body)
      }
    }
    const log = path.join(root, 'calls.log')
    fs.writeFileSync(log, '')
    const entry = meta.run ?? Object.keys(files).find(f => f.startsWith('index.'))
    const [cmd, args] = entry === 'npm start'
      ? ['/bin/sh', ['-c', JSON.parse(files['package.json']).scripts.start]]
      : [process.execPath, [entry]]
    const error = await new Promise(done => execFile(cmd, args, {
      cwd: root, timeout: 20000,
      env: { ...process.env, CALL_LOG: log },
    }, (err, out, stderr) => done(err && stderr)))
    const wanted = meta.vulnerable.split(' ')[1]
    const called = fs.readFileSync(log, 'utf8').split('\n').includes(wanted)
    if (error) return `${file}: did not run\n${error}`
    if (called !== (meta.called === 'yes')) return `${file}: labelled "${meta.called}", but ${wanted} was ${called ? '' : 'not '}called`
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
}

const cases = fs.readdirSync(casesDir).filter(f => f.endsWith('.txtar')).sort()
const problems = []
const queue = [...cases]
await Promise.all(Array.from({ length: 4 }, async () => {
  while (queue.length) problems.push(await check(queue.shift()))
}))
const bad = problems.filter(Boolean)
for (const p of bad) console.error(p)
console.log(`${cases.length - bad.length} of ${cases.length} labels confirmed by running the case`)
process.exit(bad.length ? 1 : 0)
