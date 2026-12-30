package report

// triageStyles is the triage report's whole stylesheet, in the light
// falc0n.tech design. The report is one self-contained file that makes no
// network requests: Nippo is used where it is installed, otherwise the
// system sans-serif; code and paths use the system monospace.
const triageStyles = `<style>
:root{
  --bg:#f6f1e9; --panel:#fbf8f3; --panel-2:#f1eadf; --line:rgba(11,10,8,.1); --line-2:rgba(11,10,8,.18);
  --ink:#0b0a08; --text:#2b2721; --text-2:#4a443b; --dim:#6b6458;
  --hot:#c10801; --hot-bg:rgba(193,8,1,.07);
  --orange:#e85002; --orange-ink:#b83f00; --orange-bg:rgba(232,80,2,.09);
  --warn:#9a5b00; --warn-bg:rgba(154,91,0,.08);
  --reach:#b83f00; --reach-bg:rgba(232,80,2,.09);
  --ok:#2f7d4f; --ok-bg:rgba(47,125,79,.08);
  --sans:"Nippo","Helvetica Neue",Arial,sans-serif;
  --mono:ui-monospace,"SF Mono","JetBrains Mono","Cascadia Code",Menlo,Consolas,"Liberation Mono",monospace;
}
*{box-sizing:border-box;margin:0;padding:0}
html{background:var(--bg)}
body{font:14.5px/1.6 var(--sans);color:var(--text);-webkit-font-smoothing:antialiased;
  background-image:linear-gradient(var(--line) 1px,transparent 1px),linear-gradient(90deg,var(--line) 1px,transparent 1px);
  background-size:96px 96px;background-position:-1px -1px}
a{color:var(--orange-ink);text-decoration:none}
a:hover{color:var(--orange);text-decoration:underline;text-underline-offset:3px}
code{font:.92em var(--mono);color:var(--ink)}
::selection{background:var(--orange);color:#fff}
.page{max-width:1160px;margin:0 auto;padding:36px 32px 56px}
.dim{color:var(--dim);font-weight:400}
h2{font-size:22px;font-weight:300;letter-spacing:-.015em;color:var(--ink);margin:0 0 16px;display:flex;align-items:center;gap:12px;flex-wrap:wrap}
h3{font-size:11px;font-weight:500;letter-spacing:.2em;text-transform:uppercase;color:var(--dim);margin:20px 0 8px;display:inline}
section{margin-top:40px}

/* header */
.top{border-bottom:1px solid var(--line-2);padding-bottom:22px}
.brand{display:flex;align-items:center;gap:10px;font-size:11px;font-weight:500;letter-spacing:.24em;text-transform:uppercase;color:var(--ink)}
.brand .mark{display:inline-block;width:26px;height:8px;background:linear-gradient(90deg,var(--orange) 0 6px,transparent 6px 10px,var(--orange) 10px 16px,transparent 16px 20px,var(--orange) 20px 26px);color:transparent;font-size:0;overflow:hidden}
.brand .dim{color:var(--orange-ink)}
.top h1{font-size:40px;font-weight:300;letter-spacing:-.02em;line-height:1.1;color:var(--ink);margin:16px 0 14px;word-break:break-all}
.meta{display:flex;flex-wrap:wrap;gap:6px 22px;color:var(--text-2);font-size:13px}
.meta i{font-style:normal;color:var(--dim);font-size:10.5px;letter-spacing:.2em;text-transform:uppercase;margin-right:6px}
.banner{margin-top:18px;padding:12px 16px;border:1px solid rgba(154,91,0,.4);border-left:3px solid var(--warn);background:var(--warn-bg);border-radius:6px;color:var(--ink)}

/* funnel hero */
.hero{position:relative;background:var(--panel);border:1px solid var(--line-2);border-radius:6px;padding:30px 32px 22px;box-shadow:0 18px 50px -24px rgba(60,40,20,.28)}
.hero::before,.hero::after{content:"";position:absolute;width:14px;height:14px;border:0 solid var(--orange)}
.hero::before{top:-1px;left:-1px;border-width:2px 0 0 2px;border-top-left-radius:6px}
.hero::after{right:-1px;bottom:-1px;border-width:0 2px 2px 0;border-bottom-right-radius:6px}
.headline{font-size:24px;line-height:1.35;font-weight:300;color:var(--text-2);margin-bottom:26px;max-width:58ch}
.headline b{font-weight:700;color:var(--ink)}
.headline .hot{color:var(--orange)}
.funnel{display:flex;flex-direction:column;gap:2px;position:relative}
.stage{display:grid;grid-template-columns:110px 1fr;gap:20px;align-items:start;padding:10px 0;position:relative}
.stage+.stage::before{content:"";position:absolute;left:54px;top:-10px;height:16px;border-left:1px dashed var(--line-2)}
.count{font-size:44px;font-weight:200;text-align:right;line-height:.95;color:var(--ink);font-variant-numeric:tabular-nums}
.stage-fix .count{color:var(--orange);font-weight:300}
.stage-reach .count{color:var(--ink)}
.label{color:var(--text-2);margin-bottom:6px}
.bar{display:flex;height:12px;background:var(--panel-2);border-radius:2px;overflow:hidden;gap:1px}
.bar span{display:block;height:100%}
.seg-all{background:#b8ae9e}
.seg-reach{background:#3a332b}
.seg-maybe{background:repeating-linear-gradient(135deg,rgba(58,51,43,.55) 0 4px,rgba(58,51,43,.22) 4px 8px)}
.seg-off{background:var(--ok)}
.seg-hot{background:var(--orange)}
.note{color:var(--dim);font-size:12.5px;margin-top:6px}
.legend{color:var(--dim);font-size:12px;margin-top:16px;border-top:1px solid var(--line);padding-top:12px}

/* triage math */
.queues{display:grid;grid-template-columns:repeat(3,1fr);gap:0;border:1px solid var(--line-2);border-radius:6px;background:var(--panel);overflow:hidden}
.queue{padding:18px 20px;border-right:1px solid var(--line);border-top:3px solid transparent}
.queue:last-child{border-right:0}
.queue .n{font-size:38px;font-weight:200;line-height:1.05;color:var(--ink)}
.queue .ql{font-weight:500;margin:6px 0 2px;text-transform:uppercase;font-size:10.5px;letter-spacing:.2em}
.queue .qn{color:var(--dim);font-size:12.5px}
.q-hot{border-top-color:var(--orange)} .q-hot .n,.q-hot .ql{color:var(--orange-ink)}
.q-warn{border-top-color:var(--warn)} .q-warn .ql{color:var(--warn)}
.q-ok{border-top-color:var(--ok)} .q-ok .ql{color:var(--ok)}
.sum{margin-top:14px;color:var(--text-2);max-width:95ch}
.sum b{color:var(--ink)}

/* pills and chips */
.pill{display:inline-block;font:700 10px/1.6 var(--sans);letter-spacing:.16em;text-transform:uppercase;padding:2px 8px;border-radius:4px;border:1px solid}
.pill-hot{color:#fff;border-color:var(--hot);background:var(--hot)}
.pill-warn{color:var(--warn);border-color:var(--warn);background:var(--warn-bg)}
.pill-ok{color:var(--ok);border-color:var(--ok);background:var(--ok-bg)}
.pill-reach{color:var(--orange-ink);border-color:var(--orange);background:var(--orange-bg)}
.pill-maybe{color:var(--text-2);border-color:var(--line-2);background:var(--panel-2)}
.chip{display:inline-block;font-size:11.5px;padding:1px 8px;margin:0 4px 4px 0;border-radius:3px;border:1px solid var(--line-2);color:var(--text-2);background:var(--panel);white-space:nowrap}
.chip-hot{color:var(--hot);border-color:rgba(193,8,1,.4);background:var(--hot-bg)}
.chip-warn{color:var(--warn);border-color:rgba(154,91,0,.4);background:var(--warn-bg)}
.chip-dim{color:var(--dim)}
a.chip:hover{text-decoration:none;border-color:currentColor}

/* FIX NOW cards */
.card{background:var(--panel);border:1px solid var(--line-2);border-left:3px solid var(--orange);border-radius:6px;padding:18px 22px;margin-bottom:14px}
.card header{display:flex;flex-wrap:wrap;align-items:baseline;gap:4px 14px;margin-bottom:12px}
.pkg{font:600 15px var(--mono);color:var(--ink)}
.ver{color:var(--dim);font-weight:400}
.card .cve{font-weight:500;font-family:var(--mono)}
.card .title{flex-basis:100%;color:var(--text-2);font-size:16px;font-weight:300}
.card dl{display:grid;grid-template-columns:120px 1fr;gap:8px 16px}
.card dt{color:var(--dim);font-size:10.5px;letter-spacing:.2em;text-transform:uppercase;padding-top:3px}
.card dd .pill{margin-right:6px}
.unk{display:block;color:var(--dim);font-size:12.5px;margin-top:2px}
.why{margin-top:14px;color:var(--dim);font-size:12.5px;border-top:1px dashed var(--line-2);padding-top:10px}

/* call paths */
.paths{margin-top:14px}
.path{list-style:none;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:10px 14px;margin:8px 0;font-family:var(--mono);font-size:12.5px}
.step{position:relative;padding:3px 0 3px 22px;display:flex;flex-wrap:wrap;gap:2px 12px;align-items:baseline}
.step::before{content:"";position:absolute;left:5px;top:10px;width:7px;height:7px;border-radius:50%;background:#b8ae9e}
.step+.step::after{content:"";position:absolute;left:8px;top:-8px;height:16px;border-left:1px solid var(--line-2)}
.step .loc{color:var(--text-2);white-space:nowrap}
.step code{color:var(--ink);overflow-wrap:anywhere}
.step.site::before{background:var(--ink)}
.step.site .loc{color:var(--ink);font-weight:600}
.step.sink::before{background:var(--orange);border-radius:1px;transform:rotate(45deg)}
.step.sink .loc{color:var(--orange-ink);font-weight:600}
.tag{font:500 9.5px var(--sans);letter-spacing:.18em;text-transform:uppercase;color:var(--orange-ink);border:1px solid rgba(232,80,2,.45);padding:1px 6px;border-radius:3px}
details>summary{cursor:pointer;color:var(--orange-ink);font-size:12.5px;margin:4px 0;list-style-position:inside}
details.inline{margin-top:4px}
details.inline .path{margin:6px 0}
details.fold>summary{color:var(--ink);margin-top:20px}
details.fold>summary h3{margin:0 8px 0 0}

/* tables */
table{width:100%;border-collapse:collapse;margin-top:8px;font-size:13.5px;background:var(--panel);border:1px solid var(--line-2);border-radius:6px}
th{text-align:left;font-weight:500;color:var(--dim);font-size:10px;text-transform:uppercase;letter-spacing:.2em;border-bottom:1px solid var(--line-2);padding:10px 12px;background:var(--panel-2)}
td{border-bottom:1px solid var(--line);padding:10px 12px;vertical-align:top}
tr:last-child td{border-bottom:0}
td.pkgcell{white-space:nowrap;font:600 13px var(--mono);color:var(--ink)}
.sub{color:var(--dim);font-size:12.5px;margin-top:2px}
.review table td:nth-child(2){width:46%}

/* method */
.method{border-top:1px solid var(--line-2);padding-top:28px;margin-top:44px}
.cols{display:grid;grid-template-columns:1fr 1.4fr;gap:32px;margin-bottom:24px}
.plain{list-style:none}
.plain li{padding:3px 0;color:var(--text-2)}
.exports li code{color:var(--orange-ink);margin-right:8px}
.kv{display:grid;grid-template-columns:130px 1fr;gap:5px 14px;font-size:13px}
.kv dt{color:var(--dim);font-size:10.5px;letter-spacing:.2em;text-transform:uppercase;padding-top:2px}
.kv dd{color:var(--text-2);overflow-wrap:anywhere}
.feeds{font-size:13px;margin:12px 0}
.limits li::before{content:"■ ";color:var(--orange);font-size:9px;vertical-align:2px}
footer{margin-top:28px;padding-top:16px;border-top:1px solid var(--line);color:var(--dim);font-size:10.5px;letter-spacing:.2em;text-transform:uppercase}

@media (max-width:760px){
  .page{padding:24px 16px 40px}
  .top h1{font-size:28px}
  .queues,.cols{grid-template-columns:1fr}
  .queue{border-right:0;border-bottom:1px solid var(--line)}
  .stage{grid-template-columns:70px 1fr;gap:12px}
  .count{font-size:30px}
  .stage+.stage::before{left:34px}
  .card dl{grid-template-columns:1fr}
  .review table td:nth-child(2){width:auto}
}
@media print{
  body{background:#fff}
  .hero,.card,.queue,.path,table{background:#fff;box-shadow:none}
}
</style>
`
