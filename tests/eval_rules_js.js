// node tests/eval_rules_js.js  - checks the OFFLINE (browser) scam rules against the test set
const R = require("../frontend/rules.js"), data = require("./scam_testset.json");
let ok = 0; const bad = [];
for (const d of data) { const r = R.check(d.text); const flagged = r.risk !== "low"; if (flagged === d.scam) ok++; else bad.push(d.text.slice(0, 70)); }
console.log(`Offline rules: ${ok}/${data.length} correct (${Math.round(100 * ok / data.length)}%)`); bad.forEach(b => console.log("  wrong:", b));
