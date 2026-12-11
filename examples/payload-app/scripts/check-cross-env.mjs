/**
 * CI check that cross-env (and the cross-spawn under it) still passes a quoted,
 * multi-flag NODE_OPTIONS value and a quoted argument through intact.
 *
 * Run through the `check:cross-env` script, which mirrors the shape of the
 * `build` script: on Windows, pnpm runs it in cmd.exe and cross-env spawns
 * tsx's .cmd shim, the batch-file path cross-spawn 7.1 changed the escaping of.
 * Exits non-zero on any mismatch.
 */
import { getHeapStatistics } from 'node:v8'

const failures = []

const nodeOptions = process.env.NODE_OPTIONS ?? ''
for (const flag of ['--no-deprecation', '--max-old-space-size=8000']) {
  if (!nodeOptions.split(/\s+/).includes(flag)) {
    failures.push(`NODE_OPTIONS is missing ${flag}: ${JSON.stringify(nodeOptions)}`)
  }
}

// Proves Node parsed the flag, not just that the string arrived. The limit
// lands a little above the requested size, so allow some slack below 8000.
const heapLimitMb = Math.round(getHeapStatistics().heap_size_limit / 1024 / 1024)
if (heapLimitMb < 7500) {
  failures.push(`heap limit is ${heapLimitMb} MB; --max-old-space-size=8000 was not applied`)
}

const arg = process.argv[2]
if (arg !== 'two words') {
  failures.push(`quoted argument arrived as ${JSON.stringify(arg)}, expected "two words"`)
}

if (failures.length > 0) {
  for (const failure of failures) console.error(`FAIL: ${failure}`)
  process.exit(1)
}

console.log(`cross-env OK on ${process.platform}: NODE_OPTIONS=${JSON.stringify(nodeOptions)}, heap limit ${heapLimitMb} MB, argv[2]=${JSON.stringify(arg)}`)
