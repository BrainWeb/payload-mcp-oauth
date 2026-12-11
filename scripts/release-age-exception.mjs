#!/usr/bin/env node
/**
 * Security exceptions to pnpm's 7-day minimumReleaseAge hold.
 *
 *   pnpm security:allow <package>@<version> <GHSA-…|CVE-…>
 *     Bump the dependency first (package.json or an override). This adds the
 *     exact version to minimumReleaseAgeExclude in pnpm-workspace.yaml, then
 *     re-resolves the lockfile and adds each further version the hold blocks
 *     (packages released together, such as next and its @next/swc-* binaries),
 *     until resolution succeeds. The group goes under one comment naming the
 *     advisory and today's date. On any failure the file is restored.
 *
 *   pnpm security:check
 *     Fails if an entry has no advisory and date comment, isn't an exact
 *     name@version, or was published longer ago than the hold (the exception
 *     is no longer needed and must be deleted).
 *
 * No dependencies: plain Node, plus the pnpm and npm CLIs.
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')
const WORKSPACE_FILE = path.join(REPO_ROOT, 'pnpm-workspace.yaml')
const KEY = 'minimumReleaseAgeExclude'
const ADVISORY = /\b(GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|CVE-\d{4}-\d{4,})\b/i
const ADDED = /\badded (\d{4}-\d{2}-\d{2})\b/
const MAX_ROUNDS = 40
// Windows resolves pnpm/npm to .cmd shims, which need a shell to run.
const SHELL = process.platform === 'win32'

/** GHSA ids are conventionally lower case after the prefix; CVE ids upper case. */
export function normaliseAdvisory(id) {
  return /^ghsa-/i.test(id) ? `GHSA-${id.slice(5).toLowerCase()}` : id.toUpperCase()
}

/** Split "name@version" (scoped or not). Returns null unless both parts are present. */
export function splitSpec(spec) {
  const at = spec.lastIndexOf('@')
  if (at <= 0) return null
  const name = spec.slice(0, at)
  const version = spec.slice(at + 1)
  if (!name || !/^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$/.test(version)) return null
  return { name, version }
}

/** The hold in minutes, read from `minimumReleaseAge:`. */
export function holdMinutes(yamlText) {
  const m = /^minimumReleaseAge:\s*(\d+)\s*$/m.exec(yamlText)
  return m ? Number(m[1]) : 0
}

/**
 * Parse the minimumReleaseAgeExclude block. Returns entries, each with the
 * advisory and date from the nearest comment above it in the block, and the
 * line range of the block so it can be rewritten.
 */
export function parseExclusions(yamlText) {
  const lines = yamlText.split('\n')
  const start = lines.findIndex((l) => l.startsWith(`${KEY}:`))
  if (start === -1) return { found: false, entries: [], start: -1, end: -1, inline: false }
  const head = lines[start].slice(KEY.length + 1).trim()
  if (head === '[]') return { found: true, entries: [], start, end: start + 1, inline: true }
  if (head !== '') throw new Error(`${KEY} must be [] or a block list, got: ${head}`)

  const entries = []
  let advisory = null
  let added = null
  let end = start + 1
  for (let i = start + 1; i < lines.length; i++) {
    const line = lines[i]
    if (line.trim() !== '' && !/^\s/.test(line)) break // next top-level key
    end = i + 1
    const text = line.trim()
    if (text.startsWith('#')) {
      const a = ADVISORY.exec(text)
      const d = ADDED.exec(text)
      if (a) {
        advisory = normaliseAdvisory(a[1])
        added = d ? d[1] : null
      }
    } else if (text.startsWith('- ')) {
      const spec = text.slice(2).trim().replace(/^['"]|['"]$/g, '')
      entries.push({ spec, advisory, added, line: i + 1 })
    }
  }
  // Drop trailing blank lines from the block so rewrites keep the spacing.
  while (end > start + 1 && lines[end - 1].trim() === '') end--
  return { found: true, entries, start, end, inline: false }
}

/** Static problems with the entries (no network). */
export function lintEntries(entries) {
  const problems = []
  for (const e of entries) {
    if (!splitSpec(e.spec)) problems.push(`${e.spec} (line ${e.line}): must be an exact name@version`)
    if (!e.advisory) problems.push(`${e.spec} (line ${e.line}): no GHSA or CVE id in the comment above it`)
    if (!e.added) problems.push(`${e.spec} (line ${e.line}): no "added YYYY-MM-DD" in the comment above it`)
  }
  return problems
}

/** True once a version published at `publishedIso` is old enough for the hold. */
export function pastHold(publishedIso, holdMins, now = new Date()) {
  return now.getTime() - new Date(publishedIso).getTime() >= holdMins * 60_000
}

/** Append a group of specs under one advisory comment. Returns the new file text. */
export function addGroup(yamlText, specs, advisory, date) {
  const parsed = parseExclusions(yamlText)
  if (!parsed.found) throw new Error(`${KEY} not found in pnpm-workspace.yaml`)
  const lines = yamlText.split('\n')
  const group = [
    `  # ${advisory}, added ${date}`,
    ...specs.map((s) => `  - '${s}'`),
  ]
  if (parsed.inline) {
    lines.splice(parsed.start, 1, `${KEY}:`, ...group)
  } else {
    lines.splice(parsed.end, 0, ...group)
  }
  return lines.join('\n')
}

/** Pull "name@version" out of pnpm's NO_MATURE_MATCHING_VERSION error, or null. */
export function blockedSpec(pnpmOutput) {
  const m = /Version (\S+) \(released [^)]*\) of (\S+) does not meet the minimumReleaseAge/.exec(pnpmOutput)
  return m ? `${m[2]}@${m[1]}` : null
}

function resolve() {
  const r = spawnSync('pnpm', ['install', '--lockfile-only', '--no-frozen-lockfile'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    shell: SHELL,
  })
  return { ok: r.status === 0, output: `${r.stdout ?? ''}${r.stderr ?? ''}` }
}

function lockfileHas(spec) {
  const { name, version } = splitSpec(spec)
  const lock = readFileSync(path.join(REPO_ROOT, 'pnpm-lock.yaml'), 'utf8')
  return lock.includes(`\n  ${name}@${version}:`) || lock.includes(`\n  '${name}@${version}':`)
}

function allow(target, advisoryArg) {
  if (!splitSpec(target)) fail(`"${target}" is not an exact name@version`)
  const a = ADVISORY.exec(advisoryArg ?? '')
  if (!a || a[0].length !== advisoryArg.length) fail(`"${advisoryArg ?? ''}" is not a GHSA or CVE id`)
  const advisory = normaliseAdvisory(advisoryArg)
  const date = new Date().toISOString().slice(0, 10)

  const original = readFileSync(WORKSPACE_FILE, 'utf8')
  const lockPath = path.join(REPO_ROOT, 'pnpm-lock.yaml')
  const originalLock = readFileSync(lockPath, 'utf8')
  const restore = () => {
    writeFileSync(WORKSPACE_FILE, original)
    writeFileSync(lockPath, originalLock)
  }
  const existing = new Set(parseExclusions(original).entries.map((e) => e.spec))
  const specs = [target]

  try {
    for (let round = 0; round < MAX_ROUNDS; round++) {
      writeFileSync(WORKSPACE_FILE, addGroup(original, specs.filter((s) => !existing.has(s)), advisory, date))
      const r = resolve()
      if (r.ok) break
      const blocked = blockedSpec(r.output)
      if (!blocked) throw new Error(`pnpm install failed for a reason other than the hold:\n${r.output.slice(-3000)}`)
      if (specs.includes(blocked)) throw new Error(`${blocked} is still blocked after being excluded`)
      console.log(`  + ${blocked} (released with it, also inside the hold)`)
      specs.push(blocked)
      if (round === MAX_ROUNDS - 1) throw new Error(`gave up after ${MAX_ROUNDS} rounds`)
    }
    if (!lockfileHas(target)) {
      throw new Error(
        `the lockfile doesn't use ${target}, so the exception would do nothing. ` +
          'Bump the dependency first, then run this again. If pnpm-workspace.yaml has an override for it, ' +
          'raise that floor: the override decides the version, not package.json.',
      )
    }
  } catch (err) {
    restore()
    fail(err.message)
  }
  console.log(`Allowed ${specs.length} version(s) under ${advisory}, added ${date}:`)
  for (const s of specs) console.log(`  ${s}`)
  console.log('Commit pnpm-workspace.yaml and pnpm-lock.yaml together. `pnpm security:check` fails once the hold has passed: delete the group then.')
}

function publishedAt(spec) {
  const { name, version } = splitSpec(spec)
  const out = execFileSync('npm', ['view', name, 'time', '--json'], { encoding: 'utf8', shell: SHELL })
  return JSON.parse(out)[version] ?? null
}

function check() {
  const text = readFileSync(WORKSPACE_FILE, 'utf8')
  const { found, entries } = parseExclusions(text)
  if (!found) fail(`${KEY} not found in pnpm-workspace.yaml`)
  const problems = lintEntries(entries)
  const hold = holdMinutes(text)
  for (const e of entries) {
    if (!splitSpec(e.spec)) continue
    const published = publishedAt(e.spec)
    if (!published) problems.push(`${e.spec}: not found on the registry`)
    else if (pastHold(published, hold)) {
      problems.push(`${e.spec}: published ${published}, now past the hold. Delete it (the hold allows it anyway).`)
    }
  }
  if (problems.length > 0) {
    console.error(`${KEY}: ${problems.length} problem(s)`)
    for (const p of problems) console.error(`  ${p}`)
    process.exit(1)
  }
  console.log(entries.length ? `${KEY}: ${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}, all within the hold and annotated` : `${KEY}: none`)
}

function fail(message) {
  console.error(`release-age-exception: ${message}`)
  process.exit(1)
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [cmd, ...args] = process.argv.slice(2)
  if (cmd === 'allow' && args.length === 2) allow(args[0], args[1])
  else if (cmd === 'check' && args.length === 0) check()
  else fail('usage: release-age-exception.mjs allow <name@version> <GHSA-…|CVE-…> | check')
}
