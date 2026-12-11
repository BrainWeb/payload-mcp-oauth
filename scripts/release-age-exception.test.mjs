// Unit tests for scripts/release-age-exception.mjs, using Node's built-in test
// runner. Run with: pnpm test:scripts-unit
// These cover the pure parts (parsing, linting, rewriting, error parsing); the
// allow/check commands call pnpm and npm and were exercised end to end by hand.

import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  addGroup,
  blockedSpec,
  holdMinutes,
  lintEntries,
  normaliseAdvisory,
  parseExclusions,
  pastHold,
  splitSpec,
} from './release-age-exception.mjs'

const BASE = `packages:
  - 'packages/*'

minimumReleaseAge: 10080

# comment about the exclusions
minimumReleaseAgeExclude: []

blockExoticSubdeps: true
`

test('splitSpec handles scoped and unscoped names and rejects bare names or ranges', () => {
  assert.deepEqual(splitSpec('next@16.5.1'), { name: 'next', version: '16.5.1' })
  assert.deepEqual(splitSpec('@next/env@16.5.1'), { name: '@next/env', version: '16.5.1' })
  assert.deepEqual(splitSpec('pkg@1.0.0-rc.1'), { name: 'pkg', version: '1.0.0-rc.1' })
  assert.equal(splitSpec('next'), null)
  assert.equal(splitSpec('@next/env'), null)
  assert.equal(splitSpec('next@^16.5.1'), null)
  assert.equal(splitSpec('@next/*@16.5.1')?.name, '@next/*') // shape only; pnpm rejects the pattern itself
})

test('normaliseAdvisory keeps GHSA suffixes lower case and CVE ids upper case', () => {
  assert.equal(normaliseAdvisory('GHSA-GHV9-86VM-4V8M'), 'GHSA-ghv9-86vm-4v8m')
  assert.equal(normaliseAdvisory('ghsa-ghv9-86vm-4v8m'), 'GHSA-ghv9-86vm-4v8m')
  assert.equal(normaliseAdvisory('cve-2026-12345'), 'CVE-2026-12345')
})

test('holdMinutes reads minimumReleaseAge', () => {
  assert.equal(holdMinutes(BASE), 10080)
  assert.equal(holdMinutes('packages: []\n'), 0)
})

test('parseExclusions reads the inline empty form', () => {
  const p = parseExclusions(BASE)
  assert.equal(p.found, true)
  assert.equal(p.inline, true)
  assert.deepEqual(p.entries, [])
})

test('addGroup turns [] into a block, and appends later groups to it', () => {
  const once = addGroup(BASE, ['next@16.5.1', '@next/env@16.5.1'], 'GHSA-abcd-efgh-ijkl', '2026-12-11')
  assert.match(once, /minimumReleaseAgeExclude:\n {2}# GHSA-abcd-efgh-ijkl, added 2026-12-11\n {2}- 'next@16\.5\.1'\n {2}- '@next\/env@16\.5\.1'\n\nblockExoticSubdeps: true/)

  const twice = addGroup(once, ['ws@8.23.3'], 'CVE-2026-99999', '2026-12-12')
  const p = parseExclusions(twice)
  assert.deepEqual(
    p.entries.map((e) => [e.spec, e.advisory, e.added]),
    [
      ['next@16.5.1', 'GHSA-abcd-efgh-ijkl', '2026-12-11'],
      ['@next/env@16.5.1', 'GHSA-abcd-efgh-ijkl', '2026-12-11'],
      ['ws@8.23.3', 'CVE-2026-99999', '2026-12-12'],
    ],
  )
  // The key after the block is untouched.
  assert.match(twice, /'ws@8\.23\.3'\n\nblockExoticSubdeps: true/)
})

test('lintEntries flags bare names, missing advisories and missing dates', () => {
  const text = `minimumReleaseAgeExclude:
  # no id here, added 2026-12-11
  - 'a@1.0.0'
  # GHSA-abcd-efgh-ijkl with no date
  - 'b@1.0.0'
  # CVE-2026-11111, added 2026-12-11
  - 'c'
  - 'd@2.0.0'
`
  const problems = lintEntries(parseExclusions(text).entries)
  assert.deepEqual(problems, [
    'a@1.0.0 (line 3): no GHSA or CVE id in the comment above it',
    'a@1.0.0 (line 3): no "added YYYY-MM-DD" in the comment above it',
    'b@1.0.0 (line 5): no "added YYYY-MM-DD" in the comment above it',
    'c (line 7): must be an exact name@version',
  ])
})

test('pastHold is true from exactly the hold onwards', () => {
  const now = new Date('2026-12-11T12:00:00Z')
  assert.equal(pastHold('2026-12-04T12:00:01Z', 10080, now), false)
  assert.equal(pastHold('2026-12-04T12:00:00Z', 10080, now), true)
  assert.equal(pastHold('2026-05-22T17:59:59Z', 10080, now), true)
})

test('blockedSpec extracts the package pnpm refused, scoped or not', () => {
  assert.equal(
    blockedSpec(' ERR_PNPM_NO_MATURE_MATCHING_VERSION  Version 16.5.1 (released 3 days ago) of @next/swc-linux-x64-musl does not meet the minimumReleaseAge constraint'),
    '@next/swc-linux-x64-musl@16.5.1',
  )
  assert.equal(
    blockedSpec('Version 10.34.10 (released 16 hours ago) of pnpm does not meet the minimumReleaseAge constraint'),
    'pnpm@10.34.10',
  )
  assert.equal(blockedSpec('ERR_PNPM_TRUST_DOWNGRADE  something else'), null)
})
