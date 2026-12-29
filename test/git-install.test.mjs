import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, readFileSync, copyFileSync, writeFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

test('Git checkout selects the matching native program and rejects corruption', async (t) => {
  const target = process.platform + '-' + process.arch
  const hashes = JSON.parse(readFileSync(new URL('../native/sha256.json', import.meta.url)))
  if (!hashes[target] || process.env.AGENTZIP_DAEMON_BIN) return t.skip('Not using a Git prebuild')
  const dir = mkdtempSync(join(tmpdir(), 'tp-git-'))
  t.after(() => rmSync(dir, { recursive:true, force:true }))
  const client = 'pi_extension/agentzip-truncation/daemon-client.ts'
  const binary = 'native/' + target + '/agentzip_pi_daemon' + (process.platform === 'win32' ? '.exe' : '')
  for (const sub of ['pi_extension/agentzip-truncation','native/' + target]) mkdirSync(join(dir, sub), {recursive:true})
  for (const f of [client, binary, 'native/sha256.json']) copyFileSync(new URL('../'+f,import.meta.url), join(dir,f))
  const { resolveDaemonBinary } = await import(pathToFileURL(join(dir,client)))
  assert.equal(resolveDaemonBinary(), join(dir,binary))
  writeFileSync(join(dir,binary), 'damaged')
  assert.throws(resolveDaemonBinary, /checksum mismatch/)
})
