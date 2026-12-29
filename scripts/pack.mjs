import { build } from 'esbuild'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { cpSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

process.chdir(fileURLToPath(new URL('../', import.meta.url)))
const bin = 'agentzip_pi_daemon' + (process.platform === 'win32' ? '.exe' : '')
const sums = []
for (const host of ['pi', 'dsh']) {
  const pi = host === 'pi'
  const spec = JSON.parse(readFileSync(pi ? 'package.json' : 'dsh/package.json'))
  delete spec.devDependencies
  delete spec.scripts
  const dir = resolve('dist', host)
  mkdirSync(dir + '/bin', {recursive:true})
  const entry = './runtime/core/index.mjs'
  if (pi) {
    spec.name = 'tracepocket-pi'
    spec.description = 'Read back exact lines from long local Pi tool results'
    delete spec.dsh
    delete spec.engines.dsh
    delete spec.main
    spec.pi.extensions = [entry]
  }
  else cpSync('dsh/cordis.patch.yml',dir+'/cordis.patch.yml')
  spec.os = [process.platform]
  spec.cpu = [process.arch]
  spec.files = ['bin','runtime','third-party','LICENSE','README.md',...(pi?[]:['cordis.patch.yml'])]
  writeFileSync(dir+'/package.json',JSON.stringify(spec,null,2)+'\n')
  cpSync('docs/'+host+'-package.md',dir+'/README.md')
  for(const file of ['LICENSE','third-party']) cpSync(file,dir+'/'+file,{recursive:true})
  cpSync('rust/agentzip-rs/target/release/'+bin,dir+'/bin/'+bin)
  chmodSync(dir+'/bin/'+bin,0o755)
  await build({entryPoints:[pi?'pi_extension/agentzip-truncation/diagnostics.ts':'dsh/index.mjs'],
    platform:'node',target:'node24',bundle:true,format:'esm',packages:'external',outfile:dir+'/'+entry})
  const packed=JSON.parse(execFileSync(process.execPath,[process.env.npm_execpath,'pack','--ignore-scripts','--json','--pack-destination',resolve('dist')],{cwd:dir,encoding:'utf8'}))[0]
  if(!packed.files.some(f=>f.path==='bin/'+bin))throw Error('daemon absent')
  sums.push(createHash('sha256').update(readFileSync('dist/'+packed.filename)).digest('hex')+'  '+packed.filename)
}
writeFileSync('dist/SHA256SUMS',sums.join('\n')+'\n')
console.log(sums.join('\n'))
