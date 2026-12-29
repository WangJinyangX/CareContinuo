// The only build/acceptance commands used by this repository's current package
// scripts, launched against the verified physical package-lock layout.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {resolve,dirname,delimiter} from "node:path";
import {fileURLToPath} from "node:url";
import {spawnSync} from "node:child_process";
const root=dirname(fileURLToPath(import.meta.url));
assert.equal(resolve(process.cwd()),root);
const pkg=JSON.parse(readFileSync(resolve(root,"package.json"),"utf8"));
const scripts={dev:"vite",check:"vue-tsc --noEmit",build:"vite build","test:e2e":"playwright test"};
assert.deepEqual(pkg.scripts,scripts);
const commands={check:["node_modules/vue-tsc/bin/vue-tsc.js","--noEmit"],
  build:["node_modules/vite/bin/vite.js","build"],
  "test:e2e":["node_modules/@playwright/test/cli.js","test"]};
const [task,...args]=process.argv.slice(2);
assert.ok(Object.hasOwn(commands,task));
assert.ok(args.length===0 || (task==="test:e2e" && args.length===2 && args[0]==="-c" && args[1]==="playwright.preprod.config.ts"));
const env={...process.env,PATH:[resolve(root,"node_modules/.bin"),process.env.PATH??""].join(delimiter),
  npm_lifecycle_event:task,npm_lifecycle_script:scripts[task],npm_package_name:pkg.name,npm_package_version:pkg.version,INIT_CWD:root};
const result=spawnSync(process.execPath,[...commands[task],...args],{stdio:"inherit",cwd:root,env});
if(result.error)throw result.error;
process.exitCode=result.status??1;
