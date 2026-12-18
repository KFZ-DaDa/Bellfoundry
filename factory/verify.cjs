// A seat can ask for the official isolated test suite on a committed revision.
// The worker accepts only (track, stage, full SHA). No arbitrary command channel.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const [track,stage,revision] = process.argv.slice(2);
if(!['toy','exposure'].includes(track) || !/^[1-4]$/.test(stage) || !/^[0-9a-f]{40}$/.test(revision)){
  console.error('usage: node verify.cjs toy|exposure STAGE FULL_COMMIT_HASH');
  process.exit(2);
}
const root=path.join(__dirname,'evidence','queue');
const job=crypto.randomUUID();
const file=path.join(root,job);
fs.writeFileSync(file+'.tmp',JSON.stringify({track,stage,revision}),{flag:'wx'});
fs.renameSync(file+'.tmp',file+'.request');
console.log('Check '+job+' queued. After a terminal timeout read evidence/queue/'+job+'.result rather than submitting again.');
const start=Date.now();
const timer=setInterval(()=>{
  if(fs.existsSync(file+'.result')){
    clearInterval(timer);
    const result=JSON.parse(fs.readFileSync(file+'.result','utf8'));
    console.log(JSON.stringify(result,null,2));
    process.exitCode=result.code;
  } else if(Date.now()-start>1800000){
    clearInterval(timer);
    console.error('No report after 30 min, inspect queue before taking further action.');
    process.exitCode=3;
  }
},1200);
