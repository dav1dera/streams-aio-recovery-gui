// Execute the actual adapted helper with synthetic NPM APIs, no ACME, disk or network.
import assert from 'node:assert/strict';
import vm from 'node:vm';
let raw='';
for await (const chunk of process.stdin) raw+=chunk;
const {helper,scope=false,version:deployedVersion}=JSON.parse(raw);
async function exercise(version, refuseRender=false) {
  const action=scope?'verify':'reissue';
  const owner={id:1,email:'operator@example.invalid'};
  const cert={id:3,domain_names:['*.example.invalid'],owner_user_id:1,provider:'letsencrypt',
    meta:{dns_challenge:true,dns_provider:'cloudflare'}};
  const host={id:9,enabled:scope,certificate_id:3,domain_names:['service.example.invalid']};
  const rows={certificate:[cert],user:[owner],proxy_host:[host],stream:[],redirection_host:[],dead_host:[],
              access_list:[{id:7,items:[],clients:[]}]};
  const payload={action,cloudflare_token:'test-only',external_https_hosts:[],
    plan:{owner_email:owner.email,certificate:cert,phase:scope?'complete':'prepared',
          hosts:{proxy_host:[{id:9,enabled:true}]}}};
  let issued=scope, output='', exitCode;
  const trace=[];
  const imports=new Map();
  for (const [table,items] of Object.entries(rows)) {
    imports.set('/app/models/'+table+'.js', {default:{defaultAllowGraph:'*',defaultExpand:[],
      query:()=>({
        findById:id=>items.find(row=>row.id===id),allowGraph(){return this;},
        withGraphFetched:()=>items,
        patchAndFetchById:(id,data)=>Object.assign(items.find(row=>row.id===id),data)
      })}});
  }
  imports.set('/app/internal/certificate.js',{default:{
    async requestLetsEncryptSslWithDnsChallenge(certificate,email){
      assert.equal(certificate.id,cert.id);assert.equal(email,owner.email);
      trace.push('dns');issued=true;
    }}});
  imports.set('/app/internal/access-list.js',{default:{
    async build(list){assert.equal(list.id,7);trace.push('acl');},getFilename:()=>'/data/access/7'}});
  imports.set('/app/internal/nginx.js',{default:{
    async generateConfig(table,row){
      assert.equal(table,'proxy_host');assert(row.enabled);assert(!host.enabled);
      trace.push('render');
      if(refuseRender)throw Error('rejected configuration');
    },
    async test(){trace.push('test');},async reload(){trace.push('reload');}
  }});
  imports.set('node:fs',{default:{
    readFileSync(path){
      if(path==='/app/package.json')return JSON.stringify({version});
      if(!issued)throw Error('fixture has no certificate yet');
      return Buffer.from('synthetic');
    },
    existsSync(){return true;},mkdirSync(){},chownSync(){},chmodSync(){},statSync:()=>({uid:1000,gid:1000})
  }});
  const publicPart={export:()=>Buffer.from('test')};
  imports.set('node:crypto',{X509Certificate:class {
    constructor(){this.subjectAltName='DNS:*.example.invalid';this.validTo='Jan 1 2100 GMT';this.publicKey=publicPart;}
  },createPublicKey:()=>publicPart,createPrivateKey:()=>({})});
  imports.set('node:tls',{default:{connect(opts,done){
    assert.equal(opts.rejectUnauthorized,true);trace.push('tls');queueMicrotask(done);
    return {setTimeout(){},on(){},end(){}};
  }}});
  imports.set('node:https',{default:{get(opts,done){
    assert.equal(opts.rejectUnauthorized,true);trace.push('https');
    queueMicrotask(()=>done({statusCode:200,resume(){}}));return {setTimeout(){},on(){}};
  }}});
  const context=vm.createContext({process:{env:{},stdin:{async *[Symbol.asyncIterator](){yield JSON.stringify(payload);}},
    stdout:{write:data=>{output+=data;}},stderr:{write(){}},exit:code=>{exitCode=code;}}});
  async function resolve(name) {
    const binding=imports.get(name);assert(binding);
    const mod=new vm.SyntheticModule(Object.keys(binding),function(){
      for (const [key,value] of Object.entries(binding)) this.setExport(key,value);
    },{context});
    await mod.link(resolve);await mod.evaluate();return mod;
  }
  const module=new vm.SourceTextModule(helper,{context,importModuleDynamically:resolve});
  await module.link(resolve);await module.evaluate();
  return {result:JSON.parse(output),trace,exitCode,enabled:host.enabled};
}
// CI can supply the actual package version read from the locked image.
// Always expect it to work, even if it's outside our known positive fixtures.
const positiveVersions=['2.16.0','2.17.1'];
if (deployedVersion!==undefined) {
  assert.equal(typeof deployedVersion,'string');
  positiveVersions.push(deployedVersion);
}
for(const version of positiveVersions) {
  const run=await exercise(version);
  assert.equal(run.exitCode,0,run.result.code);assert.equal(run.result.status,'PASS');assert(run.enabled);
  assert.deepEqual(run.trace,scope?['test','tls','https']:['dns','acl','render','test','reload','test','tls']);
  if(!scope){
    const refused=await exercise(version,true);
    assert.equal(refused.result.code,'TLS_NPM_NGINX_GENERATE_FAILED');
    assert(!refused.enabled);assert(!refused.trace.includes('reload'));
  }
}
for (const version of ['2.17.0','2.17.2','2.17.1-rc.1',null]) {
  const run=await exercise(version);
  assert.deepEqual(run.result,{status:'FAIL',code:'TLS_NPM_VERSION_UNSUPPORTED'});
  assert.equal(run.exitCode,1);assert.deepEqual(run.trace,[]);assert.equal(run.enabled,scope);
}
console.log('NPM_RUNTIME_MATRIX PASS');
