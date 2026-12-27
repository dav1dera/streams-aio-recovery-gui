/* Capture the README and test layouts against a synthetic, network-isolated bridge.
 * Run from the repository root with Node and Playwright installed.
 * node tests/capture_guide.cjs [path-to-chromium] [output-directory]
 */
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const {chromium} = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const root = path.join(__dirname, '..');
const version = fs.readFileSync(path.join(root, 'recovery_gui/__init__.py'), 'utf8').match(/__version__\s*=\s*['"]([\w.\-]+)['"]/)[1];
const web = path.join(root, 'recovery_gui/web');
const output = process.argv[3] || path.join(root,'docs/screenshots/v'+version.split('-')[0].replaceAll('.','')+'-dev'+version.split('dev.')[1]);
const point = {tag:'dr-20261226T033552Z',public_commit:'a8f3c1b2'.repeat(5),aio_snapshot:true};
const origin = 'http://127.0.0.1';
const compose = 'services:\n  prova-agent:\n    image: traefik/whoami:v1.11.0\n    restart: unless-stopped\n    ports:\n      - "127.0.0.1:18089:80"';
async function capture(browser) {
  fs.mkdirSync(output,{recursive:true});
  const page = await browser.newPage({viewport:{width:1320,height:950}, timezoneId:'Europe/Rome',locale:'it-IT',reducedMotion:'reduce'});
  page.setDefaultTimeout(7500);
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', route => {
    const url = new URL(route.request().url());
    const files = {'/':'index.html','/app.js':'app.js','/app.css':'app.css'};
    if (url.origin !== origin || !Object.hasOwn(files,url.pathname)) return route.abort();
    return route.fulfill({path:path.join(web,files[url.pathname])});
  });
  await page.addInitScript(({version,point}) => {
    const events=[];
    const ok = {ok:true};
    function job(...rows) {
      events.push(...rows,{kind:'done',success:true});
      return {ok:true,job_id:'a'.repeat(32)};
    }
    const defaults={user:'test',infisical_user:'test2',port:'22',infisical_port:'22',routing_mode:'parallel_test',age_identity_mode:'file'};
    const stages={INFISICAL_SERVER:'API Infisical',PREPARED:'Preparazione dello stack',AIO:'Configurazioni AIO',NATIVE_AGENT:'Agent e tunnel SSH',DOMAINS:'Domini del recupero'};
    window.pywebview={api:{
      initialize:async()=>({...ok,version,defaults,stages,finished_stages:Object.keys(stages),
        phase_stages:{Infisical:['INFISICAL_SERVER'],Stack:['PREPARED'],AIO:['AIO'],Agent:['NATIVE_AGENT'],Domini:['DOMAINS']}}),
      poll:async()=>({...ok,events:events.splice(0),busy:false}),
      update_settings:async()=>ok, invalidate_service:async()=>ok,
      load_backups:async()=>job({kind:'choices',tags:[point.tag]},{kind:'point',...point}),
      recover:async()=>job({kind:'resumed_selection',point,routing_mode:'parallel_test',domain_target_address:'192.0.2.30'},
        ...Object.keys(stages).map(stage=>({kind:'stage',stage,status:stage==='DOMAINS'?'FAILED':'PASS'})),
        {kind:'error',code:'PUBLIC_DOMAIN_TARGET_MISMATCH',description:'Verifica il DNS locale e gli inoltri verso la VM dello stack.'}),
      analyze_service:async()=>({...ok,variables:[{name:'WHOAMI_PORT_NUMBER',source:'env',has_value:true},
        {name:'TEST_API_TOKEN',source:'env',has_value:true,suggested_private:true}]}),
      prepare_service:async()=>({...ok,plan:{schema:1,service_name:'prova-agent',image:'traefik/whoami:v1.11.0',
        public_env_path:'data/prova-agent/.env',private_env_path:'.secrets/prova-agent.env',private_names:['TEST_API_TOKEN']}}),
      inspect_service:async input=>job({kind:'stage',stage:'HOST',status:'PASS'},{kind:'inspected',mode:'add',verification_scope:input.verification_scope}),
      apply_service:async input=>{
        if(input.verification_scope!=='local_lab')throw Error('Local lab only');
        return job({kind:'completed',operation:'service',mode:'add',status:'PASS_LOCAL',checks:{service:true,agent:true,github:false,backup:false}});
      }
    }};
  },{version,point});
  const loc=s=>page.locator(s);
  const click=s=>loc(s).click(), fill=(s,v)=>loc(s).fill(v);
  const open=name=>click('[data-page="'+name+'"]');
  const field=(k,v)=>fill('[data-setting="'+k+'"]',v);
  const setup=async()=>{
    await page.goto(origin+'/');
    await page.waitForSelector('body[data-bridge-state="connected"]');
    await open('connections');
    await field('host','192.0.2.30'); await field('infisical_host','192.0.2.33');
    for (const k of ['password','infisical_password']) await field(k,'sample-only');
  };
  const manifest={uiVersion:version,synthetic:true,network:'Local assets only. Bridge simulated.',screenshots:[]};
  const snap=async(file,highlight,clip)=>{
    if(await loc('.service-workspace').isVisible()) {
      const extra = await loc('.service-workspace').evaluate(node => node.scrollHeight - node.clientHeight);
      if (extra > 0) await page.setViewportSize({width:1320, height:page.viewportSize().height+extra+12});
      await loc('.service-workspace').evaluate(node => {node.scrollTop=0;});
    }
    await page.mouse.move(1,1);
    await page.evaluate(()=>document.activeElement?.blur());
    const styles=highlight ? await page.addStyleTag({content:highlight+'{outline:2px solid #ffca80!important;outline-offset:3px!important}'}) : null;
    const target=clip?loc(clip):page;
    await target.screenshot({path:path.join(output,file+'.png'),animations:'disabled'});
    if (styles) await styles.evaluate(s=>s.remove());
    manifest.screenshots.push({file:file+'.png',highlight,clip});
  };
  async function checkWidth() {
    const overflow=await page.evaluate(()=>['.main-content','.workspace','.service-workspace','.statusbar','.topbar','.card','.page','.wizard-actions','.stepper','.service-context'].flatMap(sel=>Array.from(document.querySelectorAll(sel)).filter(n=>n.clientWidth && n.scrollWidth > n.clientWidth+2).map(n=>n.id||n.className)));
    assert.deepEqual(overflow,[],'Horizontal overflow at '+JSON.stringify(page.viewportSize())+': '+overflow.join(','));
  }
  async function responsive() {
    for(const [width,height] of [[960,700],[1080,760],[1320,900],[1920,1080]]){
      await page.setViewportSize({width,height}); await checkWidth();
      if(width===960 && process.env.LAYOUT_PREVIEWS)await page.screenshot({path:path.join(process.env.LAYOUT_PREVIEWS,'compact-'+(await loc('#breadcrumb-page').textContent()).replace(/ /g,'-')+'.png')});
    }
    await page.setViewportSize({width:1320,height:950});
  }
  await setup();
  await loc('[data-setting="routing_mode"]').selectOption('production_recovery');
  await open('overview');
  assert.equal(await loc('#route-mode').textContent(), 'Recupero della produzione');
  await open('connections');
  await loc('[data-setting="routing_mode"]').selectOption('parallel_test');
  await field('github_token','sample-placeholder');
  await click('[data-age-mode="paste"]');await fill('#age-identity-text','demo-identity-for-documentation');
  await field('domain_target_address','192.0.2.30');
  await click('#load-backups');
  await page.waitForFunction(()=>document.querySelector('#backup-commit').value.length===40);
  await responsive();
  await page.setViewportSize({width:1320,height:1070});
  await page.evaluate(()=>document.querySelector('.main-content').scrollTop=0);
  await snap('01-accessi','#load-backups');
  await click('#save-settings');
  await snap('02-domini',null,'#page-connections article:has([data-setting="routing_mode"])');
  await open('overview'); await responsive();
  assert.equal(await loc('#route-address').textContent(),'192.0.2.30');
  assert.equal(await loc('#route-mode').textContent(),'Prova affiancata');
  await snap('03-crea-da-zero','#recover-fresh');
  await click('#recover-resume');
  await page.waitForSelector('#recovery-phases .failed');
  await page.waitForSelector('#recover-resume:enabled');
  assert.equal(await loc('.phase-tile.pass').count(),4);
  await snap('04-riprendi','#recover-resume');
  await open('advanced');await responsive();
  for(const scope of ['full','local_lab']){
    await setup();await open('service');
    if(scope==='local_lab')await click('[name="verification-scope"][value="local_lab"] + .choice-icon');
    await click('.inset-disclosure summary');await fill('#service-probe-url','http://127.0.0.1:18089/health');
    if(scope==='full'){await responsive();await snap('09-destinazione','#service-next');}
    await click('#service-next');await fill('#service-name','prova-agent');
    await fill('#service-compose',compose);await fill('#service-env','WHOAMI_PORT_NUMBER=80\nTEST_API_TOKEN=solo-collaudo-infisical');
    if(scope==='full'){await responsive();await snap('05-servizio','#service-next');}
    await click('#service-next');await fill('#service-project-id','00000000-0000-4000-8000-000000000001');
    await fill('#service-access-token','demo-only');await loc('#service-reviewed').check();
    if(scope==='full'){await responsive();await page.setViewportSize({width:1320,height:1020});await snap('06-segreti','#service-next');}
    await click('#service-next');await click('#inspect-service');
    await page.waitForSelector('#apply-service:enabled');
    if(scope==='full'){
      await responsive();await page.setViewportSize({width:1320,height:1010});
      await snap('07-verifica','#apply-service');
    }else{
      await click('#apply-service');await page.waitForSelector('#statusbar.success');
      await snap('08-esito-locale','#service-feedback');
    }
  }
  assert.deepEqual(errors,[]);
  fs.writeFileSync(path.join(output,'capture-manifest.json'),JSON.stringify(manifest,null,2)+'\n');
  console.log('GUIDE_CAPTURE PASS',version,manifest.screenshots.length);
}
(async()=>{
  const browser=await chromium.launch({headless:true,...(process.argv[2]?{executablePath:process.argv[2]}:{})});
  try {await capture(browser);}finally{await browser.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
