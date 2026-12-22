import vm from 'node:vm';
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
const code=readFileSync(new URL('../IPFinal.js',import.meta.url),'utf8');
const ip="192.0.2.8";
const card=(score=96,addr=ip)=>'<svg>'+[addr,'HK','香港 · Hong Kong','<tspan>AS64510</tspan> Example ISP','住宅','原生','纯净度',score].map(x=>'<text>'+x+'</text>').join("")+'</svg>';
const fixtures={
  "api.ipfinal.com":card(),
  "ping0.cc":ip+'\n中国 香港 香港\nAS64510\nExample Network',
  "ipx.al":{ip,asn:64510,location:{country:"HK",city:"Hong Kong"},health:{score:70,grade:"良好"},native:{regCountry:"HK",useCountry:"HK",verdict:"native"},type:{weak:true},network:{humanPct:71.4,radarDate:"2026-10-30"}},
  "api.ipquery.io":{ip,isp:{asn:'AS64510'},location:{country_code:"HK",city:"Hong Kong"},risk:{is_tor:false,is_vpn:false,is_proxy:false,is_datacenter:false,risk_score:0}},
  "ipwho.is":{ip,country_code:"HK",city:"Hong Kong",latitude:12.3456,longitude:98.7654,postal:"98765",connection:{asn:64510,isp:"Example Broadband",domain:"example.net"}},
  "api.ipapi.is":{ip,company:"Example Broadband Limited",asn:"AS64510 Test",city:"Hong Kong"}
};
const context = {nodeInfo:{name:'香港 01 <test>'},node:"old"};
async function run(overrides={},args={},params=context,runtime={}) {
  const calls=[],responses=[],timers=[];
  const data={...fixtures,...overrides};
  vm.runInNewContext(code,{...runtime,$argument:args,$environment:{params},$done:r=>responses.push(r),
    setTimeout:f=>timers.push(f),$httpClient:{get(opts,cb){
      calls.push(opts);
      const raw=data[new URL(opts.url).hostname];
      if (raw==="timeout") return;
      const status=typeof raw==="number" ? raw : 200;
      cb(null,{status},typeof raw==="string"?raw:JSON.stringify(raw));
    }}});
  await new Promise(setImmediate);
  timers.forEach(f=>f());
  await new Promise(setImmediate);
  assert.equal(responses.length,1);
  assert.doesNotMatch(responses[0].htmlMessage,/生成报告失败|undefined|NaN/);
  assert.doesNotMatch(responses[0].htmlMessage,/Google|送中|手动核对|邮编|纬度|经度|坐标|12\.3456|98\.7654|98765/);
  for(const call of calls) {
    assert.equal(call.node,params.nodeInfo?.name||params.node||params.policyGroup);
    assert.equal(call.insecure,false);
    assert.ok(call.url.startsWith('https://') && !call.url.includes(encodeURIComponent(call.node)));
  }
  return {html:responses[0].htmlMessage,count:calls.length,calls};
}
test('six services, raw scores, ASN split and HTML escaping',async()=>{
 const {html,count}=await run();
 assert.equal(count,6);
 for(const s of ["6/6 站同出口","极度纯净","71.4%","28.6%","0/100","原生 IP","住宅宽带","&lt;test&gt;","AS64510","example.net","Example Broadband Limited","IPFinal 查看完整报告"]) assert.ok(html.includes(s),s);
 if (process.env.PREVIEW) writeFileSync(process.env.PREVIEW,'<!doctype html><html lang="zh-CN"><meta charset="UTF-8"><title>IPFinal · 示例报告</title><body>'+html.replace('<main>','<main><h3>示例报告 · 模拟数据</h3>').replace(/<a href="https:\/\/ipfinal\.com.*?<\/a>/,'').replace('&lt;test&gt;','')+'</body></html>');
});
test('no context stops before networking',async()=>assert.equal((await run({}, {}, {})).count,0));
test('all thresholds and single-source switch',async()=>{
 for (const [n,l] of [[0,"高风险"],[30,"中风险"],[50,"低风险"],[70,"正常"],[80,"纯净"],[90,"极度纯净"],[100,"极度纯净"]]) {
   const r=await run({"api.ipfinal.com":card(n)},{crossCheck:false},{node:"old"});
   assert.equal(r.count,1);assert.doesNotMatch(r.html,/Google|手动核对/);assert.ok(r.html.includes(l));assert.ok(r.html.includes('<b>'+n+'</b>'));
 }
});
test('different IP excluded, other IP also masked',async()=>{
 const {html}=await run({"ipx.al":{...fixtures["ipx.al"],ip:"198.51.100.1"}},{maskIP:true});
 for(const s of [ip,"198.51.100.1","71.4%","test","ipfinal.com/ip?q="]) assert.ok(!html.includes(s),s);
 assert.ok(html.includes("独立出口 198.51.*.*"));
});
test('IPv6 canonicalization, group entry and partial timeouts',async()=>{
 const {html}=await run({"api.ipfinal.com":card(81,"2001:db8::1"),"ping0.cc":"2001:0DB8:0:0:0:0:0:1\nCity\nAS64510\nExample","ipx.al":"timeout"},{},{policyGroup:'Group'});
 assert.match(html,/2\/6 站同出口/);assert.match(html,/超时/);assert.match(html,/IPv6/);
});
test('errors and fallback never fabricate a score',async()=>{
 const {html}=await run({"api.ipfinal.com":403,"ping0.cc":429,"ipx.al":"<html>"});
 for(const s of ["未获取到 IPFinal 评分","HTTP 403","已限流","格式异常"]) assert.ok(html.includes(s));
 assert.match((await run({"api.ipfinal.com":card(101)},{crossCheck:false})).html,/未获取到/);
 assert.match((await run({"api.ipfinal.com":500},{crossCheck:false})).html,/没有获得出口/);
});
test('conflicting ASN and geography, hit and HTML escaping',async()=>{
 const {html}=await run({"ipx.al":{...fixtures['ipx.al'],asn:64511,location:{country:"US",city:"<script>"}},
 "api.ipquery.io":{ip,risk:{is_vpn:true}}});
 assert.match(html,/ASN 有分歧/);assert.match(html,/地区有分歧/);assert.match(html,/检测到 VPN/);
 assert.doesNotMatch(html,/<script>|71.4%/);
});
test('missing data never counted as clear',async()=>{
 const r=await run({"ipx.al":{ip},"api.ipquery.io":{ip}});
 assert.match(r.html,/暂无风险标记数据/);
});
test('Mac preserves inline fields and score labels',async()=>{
 const {html}=await run({}, {}, context, {$loon:"Mac 0.6.0(1030)"});
 assert.match(html,/原生 IP · 住宅宽带/);assert.match(html,/分 · 极度纯净/);assert.match(html,/<b class="key">ASN<\/b>：AS64510/);
 assert.match(html,/IPFinal 完整报告 <a [^>]+>↗<\/a>/);
 assert.match(html,/text-align:center/);
 assert.match(html,/<main><p align="center" class="node">香港 01 &lt;test&gt;<\/p>/);
 assert.doesNotMatch(html,/class="ticks"|display:flex/);
});
test('Ping0 retries transport failures once using matching family, never HTTP 429',async()=>{
 for (const addr of [ip,'2001:db8::1']) {
   const alt=addr===ip?'ipv4':'ipv6';
   const r=await run({'api.ipfinal.com':card(96,addr),'ping0.cc':'timeout',[alt+'.ping0.cc']:addr+'\nBackup OK\nAS64510\nTest'});
   assert.equal(r.count,7);assert.match(r.html,/Backup OK/);
 }
 assert.equal((await run({'ping0.cc':429})).count,6);
});

test('only six exit services are contacted by default',async()=>{
 const {calls}=await run();
 assert.deepEqual(calls.map(c=>new URL(c.url).hostname).sort(),Object.keys(fixtures).sort());
});
test('centered headings preserve the original field order on Mac and iOS',async()=>{
 for (const runtime of [{},{$loon:"Mac 0.6.0(1030)"},{$loon:"iPhone 18.0"}]) {
   const {html}=await run({}, {}, context, runtime);
   assert.doesNotMatch(html,/[─━]|<hr\b|<u\b|border-(top|bottom):|text-decoration:\s*underline/);
   assert.match(html,/text-decoration:none/);
   const body=html.split("<main>")[1];
   let last=-1;
   for (const name of ["香港 01","IPv4","住宅宽带","— IPFinal 纯净度 —","6/6 站同出口","极度纯净","— 风险核对 —","健康","风险 0/100","— 网络归属 —","位置","AS64510","Example ISP","注册 / 使用","企业归属","人类 71.4%","— 来源核对 —","Ping0","完整报告"]) {
     const at=body.indexOf(name);
     assert.ok(at>last,name);
     last=at;
   }
   assert.match(body,/<h3 align="center">— IPFinal 纯净度 —<\/h3><p [^>]*>6\/6 站同出口<\/p>/);
   assert.doesNotMatch(body,/IPPure|IP2Location|Scamalytics|DB-IP|ipregistry/);
 }
});
test('all services offline still produce a report without further lookups',async()=>{
 const {html,count}=await run(Object.fromEntries(Object.keys(fixtures).map(k=>[k,503])));
 assert.equal(count,6);
 assert.match(html,/没有获得出口 IP/);
});

test('Mac single-source mode and masked report preserve layout and privacy',async()=>{
 const mac={$loon:"Mac 0.6.0(1030)"};
 const {html,count}=await run({}, {crossCheck:false,maskIP:true}, context,mac);
 assert.equal(count,1);
 assert.match(html,/单站检测/);
 assert.doesNotMatch(html,/香港 01|<a |192\.0\.2\.8|来源核对|风险核对/);
 const masked=await run({"ipwho.is":503,"ipx.al":{...fixtures["ipx.al"],ip:"198.51.100.11"}},{maskIP:true},context,mac);
 assert.match(masked.html,/独立出口 198.51.\*\.\*/);
 assert.match(masked.html,/HTTP 503/);
 assert.doesNotMatch(masked.html,/198\.51\.100|香港 01|<a |71\.4%/);
});
