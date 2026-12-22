import vm from 'node:vm';
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { test } from 'node:test';
const code=readFileSync(new URL('../IPFinal.js',import.meta.url),'utf8');
const ip="192.0.2.8";
const card=(score=96,addr=ip)=>'<svg>'+[addr,'HK','香港 · Hong Kong','<tspan>AS64510</tspan> Example ISP','住宅','原生','纯净度',score].map(x=>'<text>'+x+'</text>').join("")+'</svg>';
const footer=(country="香港",place="Lion Rock",source="是根据您的 IP 地址推断出来的")=>
 '<div id="sfooter"><div id="fbar"><div class="b0KoTc B4GxFc"><span class="Q8LRLc">'+country+
 '</span><div id="CE62Bb"><a role="button"><div><span class="AhYzQb">'+place+
 '</span></div><div><span>&nbsp;-&nbsp;</span><span class="KwU3F"><span>'+source+
 '</span></span></div></a><button>更新位置信息</button></div></div><div id="fsl">帮助</div></div></div>';
const fixtures={
  "www.google.com":footer(),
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
  for(const call of calls) {
    assert.equal(call.node,params.nodeInfo?.name||params.node||params.policyGroup);
    assert.equal(call.insecure,false);
    assert.ok(call.url.startsWith('https://') && !call.url.includes(encodeURIComponent(call.node)));
  }
  return {html:responses[0].htmlMessage,count:calls.length,calls};
}
test('six services, raw scores, ASN split and HTML escaping',async()=>{
 const {html,count}=await run();
 assert.equal(count,7);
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
test('Mac uses inline labels and a rich-text scale',async()=>{
 const {html}=await run({}, {}, context, {$loon:"Mac 0.6.0(1030)"});
 assert.match(html,/━●━/);assert.match(html,/<b>ASN<\/b>　AS64510/);
 assert.doesNotMatch(html,/class="ticks"|display:flex/);
});
test('Ping0 retries transport failures once using matching family, never HTTP 429',async()=>{
 for (const addr of [ip,'2001:db8::1']) {
   const alt=addr===ip?'ipv4':'ipv6';
   const r=await run({'api.ipfinal.com':card(96,addr),'ping0.cc':'timeout',[alt+'.ping0.cc']:addr+'\nBackup OK\nAS64510\nTest'});
   assert.equal(r.count,8);assert.match(r.html,/Backup OK/);
 }
 assert.equal((await run({'ping0.cc':429})).count,7);
});
test('Google Search reads only an IP-attributed footer, independently of six exit checks',async()=>{
 const {html,calls}=await run();
 const search=calls.filter(o=>new URL(o.url).hostname==='www.google.com');
 assert.equal(search.length,1);
 const url=new URL(search[0].url);
 assert.equal(url.pathname,'/search');
 assert.equal(url.searchParams.get('q'),'Google');
 assert.equal(url.searchParams.get('pws'),'0');
 assert.equal(url.searchParams.has('gl'),false);
 assert.equal(search[0]['auto-cookie'],false);assert.equal(search[0]['auto-redirect'],false);
 assert.match(html,/香港 · Lion Rock/);assert.match(html,/未见送中/);
 assert.match(html,/手动核对/);assert.match(html,/6\/6 站同出口/);
 assert.doesNotMatch(html,/邮编|纬度|经度|坐标|12\.3456|98\.7654|98765|policies\.google/);
 assert.match(html,/<hr>/);
});
test('CN vs HK, Macau, Taiwan, non-mainland region mismatch and English variants',async()=>{
 for (const [region,city,status] of [['中国','上海','疑似送中'],['中国香港','九龙','未见送中'],['中国澳门','氹仔','未见送中'],['台湾','台北','未见送中'],['日本','Tokyo','未见送中']]) {
   const {html}=await run({'www.google.com':footer(region,city)});
   assert.ok(html.includes(status)&&html.includes(city),region);
 }
 const {html}=await run({'www.google.com':footer('China','Beijing','From your internet address')});
 assert.match(html,/疑似送中/);assert.match(html,/中国大陆 · Beijing/);
 const cn=await run({'www.google.com':footer('中国','上海'),'api.ipfinal.com':card().replace('>HK<','>CN<'),'ipx.al':500,'api.ipquery.io':500,'ipwho.is':500});
 assert.match(cn.html,/大陆出口/);assert.doesNotMatch(cn.html,/疑似送中/);
});
test('absent, blocked, misleading or device-based results stay undecided',async()=>{
 for (const raw of [302,403,429,'timeout','<title>Google Search</title><script>redirect()</script>',
    '<html lang="zh-CN">香港 中国 Lion Rock</html>',footer('香港','Lion Rock','根据您的设备位置'),
    footer('中国','北京','根据过去的活动'),footer('unknown'),footer().replaceAll('id="fbar"','').replaceAll('id="sfooter"',''),
    '<script>'+footer('中国','北京')+'</script>',footer('香港','&#60;img&#62;'),'<footer>From your IP address</footer>']) {
   const {html}=await run({'www.google.com':raw});
   assert.ok(html.includes('无法判断')&&html.includes('手动核对')&&html.includes('极度纯净'));
   assert.doesNotMatch(html,/未见送中|疑似送中|大陆出口/);
 }
});
test('ambiguous exits show the footer but no verdict, share link contains no IP',async()=>{
 const {html}=await run({'www.google.com':footer('中国','上海'),'ping0.cc':'198.51.100.9\nShanghai\nAS64560\nExample'},{maskIP:true});
 assert.match(html,/中国大陆 · 上海/);assert.match(html,/无法判断/);
 assert.doesNotMatch(html,/疑似送中|198\.51\.100|192\.0\.2/);
 assert.match(html,/href="https:\/\/www.google.com\/search\?q=Google&amp;hl=zh-CN/);
});
test('Mac tags and dividers survive rich text layout',async()=>{
 const {html}=await run({}, {}, context, {$loon:"Mac 0.6.0(1030)"});
 assert.match(html,/〔原生 IP〕/);assert.match(html,/〔未见送中〕/);
 assert.ok((html.match(/─────/g)||[]).length>=4);
 assert.doesNotMatch(html,/邮编|纬度|经度|坐标/);
});
