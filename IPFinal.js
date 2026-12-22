// IPFinal · Loon Generic. All requests use the selected node. No persistent storage.
(() => {
  "use strict";
  const params = (typeof $environment !== "undefined" && $environment && $environment.params) || {};
  const node = (params.nodeInfo && params.nodeInfo.name) || params.node || params.policyGroup;
  const args = (typeof $argument !== "undefined" && $argument) || {};
  const mask = String(args.maskIP) === "true";
  const cross = String(args.crossCheck) !== "false";
  const title = "IPFinal 节点纯净度";
  const clean = v => typeof v === "string" ? v.replace(/[\u0000-\u001f\u202a-\u202e\u2066-\u2069]/g, " ").trim().slice(0,180) : "";
  const escape = v => String(v == null ? "" : v).replace(/&/g,"&amp;").replace(/</g,"&lt;")
    .replace(/>/g,"&gt;").replace(/"/g,"&quot;").replace(/'/g,"&#39;");
  const unique = a => Array.from(new Set(a.filter(Boolean)));
  const percent = n => Number.isFinite(n) && n >= 0 && n <= 100 ? n : null;
  const asn = v => {
    const m = /^(?:AS)?(\d{1,10})\b/i.exec(String(v || "").trim());
    return m && +m[1] > 0 && +m[1] <= 4294967295 ? "AS" + Number(m[1]) : "";
  };
  const country = v => /^[A-Za-z]{2}$/.test(clean(v)) ? clean(v).toUpperCase() : "";
  const flag = cc => cc ? String.fromCodePoint(...cc.split("").map(c=>c.charCodeAt(0)+127397)) : "";
  const ipv4 = ip => /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) && ip.split(".").every(x=> +x <= 255 && String(+x) === x);

  // Compare addresses by value, including expanded and IPv4-embedded IPv6.
  function key(ip) {
    if (ipv4(ip)) return ip;
    if (!ip.includes(":") || ip.length > 45) return "";
    if (ip.includes(".")) {
      const tail = ip.slice(ip.lastIndexOf(":")+1);
      if (!ipv4(tail)) return "";
      const n = tail.split(".").map(Number);
      ip = ip.slice(0,-tail.length)+(n[0]*256+n[1]).toString(16)+":"+(n[2]*256+n[3]).toString(16);
    }
    const halves = ip.split("::");
    const split = s => s ? s.split(":") : [];
    const a = split(halves[0]), b = split(halves[1]);
    const zeros = 8 - a.length - b.length;
    if (halves.length > 2 || (halves.length === 1 ? zeros !== 0 : zeros < 1)) return "";
    const fields = a.concat(Array(zeros).fill("0"),b);
    return fields.every(x=>/^[a-f\d]{1,4}$/i.test(x)) ? fields.map(x=>parseInt(x,16).toString(16)).join(":") : "";
  }
  function showIP(ip) {
    if (!mask) return ip;
    return ipv4(ip) ? ip.split(".").slice(0,2).join(".")+".*.*" : key(ip).split(":").slice(0,3).join(":")+":…";
  }

  const types = {住宅:"住宅宽带",家宽:"住宅宽带",住宅宽带:"住宅宽带",移动:"移动网络",移动网络:"移动网络",
    机房:"数据中心",数据中心:"数据中心",企业:"企业网络",教育:"教育网络",isp:"住宅宽带",mobile:"移动网络",
    edu:"教育网络",business:"企业网络",hosting:"数据中心",pseudo:"疑似伪家宽"};
  function card(body) {
    if (!/<svg\b/i.test(body)) throw Error();
    const bits = [];
    const re = /<text\b[^>]*>([\s\S]*?)<\/text>/gi;
    let m;
    while ((m = re.exec(body))) {
      bits.push(clean(m[1].replace(/<[^>]+>/g,"").replace(/&amp;/g,"&").replace(/&quot;/g,'"').replace(/&#39;/g,"'")));
    }
    const i = bits.findIndex(s=>!!key(s));
    const j = bits.indexOf("纯净度");
    if (i < 0) throw Error();
    const org = bits.find(s=>/^AS\d+\b/i.test(s)) || "";
    const tags = bits.slice(i+1, j === -1 ? undefined : j);
    const nat = tags.find(s=>/^(原生|广播)( ?IP)?$/.test(s));
    const kind = tags.find(s=>Object.prototype.hasOwnProperty.call(types,s));
    return {ip:bits[i], cc:country(bits[i+1]), place:bits[i+2], as:asn(org), org:org.replace(/^AS\d+\s*/i,""),
      score:j>=0 && /^\d{1,3}$/.test(bits[j+1]) ? percent(+bits[j+1]) : null,
      native:nat ? nat.slice(0,2)+" IP" : "", kind:kind ? types[kind] : ""};
  }
  function ping(body) {
    const [ip,place,no,org] = body.trim().split(/\r?\n/).map(clean);
    return {ip,place,as:asn(no),org};
  }
  function ipx(body) {
    const r = JSON.parse(body), n=r.native||{}, net=r.network||{}, h=r.health||{}, t=r.type||{};
    const loc = r.location||{};
    const hits = [], checked = [];
    for (const cat of r.categories||[]) {
      if (!["anon","abuse","bl","net"].includes(cat.key)) continue;
      for (const c of cat.checks||[]) {
        if (typeof c.hit !== "boolean") continue;
        checked.push(clean(c.label));
        if (c.hit) hits.push(clean(c.label));
      }
    }
    return {ip:r.ip,cc:country(loc.country),place:clean(loc.city),as:asn(r.asn),org:clean(r.org),
      native:n.verdict==="native" ? "原生 IP" : n.verdict==="broadcast" ? "广播 IP" : "",
      reg:country(n.regCountry), use:country(n.useCountry), kind:clean(types[t.verdict]),
      weak:t.weak===true, score:percent(h.score), grade:clean(h.grade), low:!!(h.coverage && h.coverage.low),
      human:percent(net.humanPct), date:clean(net.radarDate), company:clean(net.company),hits,checked};
  }
  function query(body) {
    const r=JSON.parse(body), l=r.location||{}, isp=r.isp||{}, risk=r.risk||{};
    const checks={is_vpn:"VPN",is_tor:"Tor",is_proxy:"代理",is_datacenter:"机房 IP"};
    const known=Object.keys(checks).filter(k=>typeof risk[k]==="boolean");
    return {ip:r.ip,cc:country(l.country_code),place:clean(l.city),as:asn(isp.asn),org:clean(isp.org),
      score:percent(risk.risk_score),
      hits:known.filter(k=>risk[k]).map(k=>checks[k]), checked:known.map(k=>checks[k]),
      kind:risk.is_mobile===true ? "移动网络" : risk.is_datacenter===true ? "数据中心" : ""};
  }
  function who(body) {
    const r=JSON.parse(body), c=r.connection||{};
    if (r.success===false) throw Error();
    return {ip:r.ip,cc:country(r.country_code),place:clean(r.city),as:asn(c.asn),org:clean(c.org),
      isp:clean(c.isp),domain:clean(c.domain)};
  }
  function company(body) {
    const r=JSON.parse(body), a=r.asn||{};
    return {ip:r.ip,as:asn(a.asn || a),company:clean(r.company && r.company.name)||clean(r.company),
      place:clean(r.city)};
  }

  // Only a Search footer explicitly attributed to the IP address counts.
  const googleURL = "https://www.google.com/search?q=Google&hl=zh-CN&pws=0&ie=UTF-8&oe=UTF-8";
  const regionNames = {
    CN:["中国大陆","中国","中國","中國大陸","中华人民共和国","China","Mainland China","China mainland","People’s Republic of China","People's Republic of China"],
    HK:["香港","中国香港","香港特别行政区","中国香港特别行政区","中國香港特別行政區","Hong Kong","Hong Kong SAR China","Hong Kong SAR","Hong Kong, China"],
    MO:["澳门","澳門","中国澳门","澳门特别行政区","中国澳门特别行政区","Macao","Macau","Macao SAR China","Macao SAR","Macao, China"],
    TW:["台湾","台灣","臺灣","中国台湾","Taiwan"],JP:["日本","Japan"],SG:["新加坡","Singapore"],US:["美国","United States","United States of America"],
    KR:["韩国","South Korea","Korea","Republic of Korea"],GB:["英国","United Kingdom"],CA:["加拿大","Canada"],
    AU:["澳大利亚","Australia"],DE:["德国","Germany"],FR:["法国","France"],NL:["荷兰","Netherlands"],
    IN:["印度","India"],MY:["马来西亚","Malaysia"],TH:["泰国","Thailand"],TR:["土耳其","Turkey","Türkiye"]
  };
  const codes = ("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ "+
    "CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR "+
    "GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP "+
    "KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ "+
    "NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ "+
    "TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW").split(" ");
  function regionCode(label) {
    const matches = name => name && name.toLowerCase()===label.toLowerCase();
    const common = Object.keys(regionNames).find(k=>regionNames[k].some(matches));
    if (common) return common;
    if (typeof Intl!=="undefined" && Intl.DisplayNames) {
      for (const locale of ["zh-Hans","en","zh-Hant"]) {
        const names = new Intl.DisplayNames([locale],{type:"region"});
        const code = codes.find(k=>matches(names.of(k)));
        if (code) return code;
      }
    }
    return "";
  }
  function footerText(value) {
    return value.replace(/<[^>]*>/g," ").replace(/&nbsp;|&#160;|&#xa0;/gi," ")
      .replace(/&amp;/g,"&").replace(/&#39;|&apos;/g,"'")
      .replace(/&#(x[0-9a-f]{1,6}|\d{1,7});/gi,(_,n)=>{
        const point=n[0].toLowerCase()==="x"?parseInt(n.slice(1),16):Number(n);
        return point<=0x10ffff?String.fromCodePoint(point):"";
      }).replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g,"").replace(/\s+/g," ").trim();
  }
  function googleRegion(html) {
    const visible=html.replace(/<!--[\s\S]*?-->|<(script|style|template|noscript)\b[^>]*>[\s\S]*?<\/\1\s*>/gi,"");
    const start=visible.search(/<(?:div|footer)\b[^>]*\bid=["'](?:fbar|sfooter)["'][^>]*>|<footer\b/i);
    if (start<0) throw Error();
    const footer=visible.slice(start,start+48000).split(/<\/footer>|<[^>]+\bid=["']fsl["']/i)[0];
    const region=/<(?:span|div)\b[^>]*\bclass=["'][^"']*\b(?:Q8LRLc|uU7dJb)\b[^"']*["'][^>]*>\s*([^<>]{1,100})\s*</i.exec(footer);
    if (!region) throw Error();
    const label=footerText(region[1]), cc=regionCode(label);
    if (!cc) throw Error();
    const controls=/<(a|button)\b[^>]*>([\s\S]{1,6000}?)<\/\1\s*>/gi;
    const locations=[];
    let match;
    while ((match=controls.exec(footer))) {
      const line=footerText(match[2]);
      const located=/^(.{1,100}?)\s*[-–—·]\s*(?:(?:是)?根据您?的?\s*IP\s*地址推断出来的|根據您?的?\s*IP\s*位址推測(?:而來)?|From your (?:internet|IP) address|Based on your IP address)[.。]?$/i.exec(line);
      if (!located) continue;
      const place=clean(located[1]).replace(/^[●•·]\s*/,"");
      if (!place || /[<>�]|\d+\.\d+\.\d+\.\d+|:.*:/.test(place)) continue;
      locations.push(place);
    }
    if (locations.length!==1) throw Error();
    return {cc,region:regionNames[cc]?regionNames[cc][0]:label,place:locations[0]};
  }

  const services = [
    ["IPFinal","https://api.ipfinal.com/ip-card/card.svg?layout=card&theme=clean&w=480&lang=zh&stamp=auto",card],
    ["Ping0","https://ping0.cc/geo",ping],
    ["ipx.al","https://ipx.al/json",ipx],
    ["IPQuery","https://api.ipquery.io/?format=json",query],
    ["ipwho.is","https://ipwho.is/",who],
    ["ipapi.is","https://api.ipapi.is/",company]
  ];
  function request([name,url,parse]) {
    return new Promise(resolve=>{
      const fail = error => resolve({name,error});
      const timeout = parse===card || parse===ipx ? 14500 : 6500;
      const headers={"Cache-Control":"no-cache","User-Agent":"Loon-IPFinal/1.1",
        Accept:parse===googleRegion?"text/html":parse===card?"image/svg+xml":parse===ping?"text/plain":"application/json"};
      try {
        $httpClient.get({url,node,headers,timeout,insecure:false,"auto-cookie":false,"auto-redirect":false},(err,res,body)=>{
          const status = Number(res && (res.status||res.statusCode));
          if (status===429) return fail("已限流");
          if (status && status!==200) return fail("HTTP "+status);
          if (err || !body) return fail("连接失败");
          try {
            if (parse===googleRegion) {
              if (status!==200) return fail("响应异常");
              return resolve({name,...parse(body)});
            }
            const data=parse(body);
            const ip=clean(data.ip), id=key(ip);
            if (!id) throw Error();
            resolve({...data,ip,id,name});
          } catch (_) { fail(parse===googleRegion?"未读到页脚的 IP 定位":"格式异常"); }
        });
      } catch (_) { fail("请求失败"); }
      setTimeout(()=>fail("超时"),timeout+1000);
    });
  }

  const css = `<meta name="viewport" content="width=device-width,initial-scale=1"><style>
  :root{color-scheme:light dark;--bg:#f2f5f9;--panel:white;--fg:#142031;--dim:#58667a;--line:#dfe6ed;--good:#007950;--warn:#ad490b;--link:#205bc3}
  @media(prefers-color-scheme:dark){:root{--bg:#101316;--panel:#191e23;--fg:#f4f6f9;--dim:#acb6c4;--line:#323a42;--good:#4ada9b;--warn:#ffb664;--link:#8ebaff}}
  body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;font-variant-numeric:tabular-nums}
  main{max-width:840px;margin:auto;padding:12px;overflow-wrap:anywhere}
  header,.score,.tags,.between,.row{display:flex;align-items:center;gap:8px}
  header,.tags{flex-wrap:wrap}header{margin:4px 0 12px}header strong{font:700 20px ui-monospace,monospace;min-width:0}
  section{background:var(--panel);border:1px solid var(--line);border-radius:15px;padding:14px;min-width:0}
  .grid{display:grid;gap:10px;margin:10px 0}@media(min-width:680px){.grid{grid-template-columns:1fr 1.15fr}}
  .between{justify-content:space-between}h3{font-size:15px;margin:0 0 8px}
  .chip{display:inline-block;border-radius:6px;background:#7b8da21a;color:var(--fg);padding:3px 8px;font-size:12px;font-weight:650}
  .blue{color:var(--link);background:#4380ff1c}.good{color:var(--good)}.warn{color:var(--warn)}
  .chip.good{background:#15b97b1c}.chip.warn{background:#e78b221c}
  .chip.bad{background:#df3a4018;color:#e44c50}.chip{white-space:nowrap}
  hr{height:0;border:0;border-top:1px solid var(--line);margin:14px 0 10px}
  h3{display:flex;gap:8px;align-items:center}h3:before{content:"";height:14px;width:3px;background:var(--link);border-radius:2px}
  .check{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin:7px 0}
  .sources{margin-top:10px}.sources .chip{margin-right:6px}
  section .check+small{display:block;margin-bottom:4px}
  .score{gap:14px;margin:4px 0 12px}.score b{font-size:54px;letter-spacing:-2px;line-height:1.1}
  .score strong{font-size:18px}.bar,.ratio{height:9px;border-radius:6px;margin:12px 0 5px}
  .bar{position:relative;background:linear-gradient(to right,#e34545 16.66%,#f57927 16.66% 33.33%,#ebbc21 33.33% 50%,#8cbe2e 50% 66.67%,#24bf6c 66.67% 83.33%,#00845a 83.33%)}
  .bar i{position:absolute;top:50%;transform:translate(-50%,-50%);height:12px;width:12px;border-radius:50%;border:2px solid white;box-shadow:0 0 0 2px #182c4155}
  .ratio{margin:6px 0 0;background:#ed5252;overflow:hidden}.ratio i{display:block;height:100%;background:#21b870}
  small,.muted,footer{color:var(--dim);font-size:12px}.ticks{display:flex;justify-content:space-between;color:var(--dim);font:11px ui-monospace,monospace;margin-bottom:14px}
  .row{align-items:baseline;border-top:1px solid var(--line);padding:7px 0}.row:last-child{padding-bottom:0}
  .row>span:first-child{flex:0 0 72px;color:var(--dim);font-size:13px}.row>div{flex:1;min-width:0}
  .sources .row>span:first-child{flex-basis:66px}.sources .row{font-size:13px}
  p{margin:8px 0 0}footer{padding:10px 3px}a{color:var(--link);text-decoration:none;font-weight:600}
  </style>`;
  // Loon for Mac imports rich text. Its dialog doesn't lay out CSS grids or flex boxes.
  const compact = typeof $loon !== "undefined" && !/iPhone|iPad|iPod/i.test(String($loon));
  const richText = `<style>body{font:14px -apple-system,sans-serif}
    p{margin:5px 0}h3{font-size:15px;margin:3px 0 6px}
    .chip{font-weight:bold}.bad{color:#d43f45}
    .rule{font-size:11px;color:#979eaa;margin:7px 0 3px}
    .good{color:#109568}.warn{color:#d2691e}.blue{color:#4182e0}
    .muted,small{color:#808893;font-size:12px}</style>`;
  const page = html => ({title,htmlMessage:(compact?richText:css)+"<main>"+html+"</main>"});
  const row = (k,v) => compact ? `<p><b>${escape(k)}</b>　${v}</p>` :
    `<div class="row"><span>${escape(k)}</span><div>${v}</div></div>`;
  const field = (k,v) => row(k,escape(v||"—"));
  const chip = (s,c="") => s ? (compact ? '<b class="'+c+'">〔'+escape(s)+'〕</b>' :
    '<span class="chip '+c+'">'+escape(s)+'</span>') : "";
  const rule = compact ? '<p class="rule">──────────────────────</p>' : "<hr>";
  const heading = name => "<h3>"+escape(name)+"</h3>";
  const note = (s,c="muted") => `<p class="${c}">${escape(s)}</p>`;
  function meter(score) {
    if (score == null) return '<p class="warn">未获取到 IPFinal 评分</p>';
    const starts = [0,30,50,70,80,90,100], labels = ["高风险","中风险","低风险","正常","纯净","极度纯净"];
    const idx = starts.slice(1,-1).filter(n=>score>=n).length;
    if (compact) {
      const colors = ["#dd4444","#ea7526","#c58912","#7ca32d","#12ad68","#109568"];
      return `<p style="color:${colors[idx]};font-size:20px"><b>${score}</b> 分 · ${labels[idx]}</p>`+
        colors.map((c,i)=>`<span style="color:${c}">${i===idx?"━●━":"━━━"}</span>`).join("");
    }
    const pos = (idx+(score-starts[idx])/(starts[idx+1]-starts[idx]))*100/6;
    const color = ["#dd4444","#ea7526","var(--warn)","var(--good)","var(--good)","var(--good)"][idx];
    return `<div class="score" style="color:${color}"><b>${score}</b><div><strong>${labels[idx]}</strong>
      <br><small>IPFinal · 满分 100</small></div></div>
      <div class="bar"><i style="left:${pos}%;background:${color}"></i></div>
      <div class="ticks">${starts.map(n=>"<span>"+n+"</span>").join("")}</div>`;
  }
  function googleBlock(g,cc,ambiguous) {
    if (!g) return "";
    let verdict="无法判断",tone="warn",detail="";
    if (!g.cc) detail=g.error || "未读到页脚的 IP 定位";
    else if (ambiguous || !cc) detail="出口或地区未确定";
    else if (g.cc==="CN" && cc==="CN") {
      verdict="大陆出口";tone="blue";
    } else if (g.cc==="CN") {
      verdict="疑似送中";tone="bad";
    } else {
      verdict="未见送中";tone="good";
      if (cc!==g.cc) detail="与出口地区 "+cc+" 不同";
    }
    const address=g.cc ? unique([g.region,g.place]).join(" · ") : "";
    const link='<a href="'+escape(googleURL)+'">手动核对 ↗</a>';
    const top=chip(verdict,tone)+(address?"　<b>"+escape(address)+"</b>":"");
    const desc=[detail,g.cc?"来源为 Google 搜索页脚的 IP 定位":""].filter(Boolean).join(" · ");
    return rule+heading("Google 搜索 · 送中检测")+
      '<p class="check">'+top+"</p><small>"+escape(desc)+"　"+link+"</small>";
  }
  function render(all,google) {
    const ok = all.filter(r=>r.id);
    if (!ok.length) return page("<section><h3>没有获得出口 IP</h3>请检查节点连接，稍后再试。"+
      all.map(r=>field(r.name,r.error)).join("")+googleBlock(google,"",true)+"</section>");
    // Anchor to IPFinal. If unavailable, keep the largest group and leave its purity blank.
    const groups = new Map();
    for (const r of ok) {
      if (!groups.has(r.id)) groups.set(r.id,[]);
      groups.get(r.id).push(r);
    }
    const same = all[0].id ? groups.get(all[0].id) : Array.from(groups.values()).sort((a,b)=>b.length-a.length)[0];
    const main = same[0], ip = main.ip;
    const [f,p={},x={},q={},w={},a={}] = all.map(r=>r.id===main.id ? r : {});
    const values = k => unique(same.map(r=>r[k]));
    const cc = values("cc")[0], no = values("as")[0];
    const compatible = r => !r.as || !no || r.as===no;
    const network = same.filter(compatible);
    const one = k => (network.find(r=>r[k])||{})[k];
    const mismatch = groups.size>1;
    const issues = [];
    for (const [k,label] of [["cc","地区"],["as","ASN"],["native","原生性"],["kind","网络类型"]]) {
      if (values(k).length>1) issues.push((label==="ASN"?"ASN ":label)+"有分歧");
    }
    const headline = cross ? same.length+"/"+all.length+" 站同出口" : "单站检测";
    const stable = same.length>1 && !issues.length && !mismatch;
    const tags = [f.native||x.native, f.kind||one("kind")];
    const place = f.place || p.place || w.place || q.place || x.place || a.place;
    const ratio = x.human;
    const risk = unique([...(q.hits||[]),...(x.hits||[])]);
    const checked = unique([...(q.checked||[]),...(x.checked||[])]);
    const riskText = risk.length ? "检测到 "+risk.join("、") : checked.length ? checked.length+" 项已查标记均未命中" : "暂无风险标记数据";
    const riskSource = [q.checked && q.checked.length?"IPQuery":"",x.checked && x.checked.length?"ipx.al":""].filter(Boolean).join(" / ");
    const result = [];
    if (!mask) result.push('<small>'+escape(clean(node))+'</small>');
    const family=ip.includes(":")?"IPv6":"IPv4";
    const labels=tags.map(t=>chip(t,/原生|住宅|移动/.test(t)?"good":/广播|伪/.test(t)?"warn":"")).join(" ");
    const address=chip(family,"blue")+" <strong>"+escape(showIP(ip))+"</strong>";
    result.push(compact ? "<p>"+address+"</p><p>"+labels+"</p>" : "<header>"+address+" "+labels+"</header>");
    if (mismatch) result.push(note("检测到 "+groups.size+" 个出口。仅合并与 "+main.name+" 同 IP 的结果，其余已单列。","warn"));
    result.push(compact ? rule+"<div><section>" : '<div class="grid"><section>');
    const summary=chip(headline,stable?"good":cross?"warn":"blue");
    result.push(compact ? "<h3>IPFinal 纯净度　"+summary+"</h3>" :
      '<div class="between">'+heading("IPFinal 纯净度")+summary+"</div>",meter(f.score));
    result.push(googleBlock(google,cc,mismatch || values("cc").length>1));
    if (issues.length) result.push(note(issues.join(" · ")+"，见下方来源。","warn"));
    if (cross) {
      result.push(rule,heading("风险核对"));
      result.push(note(riskText,risk.length?"bad":checked.length?"good":"muted"));
      if (riskSource && !compact) result.push("<small>"+escape(riskSource)+"</small>");
      if (x.score!=null) result.push(field("健康分",x.score+"/100 · ipx.al "+x.grade+(x.low?"（数据不足）":x.weak?"（类型证据不足）":"")));
      if (q.score!=null) result.push(field("风险分",q.score+"/100 · IPQuery，越低越好"));
    }
    result.push("</section>",compact?rule:"","<section>",heading("网络归属"),
      field("位置",[flag(cc),place||cc].filter(Boolean).join(" ")),
      field("ASN",[no,one("domain")].filter(Boolean).join(" · ")),
      field("ASN 归属",one("org")));
    if (cross) {
      if (x.reg && x.use) result.push(field("注册 / 使用",x.reg+" / "+x.use+" · ipx.al"));
      const company=one("company"), isp=one("isp");
      if (company) result.push(field("企业归属",company));
      if (isp && isp!==company && isp!==one("org")) result.push(field("运营商",isp));
      if (ratio!=null && compatible(x) && x.as) {
        const machine=+(100-ratio).toFixed(1);
        const caption=`<small>${escape(x.as)} · Radar via ipx.al ${escape(x.date)}</small>`;
        result.push(row("人机比例",compact ?
          `<b class="good">人类 ${ratio}%</b>　机器 ${machine}%<br>${caption}` :
          `<div class="between"><strong>人类 ${ratio}%</strong><span>机器 ${machine}%</span></div>
          <div class="ratio"><i style="width:${ratio}%"></i></div>${caption}`));
      } else result.push(field("人机比例","暂无匹配的 ASN 数据"));
    }
    result.push("</section></div>");
    if (cross || !all[0].id) {
      result.push(compact?rule:"",'<section class="sources">',heading("来源核对"));
      for (const r of all) {
        if (r.error) {result.push(row(r.name,chip(r.error,"warn")));continue;}
        const other = r.id!==main.id;
        const details = [other ? "独立出口 "+showIP(r.ip) : "",r.cc,r.place,r.as,r.native,r.kind];
        if (r.name==="ipx.al" && r.weak && !r.kind) details.push("类型证据不足");
        if (r.hits && r.hits.length) details.push(r.hits.join("、"));
        result.push(row(r.name,chip(other?"异址":"同址",other?"warn":"good")+" "+escape(details.filter(Boolean).join(" · "))));
      }
      result.push("</section>");
    }
    result.push(compact?rule:"","<footer>");
    if (!mask) result.push('<a href="https://ipfinal.com/ip?q='+encodeURIComponent(ip)+'">在 IPFinal 查看完整报告 ↗</a>');
    if (cross) result.push(note("各站单独评分。人机比例按 ASN 统计，Google 不计入同出口站点数。"));
    result.push("</footer>");
    return page(result.join(""));
  }
  if (typeof node !== "string" || !node.trim()) {
    $done(page("<section>请从 Loon 的节点或策略菜单运行本脚本。</section>"));
    return;
  }
  const pending = (cross ? services : services.slice(0,1)).map(request);
  // Only retry transport failures. Never retry rate limits or HTTP errors.
  if (cross) {
    const started = Date.now();
    pending[1] = Promise.all([pending[0],pending[1]]).then(([primary,first])=>{
      if (!primary.id || !["连接失败","超时"].includes(first.error) || Date.now()-started>10000) return first;
      const family = ipv4(primary.ip) ? "ipv4" : "ipv6";
      return request(["Ping0","https://"+family+".ping0.cc/geo",ping]);
    });
  }
  const google = cross ? request(["Google",googleURL,googleRegion]) : null;
  Promise.all([Promise.all(pending),google])
    .then(([all,g])=>render(all,g)).catch(()=>page("<section>生成报告失败，请检查插件版本。</section>"))
    .then(report=>$done(report));
})();
