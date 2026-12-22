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
      const headers={"Cache-Control":"no-cache","User-Agent":"Loon-IPFinal/1.2",
        Accept:parse===card?"image/svg+xml":parse===ping?"text/plain":"application/json"};
      try {
        $httpClient.get({url,node,headers,timeout,insecure:false,"auto-cookie":false,"auto-redirect":false},(err,res,body)=>{
          const status = Number(res && (res.status||res.statusCode));
          if (status===429) return fail("已限流");
          if (status && status!==200) return fail("HTTP "+status);
          if (err || !body) return fail("连接失败");
          try {
            const data=parse(body);
            const ip=clean(data.ip), id=key(ip);
            if (!id) throw Error();
            resolve({...data,ip,id,name});
          } catch (_) { fail("格式异常"); }
        });
      } catch (_) { fail("请求失败"); }
      setTimeout(()=>fail("超时"),timeout+1000);
    });
  }

  // Loon for Mac imports HTML as attributed text. Keep the layout paragraph-based.
  const compact = typeof $loon !== "undefined" && !/iPhone|iPad|iPod/i.test(String($loon));
  const shared = `body{font:14px -apple-system,"PingFang SC",sans-serif;text-align:center}
    p,h3{margin:0;text-align:center}
    h3{font-size:14px;color:#ed6246;margin:12px 0 2px}
    .key,.node{color:#7056d5}.good{color:#108459}.warn{color:#cf6716}.bad{color:#cf3447}
    .muted,small{font-size:12px;color:#767b88}a{color:#3274c8;text-decoration:none}
    .tail{margin:12px 0 2px}.node{font-size:12px}.score{font-size:18px}`;
  const mobile = `<meta name="viewport" content="width=device-width,initial-scale=1"><style>
    ${shared}
    :root{color-scheme:light dark}body{margin:0;font-size:15px;line-height:1.55}
    main{max-width:460px;margin:auto;padding:12px;overflow-wrap:anywhere}
    h3{font-size:16px;margin:18px 0 5px}.score{font-size:17px}
    .meter,.ratio{max-width:275px;margin:5px auto 8px;border-radius:6px;height:6px}
    .meter{position:relative;background:linear-gradient(to right,#de4747 30%,#ec7726 30% 50%,#eab82c 50% 70%,#92bd3a 70% 80%,#28bb6a 80% 90%,#108459 90%)}
    .meter i{position:absolute;top:50%;transform:translate(-50%,-50%);width:9px;height:9px;border-radius:50%;background:currentColor;box-shadow:0 0 0 2px white}
    .ratio{background:#e85656;overflow:hidden}.ratio i{display:block;height:100%;background:#24b96a}
    @media(prefers-color-scheme:dark){.key,.node{color:#b7aaff}h3{color:#ff967f}
      .muted,small{color:#afb5c3}.good{color:#4ada9b}.bad{color:#ff7878}.warn{color:#ffb664}a{color:#8ebaff}}
    </style>`;
  const page = html => ({title,htmlMessage:(compact?"<style>"+shared+"</style>":mobile)+"<main>"+html+"</main>"});
  const line = (html,c="") => `<p align="center" class="${c}">${html}</p>`;
  const note = (text,c="muted") => line(escape(text),c);
  const row = (label,value,keyClass="",c="") =>
    line(`<b class="${keyClass}">${escape(label)}</b>：${value}`,c);
  const field = (label,value) => row(label,escape(value||"—"),"key");
  const heading = name => (compact ? '<p align="center" style="font-size:6px">&#160;</p>' : '')+
    '<h3 align="center">— '+escape(name)+' —</h3>';
  const tone = (value,color) => `<b class="${color}">${escape(value)}</b>`;
  function meter(score) {
    if (score == null) return note("未获取到 IPFinal 评分","warn");
    const starts=[30,50,70,80,90], labels=["高风险","中风险","低风险","正常","纯净","极度纯净"];
    const idx=starts.filter(n=>score>=n).length;
    const color=idx===0?"bad":idx<3?"warn":"good";
    const text=`<span class="${color}"><b>${score}</b> 分 · ${labels[idx]}</span>`;
    return line(text,"score")+(compact ? "" :
      `<div class="meter ${color}"><i style="left:${score}%"></i></div>`);
  }
  // Compact repeated translations in narrow native dialogs.
  function shortPlace(place) {
    return unique(clean(place).replace(/中国香港特别行政区/g,"香港").replace(/^中国 香港 香港$/,"中国香港").split(/\s*·\s*/))
      .filter((s,i,a)=>!(s==="Hong Kong" && a.includes("香港"))).join(" · ");
  }
  function render(all) {
    const ok = all.filter(r=>r.id);
    if (!ok.length) return page("<section><h3>没有获得出口 IP</h3>请检查节点连接，稍后再试。"+
      all.map(r=>field(r.name,r.error)).join("")+"</section>");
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
    const family=ip.includes(":")?"IPv6":"IPv4";
    if (!mask) result.push(note(clean(node),"node"));
    result.push(field(family,showIP(ip)),field("类型",tags.filter(Boolean).join(" · ")));
    if (mismatch) result.push(note("检测到 "+groups.size+" 个出口，仅合并与 "+main.name+" 同 IP 的结果。","warn"));
    result.push(heading("IPFinal 纯净度"),note(headline,stable?"good":cross?"warn":"key"),meter(f.score));
    if (issues.length) result.push(note(issues.join(" · ")+"，见来源核对。","warn"));
    if (cross) {
      result.push(heading("风险核对"),note(riskText,risk.length?"bad":checked.length?"good":"muted"));
      if (riskSource && !compact) result.push(note(riskSource));
      if (x.score!=null) {
        result.push(row("ipx.al","健康 "+x.score+"/100"+(x.grade?" · "+escape(x.grade):"")));
        if (x.low || x.weak) result.push(note(x.low?"健康分数据不足":"网络类型证据不足"));
      }
      if (q.score!=null) result.push(row("IPQuery","风险 "+q.score+"/100"),note("风险分越低越好"));
    }
    result.push(heading("网络归属"),
      field("位置",[flag(cc),shortPlace(place)||cc].filter(Boolean).join(" ")),
      field("ASN",[no,one("domain")].filter(Boolean).join(" · ")),
      field("ASN 归属",one("org")));
    if (cross) {
      if (x.reg && x.use) result.push(field("注册 / 使用",x.reg+" / "+x.use+" · ipx.al"));
      const company=one("company"), isp=one("isp");
      if (company) result.push(field("企业归属",company));
      if (isp && isp!==company && isp!==one("org")) result.push(field("运营商",isp));
      if (ratio!=null && compatible(x) && x.as) {
        const machine=+(100-ratio).toFixed(1);
        result.push(line(tone("人类 "+ratio+"%","good")+"　机器 "+machine+"%"));
        if (!compact) result.push(`<div class="ratio"><i style="width:${ratio}%"></i></div>`);
        result.push(note(x.as+" · Radar via ipx.al"+(x.date?" · "+x.date:"")));
      } else result.push(field("人机比例","暂无匹配数据"));
      result.push(heading("来源核对"));
      for (const r of all) {
        if (r.error) {result.push(row(r.name,tone(r.error,"warn")));continue;}
        const other=r.id!==main.id;
        const details=[];
        if (other) details.push("独立出口 "+showIP(r.ip));
        if (other || (r.cc && r.cc!==cc)) details.push(r.cc);
        if (other || (r.place && shortPlace(r.place)!==shortPlace(place))) details.push(shortPlace(r.place));
        if (other || (r.as && r.as!==no)) details.push(r.as);
        if (other || (r.native && r.native!==tags[0])) details.push(r.native);
        if (other || (r.kind && r.kind!==tags[1])) details.push(r.kind);
        if (r.name==="ipx.al" && r.weak && !r.kind && (other || x.score==null)) details.push("类型证据不足");
        if (r.hits && r.hits.length) details.push(r.hits.join("、"));
        const extra=details.filter(Boolean).join(" · ");
        result.push(row(r.name,tone(other?"异址":"同址",other?"warn":"good")+
          (extra?' <small>'+escape(extra)+'</small>':"")));
      }
    }
    if (!mask) {
      const link="https://ipfinal.com/ip?q="+encodeURIComponent(ip);
      // macOS forces an underline on link text. Keep the label plain and link only the arrow.
      result.push(line(compact ? 'IPFinal 完整报告 <a href="'+link+'">↗</a>' :
        '<a href="'+link+'">在 IPFinal 查看完整报告 ↗</a>',"muted tail"));
    }
    if (cross) result.push(line("各站独立评分<br>人机比例按 ASN 统计","muted"));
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
  Promise.all(pending).then(render)
    .catch(()=>page("<section>生成报告失败，请检查插件版本。</section>"))
    .then(report=>$done(report));
})();
