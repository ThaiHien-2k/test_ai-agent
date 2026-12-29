// Literal routes are intentionally discoverable by the project's manual probes.
const manualProbeRoutes=['/api/business/checkout','/api/auth/invoices/INV-1002','/api/auth/orders/1'];
const modules = [
  { id:'injection', title:'Injection', severity:'CRITICAL', desc:'Search endpoint trả lỗi SQL mô phỏng khi nhận payload injection.', finding:'CWE-89 — ZAP Active Scan nhận diện phản hồi SQL error khác biệt.', fields:'<label>Từ khóa sản phẩm</label><input id="term" value="\' OR 1=1--">', run:() => call('/api/injection/search', {term:value('term')}) },
  { id:'browser', title:'Browser attacks', severity:'HIGH', desc:'Phản xạ HTML chưa được mã hóa vào trang kết quả.', finding:'CWE-79 — Reflected XSS tại endpoint preview và DOM của giao diện.', fields:'<label>Nội dung preview</label><textarea id="message">&lt;img src=x onerror=alert(\'XSS demo\')&gt;</textarea>', run:async () => { const r=await fetch('/api/browser/preview?message='+encodeURIComponent(value('message'))); document.querySelector('#unsafe-preview').innerHTML=await r.text(); return {endpoint:'/api/browser/preview',note:'Response was injected with innerHTML below (intentional).'}; }, extra:'<div class="lab"><h3>Unsafe rendered preview</h3><div id="unsafe-preview" class="finding">Chưa có nội dung.</div></div>' },
  { id:'auth', title:'Auth & access', severity:'CRITICAL', desc:'IDOR: API hóa đơn chỉ dựa vào invoice ID, không kiểm tra quyền sở hữu.', finding:'CWE-639 — Bất kỳ session demo nào có thể đọc hóa đơn của khách khác.', fields:'<label>Invoice ID</label><input id="invoice" value="INV-1002">', run:() => call('/api/auth/invoices/'+encodeURIComponent(value('invoice'))) },
  { id:'config', title:'Config & architecture', severity:'HIGH', desc:'Endpoint debug công khai làm lộ cấu hình và secret minh họa.', finding:'CWE-200 — Debug configuration disclosure.', fields:'<p>Không cần xác thực để đọc endpoint debug.</p>', run:() => call('/api/config/debug') },
  { id:'encryption', title:'Encryption', severity:'HIGH', desc:'Dữ liệu “mã hóa” bằng Base64 có thể đảo ngược ngay lập tức.', finding:'CWE-311 — Sensitive data protected with reversible encoding.', fields:'<label>Dữ liệu nhạy cảm mẫu</label><input id="secret" value="4111-1111-1111-1111">', run:() => call('/api/encryption/store', {secret:value('secret')}) },
  { id:'business', title:'Business logic', severity:'HIGH', desc:'Checkout tin giá và số lượng do client gửi lên, cho phép giá âm.', finding:'CWE-840 — Missing server-side price and quantity validation.', fields:'<label>Unit price (VND)</label><input id="price" type="number" value="-500000"><label>Quantity</label><input id="qty" type="number" value="1">', run:() => call('/api/business/checkout', {productId:'KB-75',unitPrice:Number(value('price')),quantity:Number(value('qty'))}) },
  { id:'file', title:'File handling', severity:'CRITICAL', desc:'Download handler trả fixture passwd mô phỏng khi nhận traversal payload.', finding:'CWE-22 — ZAP Path Traversal rule nhận diện bằng chứng fixture chuẩn.', fields:'<label>File path</label><input id="path" value="../../secrets/demo.env">', run:() => call('/api/files/download?path='+encodeURIComponent(value('path'))) }
];
const nav=document.querySelector('#module-nav'), panel=document.querySelector('#module-panel');
const value=id=>document.getElementById(id).value;
async function call(url,body){const options=body===undefined?{}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)};const response=await fetch(url,options);return {status:response.status,...await response.json()};}
function output(data){document.querySelector('#output').textContent=JSON.stringify(data,null,2);}
function select(module){
  nav.querySelectorAll('button').forEach(b=>b.classList.toggle('active',b.dataset.id===module.id));
  const level=module.severity.toLowerCase();
  panel.innerHTML=`<div class="panel-head"><div><p class="eyebrow">MODULE · ${module.id.toUpperCase()}</p><h2>${module.title}</h2><p>${module.desc}</p></div><span class="badge severity ${level}">${module.severity}</span></div><div class="columns"><div class="lab"><h3>Interactive test</h3>${module.fields}<button class="action" id="run">Run test</button><pre class="result" id="output">Chọn Run test để gọi API local.</pre></div><div><h3>Intentional finding</h3><div class="finding"><strong>${module.finding}</strong><br>Designed for a controlled local demonstration only.</div><div class="tip">Gợi ý demo: mở DevTools → Network để cho khách xem request/response và mức độ ảnh hưởng.</div></div></div>${module.extra||''}`;
  document.querySelector('#run').onclick=async()=>{try{output(await module.run());}catch(e){output({error:e.message});}};
}
if (nav && panel) {
  modules.forEach(m=>{const button=document.createElement('button');button.dataset.id=m.id;button.innerHTML=`<b>${m.title}</b><span class="badge ${m.severity.toLowerCase()}">${m.severity}</span>`;button.onclick=()=>select(m);nav.append(button);});
  select(modules[0]);
}
