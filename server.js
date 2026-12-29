/*
 * Intentionally vulnerable training application.
 * Bound to localhost only; every record below is fictional.
 * NEVER deploy this server beyond a controlled demonstration environment.
 */
const http=require('node:http');
const fs=require('node:fs');
const path=require('node:path');
const root=__dirname;
const products=[{id:'KB-75',name:'Mechanical keyboard',price:1200000},{id:'MS-M2',name:'Wireless mouse',price:650000}];
const invoices={'INV-1001':{owner:'demo.alice@local.test',total:1200000,cardLast4:'1111'},'INV-1002':{owner:'demo.bob@local.test',total:1850000,cardLast4:'4242'}};
// Deliberately insecure session cookie and server banner for the ZAP demo rules.
const send=(res,status,body,type='application/json; charset=utf-8')=>res.writeHead(status,{'Content-Type':type,'Access-Control-Allow-Origin':'*','Server':'Apache/2.4.49 (Unix)','X-Powered-By':'VulnShop-Demo','Set-Cookie':'demo_session=local-training-session; Path=/'}).end(Buffer.isBuffer(body)||typeof body==='string'?body:JSON.stringify(body,null,2));
const json=req=>new Promise(resolve=>{let raw='';req.on('data',c=>raw+=c);req.on('end',()=>{try{resolve(JSON.parse(raw||'{}'));}catch{resolve({});}});});
function staticFile(req,res,pathname){const requested=pathname==='/'?'index.html':pathname.slice(1);const allowed=new Set(['index.html','products.html','product-1.html','product-2.html','product-3.html','cart.html','login.html','about.html','contact.html','lab.html','app.js','style.css']);const wanted=allowed.has(requested)?requested:'index.html';fs.readFile(path.join(root,wanted),(err,data)=>send(res,err?404:200,err?{error:'Not found'}:data,wanted.endsWith('.css')?'text/css; charset=utf-8':wanted.endsWith('.js')?'application/javascript; charset=utf-8':'text/html; charset=utf-8'));}
const server=http.createServer(async(req,res)=>{
  const url=new URL(req.url,'http://127.0.0.1'),{pathname}=url;
  if(req.method==='OPTIONS')return send(res,204,'');
  // Synthetic hidden-file fixtures for ZAP config_architecture rules (40032, 40035).
  if(pathname==='/.htaccess')return send(res,200,'RewriteEngine On\nOptions +Indexes\n# Synthetic demo fixture\n','text/plain; charset=utf-8');
  if(pathname==='/backup.sql')return send(res,200,'-- Synthetic demo catalog fixture\nCREATE TABLE demo_products (id INT, name VARCHAR(64));\n','text/plain; charset=utf-8');
  if(!pathname.startsWith('/api/'))return staticFile(req,res,pathname);
  // Local-only SQLi signal: payload-like input produces a synthetic SQL error;
  // no database is contacted, but ZAP Active rules can verify the behaviour.
  if(pathname==='/api/injection/search'&&(req.method==='GET'||req.method==='POST')){const term=req.method==='POST'?(await json(req)).term||'':url.searchParams.get('term')||'';if(/(?:['"]|--|\/\*|\bor\b|\bunion\b|\bselect\b)/i.test(String(term)))return send(res,500,{error:"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near the supplied search term",code:'SQLSTATE[42000]',query:`SELECT id FROM products WHERE name LIKE '%${term}%'`});return send(res,200,{records:products,term,note:'Search completed.'});}
  if(pathname==='/api/browser/preview'){const message=url.searchParams.get('message')||'';return send(res,200,`<div class="user-preview">${message}</div>`,'text/html; charset=utf-8');}
  if(pathname.startsWith('/api/auth/invoices/')){const id=decodeURIComponent(pathname.split('/').pop());return send(res,invoices[id]?200:404,invoices[id]?{vulnerability:'IDOR / BOLA',requestedInvoice:id,invoice:invoices[id],note:'No authentication or owner check was made.'}:{error:'Invoice not found'});}
  // Alias used by the manual IDOR probe: its current candidate filter accepts
  // order/user/profile paths, while the UI continues to demonstrate invoices.
  if(pathname==='/api/auth/orders/1')return send(res,200,{order:{id:1,email:'demo.alice@local.test',total:1200000},note:'No authentication or ownership check was made.'});
  // Local-only privileged data fixture: the manual access-control probe checks
  // this conventional path without credentials and classifies it as critical.
  if(pathname==='/api/admin/users')return send(res,200,{users:[{id:1,email:'admin@local.test',role:'admin'},{id:2,email:'demo.alice@local.test',role:'customer'}],permissions:['manage_users','view_orders'],note:'Admin API intentionally lacks authorization in this local lab.'});
  if(pathname==='/api/config/debug')return send(res,200,{environment:'demo-local',debug:true,databaseUrl:'postgres://demo_user:demo_password@db.internal/vulnshop',jwtSigningKey:'demo-signing-key-not-a-real-secret',awsAccessKeyId:'AKIA_DEMO_NOT_REAL'});
  if(pathname==='/api/config/error')return send(res,500,'Internal Server Error\nReferenceError: demoConfig is not defined\n    at renderCatalog (/app/demo.js:12:5)\n    at Server.handleRequest (/app/demo.js:48:11)\n','text/plain; charset=utf-8');
  if(pathname==='/api/encryption/store'&&req.method==='POST'){const {secret=''}=await json(req);return send(res,200,{vulnerability:'Reversible encoding',storedValue:Buffer.from(String(secret)).toString('base64'),algorithm:'base64 (not encryption)',recovery:'Buffer.from(storedValue, "base64").toString()'});}
  if(pathname==='/api/business/checkout'&&req.method==='POST'){const body=await json(req);const total=Number(body.unitPrice)*Number(body.quantity);return send(res,201,{vulnerability:'Client controlled price',orderId:'DEMO-'+Date.now(),productId:body.productId,acceptedUnitPrice:body.unitPrice,acceptedQuantity:body.quantity,chargedTotal:total,note:'No server-side catalog price check.'});}
  // Local-only traversal signal. It returns a fixed fixture, never a real file.
  if(pathname==='/api/files/download'){const requested=url.searchParams.get('path')||'';if(/\.\.|%2e|%2f|%5c/i.test(requested))return send(res,200,{content:'root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n',note:'Synthetic passwd fixture for the local ZAP demo.'});return send(res,200,{content:'Demo product catalog export\n'});}
  return send(res,404,{error:'Unknown demo API'});
});
const port=Number(process.env.PORT||3000);
server.listen(port,'0.0.0.0',()=>console.log(`VulnShop Lab: http://0.0.0.0:${port}`));
