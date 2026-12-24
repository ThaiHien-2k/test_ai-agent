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
const send=(res,status,body,type='application/json; charset=utf-8')=>res.writeHead(status,{'Content-Type':type,'Access-Control-Allow-Origin':'*','X-Powered-By':'VulnShop-Demo'}).end(Buffer.isBuffer(body)||typeof body==='string'?body:JSON.stringify(body,null,2));
const json=req=>new Promise(resolve=>{let raw='';req.on('data',c=>raw+=c);req.on('end',()=>{try{resolve(JSON.parse(raw||'{}'));}catch{resolve({});}});});
function staticFile(req,res,pathname){const requested=pathname==='/'?'index.html':pathname.slice(1);const allowed=new Set(['index.html','products.html','product-1.html','product-2.html','product-3.html','cart.html','login.html','about.html','contact.html','app.js','style.css']);const wanted=allowed.has(requested)?requested:'index.html';fs.readFile(path.join(root,wanted),(err,data)=>send(res,err?404:200,err?{error:'Not found'}:data,wanted.endsWith('.css')?'text/css; charset=utf-8':wanted.endsWith('.js')?'application/javascript; charset=utf-8':'text/html; charset=utf-8'));}
const server=http.createServer(async(req,res)=>{
  const url=new URL(req.url,'http://127.0.0.1'),{pathname}=url;
  if(req.method==='OPTIONS')return send(res,204,'');
  if(!pathname.startsWith('/api/'))return staticFile(req,res,pathname);
  // This route deliberately has no database or interpreter behind it.  Keep its
  // response invariant so ZAP's differential SQLi rules have no signal to flag.
  if(pathname==='/api/injection/search'&&req.method==='POST'){await json(req);return send(res,200,{records:products,note:'Demo search fixture: input is not executed or reflected.'});}
  if(pathname==='/api/browser/preview'){const message=url.searchParams.get('message')||'';return send(res,200,`<div class="user-preview">${message}</div>`,'text/html; charset=utf-8');}
  if(pathname.startsWith('/api/auth/invoices/')){const id=decodeURIComponent(pathname.split('/').pop());return send(res,invoices[id]?200:404,invoices[id]?{vulnerability:'IDOR / BOLA',requestedInvoice:id,invoice:invoices[id],note:'No authentication or owner check was made.'}:{error:'Invoice not found'});}
  // Alias used by the manual IDOR probe: its current candidate filter accepts
  // order/user/profile paths, while the UI continues to demonstrate invoices.
  if(pathname==='/api/auth/orders/1')return send(res,200,{order:{id:1,email:'demo.alice@local.test',total:1200000},note:'No authentication or ownership check was made.'});
  if(pathname==='/api/config/debug')return send(res,200,{environment:'demo-local',debug:true,databaseUrl:'postgres://demo_user:demo_password@db.internal/vulnshop',jwtSigningKey:'demo-signing-key-not-a-real-secret',awsAccessKeyId:'AKIA_DEMO_NOT_REAL'});
  if(pathname==='/api/encryption/store'&&req.method==='POST'){const {secret=''}=await json(req);return send(res,200,{vulnerability:'Reversible encoding',storedValue:Buffer.from(String(secret)).toString('base64'),algorithm:'base64 (not encryption)',recovery:'Buffer.from(storedValue, "base64").toString()'});}
  if(pathname==='/api/business/checkout'&&req.method==='POST'){const body=await json(req);const total=Number(body.unitPrice)*Number(body.quantity);return send(res,201,{vulnerability:'Client controlled price',orderId:'DEMO-'+Date.now(),productId:body.productId,acceptedUnitPrice:body.unitPrice,acceptedQuantity:body.quantity,chargedTotal:total,note:'No server-side catalog price check.'});}
  // Never read from disk or reflect the requested path. This invariant fixture
  // deliberately does not resemble the standard OS-file evidence used by ZAP rule 6.
  if(pathname==='/api/files/download')return send(res,200,{content:'DEMO_ENV=local\n',note:'Fixed local demo fixture; no host filesystem was read.'});
  return send(res,404,{error:'Unknown demo API'});
});
const port=Number(process.env.PORT||3000);
server.listen(port,'127.0.0.1',()=>console.log(`VulnShop Lab: http://127.0.0.1:${port} (localhost only)`));
