from __future__ import annotations
import asyncio, csv, io, ipaddress, json, os, re, socket, sqlite3, time, uuid
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse
from pathlib import Path
import httpx
from bs4 import BeautifulSoup
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.responses import HTMLResponse, JSONResponse, Response, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, HttpUrl

ROOT=Path(__file__).resolve().parents[1]
DATA=Path(os.getenv('BUGHUNTER_DATA_DIR',str(ROOT/'data'))); DATA.mkdir(parents=True,exist_ok=True)
DB=DATA/'bughunter.sqlite3'; SHOTS=DATA/'screenshots'; SHOTS.mkdir(parents=True,exist_ok=True)
MAX_PAGES=25; DEPTH=2; TIMEOUT=10; UA='BugHunterAI/1.0 (authorized safety-first website audit)'
DEPLOYMENT_ENV=os.getenv('DEPLOYMENT_ENV','local')
ACCESS_TOKEN=os.getenv('BUGHUNTER_ACCESS_TOKEN','')
if DEPLOYMENT_ENV=='production' and len(ACCESS_TOKEN)<32:
 raise RuntimeError('Set a random BUGHUNTER_ACCESS_TOKEN of at least 32 characters before public deployment.')
app=FastAPI(title='BugHunter AI',version='1.0.0',docs_url=None if DEPLOYMENT_ENV=='production' else '/docs',redoc_url=None if DEPLOYMENT_ENV=='production' else '/redoc')
# Same-origin UI/API: no permissive CORS policy is needed.
@app.middleware('http')
async def protect_api(request, call_next):
 if request.url.path.startswith('/api/') and request.url.path!='/api/health' and ACCESS_TOKEN:
  import hmac
  supplied=request.headers.get('authorization','')
  if not hmac.compare_digest(supplied, 'Bearer '+ACCESS_TOKEN):
   return JSONResponse({'detail':'Authentication required.'},status_code=401)
 return await call_next(request)

def db():
 c=sqlite3.connect(DB); c.row_factory=sqlite3.Row; return c
with db() as c:
 c.execute('CREATE TABLE IF NOT EXISTS scans(id TEXT PRIMARY KEY,url TEXT,status TEXT,started TEXT,finished TEXT,result TEXT)')

def resolve_public(host):
 try:
  records=socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)
  ips={ipaddress.ip_address(x[4][0]) for x in records}
  return bool(ips) and all(ip.is_global for ip in ips)
 except Exception:return False

def checked_url(raw, base=None):
 u=urljoin(base or '',raw); p=urlparse(u)
 if p.scheme not in ('http','https') or not p.hostname or p.username or p.password: raise ValueError('Only public HTTP/HTTPS URLs are allowed.')
 demo_ok=os.getenv('BUGHUNTER_DEMO_MODE')=='1' and p.hostname in ('127.0.0.1','localhost') and p.port==8765
 if not demo_ok and not resolve_public(p.hostname): raise ValueError('Private, local, reserved, or unresolved hosts are blocked.')
 return u

def issue(title,sev,url,cat,desc,actual,expected,fix,confidence='High'):
 return {'id':'BH-'+uuid.uuid4().hex[:8].upper(),'title':title,'severity':sev,'url':url,'category':cat,'description':desc,'steps':['Open the affected URL.','Repeat the documented check and observe the result.'],'expected':expected,'actual':actual,'evidence':None,'fix':fix,'confidence':confidence}

async def scan_worker(scan_id,url,opts):
 start=time.monotonic(); findings=[]; pages=[]; events=[]; visited=set(); queue=[(url,0)]; failed=[]
 async def emit(m): events.append({'time':datetime.now(timezone.utc).isoformat(),'message':m})
 try:
  timeout=httpx.Timeout(TIMEOUT)
  async with httpx.AsyncClient(timeout=timeout,follow_redirects=False,headers={'User-Agent':UA}) as client:
   while queue and len(visited)<min(opts.get('max_pages',MAX_PAGES),MAX_PAGES):
    current,depth=queue.pop(0)
    try: current=checked_url(current)
    except ValueError as e: await emit(str(e)); continue
    if current in visited: continue
    visited.add(current); await emit(f'Fetching {current}')
    try:
     r=await client.get(current)
     # validate redirect destination before follow
     if r.is_redirect:
      dest=checked_url(r.headers.get('location',''),current)
      r=await client.get(dest)
     body=r.text if 'text/html' in r.headers.get('content-type','') else ''
     pages.append({'url':current,'status':r.status_code,'title':'','links':0})
     if r.status_code>=400:
      findings.append(issue(f'Page returns HTTP {r.status_code}','High' if r.status_code>=500 else 'Medium',current,'availability',f'The page returned HTTP {r.status_code}.','Non-success HTTP status','Page loads successfully','Investigate server routing, deployment, or the requested resource.')); continue
     if not body: continue
     soup=BeautifulSoup(body,'html.parser'); title=soup.title.get_text(' ',strip=True) if soup.title else ''
     pages[-1]['title']=title
     # headers and transport check once, per scanned root
     if current==url:
      for h,label in [('strict-transport-security','HSTS'),('content-security-policy','CSP'),('x-content-type-options','X-Content-Type-Options'),('referrer-policy','Referrer-Policy')]:
       if not r.headers.get(h): findings.append(issue(f'Missing {label} header','Low',current,'security',f'The response does not include {label}.','Header absent','Set a policy appropriate to the site','Configure the header at the web server or reverse proxy.','Medium'))
      if current.startswith('https://') and 'set-cookie' in r.headers:
       for cookie in r.headers.get_list('set-cookie'):
        if not re.search(r'(?i)\bsecure\b',cookie): findings.append(issue('Cookie missing Secure attribute','Medium',current,'security','A cookie was set over HTTPS without the Secure attribute.','Set-Cookie lacks Secure','Sensitive cookies use Secure and HttpOnly as appropriate','Set Secure; review HttpOnly and SameSite flags.','Medium'))
     for img in soup.find_all('img'):
      src=img.get('src') or ''
      if not img.get('alt'): findings.append(issue('Image missing alternative text','Low',current,'accessibility','An image has no alt attribute.','Image markup has no alt attribute','Provide meaningful alternative text, or alt="" for decorative images','Add an appropriate alt attribute.'))
      if src:
       try:
        asset=checked_url(src,current)
        if urlparse(asset).hostname==urlparse(url).hostname:
         ar=await client.get(asset,headers={'Range':'bytes=0-0'})
         if ar.status_code>=400: findings.append(issue('Image asset is unavailable','Medium',current,'functional',f'Image request returned HTTP {ar.status_code}.',asset,'Image loads successfully','Correct the image path or restore the asset.'))
       except (ValueError,httpx.HTTPError): pass
     links=soup.find_all('a',href=True); pages[-1]['links']=len(links)
     if depth<DEPTH:
      for a in links:
       try:
        target=checked_url(a['href'],current)
        if urlparse(target).hostname==urlparse(url).hostname and target not in visited and len(queue)+len(visited)<MAX_PAGES: queue.append((target,depth+1))
       except ValueError: pass
     if opts.get('browser'):
      try:
       from playwright.async_api import async_playwright
       async with async_playwright() as pw:
        browser=await pw.chromium.launch(headless=True)
        page=await browser.new_page(viewport={'width':1366,'height':768})
        console=[]; page.on('pageerror',lambda e:console.append(str(e)[:300]))
        await page.goto(current,wait_until='domcontentloaded',timeout=15000)
        for e in console[:5]: findings.append(issue('JavaScript runtime error','Medium',current,'functional',e,'Runtime exception recorded','No uncaught page errors','Fix the exception and retest.','Medium'))
        await page.screenshot(path=str(SHOTS/f'{scan_id}-{len(pages)}.png'),full_page=True)
        await browser.close()
      except Exception as e: await emit(f'Browser check unavailable: {str(e)[:180]}')
     await asyncio.sleep(0.1)
    except httpx.HTTPError as e:
     failed.append(current); findings.append(issue('Page failed to load','High',current,'availability',str(e)[:250],'Request failed or timed out','Page responds within timeout','Check DNS, TLS, server availability, and response time.'))
  if not findings: findings.append(issue('No issues detected in tested scope','Informational',url,'coverage','The configured checks did not find reportable problems. This does not prove the site is defect-free.','No configured check produced a finding','Further manual and authenticated testing may be needed','Run broader checks and test critical user journeys.','Medium'))
  severities=['Critical','High','Medium','Low','Informational']; counts={s:sum(f['severity']==s for f in findings) for s in severities}; score=max(0,100-counts['Critical']*30-counts['High']*15-counts['Medium']*7-counts['Low']*2)
  result={'id':scan_id,'url':url,'started':datetime.now(timezone.utc).isoformat(),'duration_seconds':round(time.monotonic()-start,2),'pages':pages,'page_count':len(pages),'tests_performed':len(pages)+len(findings),'findings':findings,'severity_counts':counts,'quality_score':score,'events':events,'coverage':['HTTP availability','same-domain crawl (depth limit)','image fetches','missing alt attributes','basic security headers','optional JavaScript runtime errors/screenshots'],'not_implemented':['real purchase/message flows','authenticated journeys','active exploitation','full Lighthouse/axe-core audits','CORS fuzzing','directory listing probes','continuous scheduling']}
  with db() as c:c.execute('UPDATE scans SET status=?,finished=?,result=? WHERE id=?',('completed',datetime.now(timezone.utc).isoformat(),json.dumps(result),scan_id))
 except Exception as e:
  with db() as c:c.execute('UPDATE scans SET status=?,finished=?,result=? WHERE id=?',('failed',datetime.now(timezone.utc).isoformat(),json.dumps({'error':str(e),'events':events}),scan_id))

class ScanRequest(BaseModel):
 url: str
 authorized: bool=False
 browser: bool=False
 max_pages: int=Field(default=12,ge=1,le=25)

@app.get('/',response_class=HTMLResponse)
def home(): return FileResponse(ROOT/'frontend'/'index.html')
@app.post('/api/scans')
async def create_scan(req:ScanRequest,background:BackgroundTasks):
 if not req.authorized: raise HTTPException(400,'Confirm that you own or are authorized to test this website.')
 try:u=checked_url(req.url)
 except ValueError as e:raise HTTPException(400,str(e))
 sid=uuid.uuid4().hex[:12]; now=datetime.now(timezone.utc).isoformat()
 with db() as c:c.execute('INSERT INTO scans VALUES(?,?,?,?,?,?)',(sid,u,'running',now,None,'{}'))
 background.add_task(scan_worker,sid,u,{'browser':req.browser,'max_pages':req.max_pages})
 return {'id':sid,'status':'running'}
@app.get('/api/scans')
def list_scans():
 with db() as c: rows=c.execute('SELECT id,url,status,started,finished FROM scans ORDER BY started DESC LIMIT 50').fetchall()
 return [dict(x) for x in rows]
@app.get('/api/scans/{sid}')
def get_scan(sid):
 with db() as c:r=c.execute('SELECT * FROM scans WHERE id=?',(sid,)).fetchone()
 if not r:raise HTTPException(404,'Scan not found')
 return {'id':r['id'],'url':r['url'],'status':r['status'],'started':r['started'],'finished':r['finished'],'result':json.loads(r['result'])}
@app.get('/api/scans/{sid}/report.{fmt}')
def report(sid,fmt:str):
 with db() as c:r=c.execute('SELECT result FROM scans WHERE id=?',(sid,)).fetchone()
 if not r:raise HTTPException(404,'Scan not found')
 data=json.loads(r['result'])
 if fmt=='json':return JSONResponse(data)
 if fmt=='csv':
  out=io.StringIO(); w=csv.DictWriter(out,fieldnames=['id','severity','title','url','category','description','actual','expected','fix','confidence']);w.writeheader();w.writerows([{k:f.get(k,'') for k in w.fieldnames} for f in data.get('findings',[])]);return Response(out.getvalue(),media_type='text/csv',headers={'Content-Disposition':f'attachment; filename=bughunter-{sid}.csv'})
 if fmt=='html':
  rows=''.join(f"<tr><td>{f['severity']}</td><td>{f['title']}</td><td>{f['url']}</td><td>{f['description']}</td><td>{f['fix']}</td></tr>" for f in data.get('findings',[]))
  return HTMLResponse(f'<!doctype html><meta charset="utf-8"><title>BugHunter report</title><h1>Audit report: {data.get("url","")}</h1><p>Pages: {data.get("page_count",0)} · Quality score: {data.get("quality_score",0)}</p><table border="1" cellpadding="8"><tr><th>Severity</th><th>Finding</th><th>URL</th><th>Evidence</th><th>Suggested fix</th></tr>{rows}</table>')
 if fmt=='pdf':raise HTTPException(501,'PDF export is not yet implemented. Download HTML or CSV instead.')
 raise HTTPException(400,'Supported formats: json, csv, html')
@app.get('/api/health')
def health():return {'status':'ok','browser_available':__import__('importlib').util.find_spec('playwright') is not None,'storage':'sqlite'}
