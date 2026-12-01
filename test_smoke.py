"""Integration smoke check: run backend and demo server with BUGHUNTER_DEMO_MODE=1."""
import json, os, time, urllib.request
BASE='http://127.0.0.1:8000'
def req(path, data=None):
 r=urllib.request.Request(BASE+path,data=json.dumps(data).encode() if data is not None else None,headers={'Content-Type':'application/json',**({'Authorization':'Bearer '+os.environ['BUGHUNTER_ACCESS_TOKEN']} if os.getenv('BUGHUNTER_ACCESS_TOKEN') else {})})
 return json.loads(urllib.request.urlopen(r,timeout=10).read())
def main():
 assert req('/api/health')['status']=='ok'
 try:req('/api/scans',{'url':'http://127.0.0.1:8765/','authorized':False})
 except Exception:pass
 else:raise AssertionError('Authorization confirmation was not enforced')
 scan=req('/api/scans',{'url':'http://127.0.0.1:8765/','authorized':True,'browser':False,'max_pages':5})['id']
 for _ in range(40):
  state=req('/api/scans/'+scan)
  if state['status'] in ('completed','failed'):break
  time.sleep(.25)
 assert state['status']=='completed',state
 titles=' '.join(x['title'] for x in state['result']['findings'])
 assert 'HTTP 404' in titles, titles
 assert 'alternative text' in titles, titles
 for ext in ('json','csv','html'):
  report=urllib.request.Request(BASE+f'/api/scans/{scan}/report.{ext}',headers={'Authorization':'Bearer '+os.environ['BUGHUNTER_ACCESS_TOKEN']} if os.getenv('BUGHUNTER_ACCESS_TOKEN') else {})
  with urllib.request.urlopen(report,timeout=5) as r: assert r.status==200
 print('PASS',state['result']['page_count'],'pages;',len(state['result']['findings']),'findings; exports OK')
if __name__=='__main__':main()
