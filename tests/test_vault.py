"""Exercise the application through real loopback HTTP against a fresh PostgreSQL schema."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import unittest
from uuid import uuid4

import asyncpg

from service.evaluate import measure
from service.keys import ticket, first_difference
from service.main import app
from service.redaction import mask, redact
from tests.host import call, running


class Redaction(unittest.TestCase):
    def test_fixture(self):
        report = measure()
        self.assertEqual(report['records'],320)
        self.assertEqual(report['flagged_controls'],0)
        for data in report['entities'].values():
            self.assertEqual(data['support'],240)
            self.assertEqual(data['recall'],1)
            self.assertEqual(data['extra_spans'],0)

    def test_extra_inputs(self):
        for text in ['姓名：何例甲 电话149-0000-0712', 'Name: A. Sample; Address: 12 Mock Street',
                     '联系人=周例乙，住在样例市测试路三号', '我叫柳演示；电话 +86 149 0000 0500']:
            r = redact(text)
            self.assertEqual(len(r.spans),2)
            self.assertEqual(r.restore_local(),text)
            self.assertNotIn(text,repr(r))
            self.assertNotIn('0000',r.text)
            r.clear()
            self.assertEqual(r._local,{})
        self.assertEqual(mask('phone','+86 149 0000 0112'),'149****0112')
        self.assertEqual(mask('name','郁例乙'),'郁**')
        with self.assertRaises(ValueError):
            redact('〔姓名_1〕')


class Vault(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.host = running()
        cls.url = cls.host.__enter__()
        cls.addClassCleanup(cls.host.__exit__,None,None,None)

    def setUp(self):
        self.now = datetime(2026, 1, 10, 10, tzinfo=timezone.utc)
        app.state.clock = lambda: self.now
        self.uid = str(uuid4())
        self.subject = str(uuid4())
        self.reason = 'Review case ' + self.uid

    def actor(self, role, site='east', city='north', sub=None):
        return {'sub':sub or (self.uid + '-' + role),'role':role,'city':city,
                'site':site,'candidate':self.subject}

    def post(self, path, role, payload=None, status=200, **scope):
        auth = None if not role else ticket(app.state.keys,self.actor(role,**scope))
        code, body = call(self.url,path,auth,payload or {})
        self.assertEqual(code,status, (path,code,body.get('code')))
        if code >= 400:
            self.assertEqual(set(body), {'code','message'})
        return body

    def query(self,sql,*params):
        async def inspect():
            db = await asyncpg.connect(server_settings={'search_path':app.state.scope})
            try:
                return [dict(x) for x in await db.fetch(sql,*params)]
            finally:
                await db.close()
        return asyncio.run(inspect())

    def log(self):
        return self.query('SELECT * FROM audit ORDER BY seq')

    def consent(self,minor=False):
        return self.post('consent','applicant',{'channel':'h5','version':'v4','minor':minor})

    def store(self,value='郁例乙',kind='name'):
        body = self.post('vault/tokenize','applicant',{'type':kind,'value':value})
        self.assertEqual(set(body),{'token'})
        return body['token']

    def approve(self,token,purpose='read',**where):
        return self.post('vault/approve','manager',{'token':token,'grantee':self.uid+'-recruiter',
                         'purpose':purpose,'reason':self.reason}, **where)

    def reveal(self,token,status=200,**scope):
        return self.post('vault/detokenize','recruiter',{'token':token,'reason':self.reason},status,**scope)

    def test_01_contract_and_error_privacy(self):
        self.assertEqual(call(self.url,'health'),(200,{'ready':True}))
        code,spec = call(self.url,'openapi.json')
        self.assertEqual(code,200)
        self.assertEqual(spec,json.loads(Path('docs/openapi.json').read_text(encoding='utf8')))
        self.assertIn('/api/v1/vault/tokenize',spec['paths'])
        self.assertEqual(self.query("SELECT current_setting('server_version_num')::int / 10000 AS major")[0]['major'],16)
        bad = self.post('vault/tokenize','applicant',{'type':'unlisted','value':'SENSITIVE_TEST'},422)
        self.assertNotIn('SENSITIVE_TEST',json.dumps(bad))
        self.post('vault/tokenize',None,{'type':'name','value':'demo'},401)
        self.assertEqual(json.loads(self.log()[-1]['body'])['outcome'],'not_authenticated')
        expired = ticket(app.state.keys,self.actor('admin'),lifetime=-5)
        self.assertEqual(call(self.url,'admin/rotate',expired,{})[0],401)
        self.post('vault/tokenize','applicant',{'type':'name','value':'demo'},403)

    def test_02_ciphertext_rotation_and_storage(self):
        self.consent()
        value = 'example-field-' + uuid4().hex
        old = self.store(value)
        self.post('admin/rotate','admin')
        new = self.store(value)
        rows = self.query('SELECT * FROM vault WHERE subject=$1',self.subject)
        self.assertEqual(len({r['kid'] for r in rows}),2)
        self.assertEqual(len({r['ciphertext'] for r in rows}),2)
        for row in rows:
            self.assertNotIn(value.encode(),row['ciphertext'])
            self.assertEqual(len(row['nonce']),12)
        self.approve(old)
        self.assertEqual(self.reveal(old),{'value':value})
        self.approve(new)
        self.assertEqual(self.reveal(new),{'value':value})
        for table in ('consent','vault','permit','audit'):
            exported = str(self.query('SELECT to_jsonb(t)::text AS record FROM ' + table + ' AS t'))
            self.assertNotIn(value,exported)
            self.assertNotIn(self.reason,exported)

    def test_03_roles_scopes_and_log(self):
        self.consent()
        token = self.store()
        for role in ['recruiter','manager','ops','admin','auditor']:
            for scope in [{'city':'south'}, {'site':'west'}]:
                self.post('vault/masked',role,{'token':token},403,**scope)
                self.post('vault/detokenize',role,{'token':token,'reason':'test'},403,**scope)
            can_mask = role in ['recruiter','manager']
            self.post('vault/masked',role,{'token':token},200 if can_mask else 403)
        self.approve(token,city='south',status=403)
        self.approve(token,sub=self.uid+'-recruiter',status=403)
        self.reveal(token,403)
        self.post('vault/detokenize','recruiter',{'token':token},400)
        self.post('vault/detokenize','recruiter',{'token':token,'reason':'  '},400)
        self.post('vault/detokenize','ops',{'token':token,'reason':'demo'},403)
        self.assertEqual([json.loads(x['body'])['outcome'] for x in self.log()[-4:]],
                         ['approval_required','reason_required','reason_required','forbidden'])

    def test_04_one_use_and_bulk_alert(self):
        self.consent()
        token = self.store()
        self.approve(token)
        self.reveal(token,403,site='west')
        with ThreadPoolExecutor(max_workers=8) as pool:
            def attempt(_):
                auth = ticket(app.state.keys,self.actor('recruiter'))
                return call(self.url,'vault/detokenize',auth,{'token':token,'reason':'sample'})[0]
            codes = list(pool.map(attempt,range(8)))
        self.assertEqual(codes.count(200),1)
        self.assertEqual(codes.count(403),7)
        self.approve(token,'export')
        self.reveal(token,403)
        self.post('vault/export','recruiter',{'token':token,'reason':'sample'})
        self.approve(token)
        self.reveal(token)
        self.assertEqual(json.loads(self.log()[-1]['body'])['outcome'],'burst')
        self.approve(token)
        self.now += timedelta(minutes=10)
        self.reveal(token,403)

    def test_05_audit_positions(self):
        self.consent()
        self.store()
        self.assertIsNone(self.post('audit/verify','auditor')['first_mismatch'])
        with self.assertRaises(asyncpg.RaiseError):
            self.query('UPDATE audit SET body=body WHERE seq=1')
        rows = self.log()
        anchor = (len(rows),rows[-1]['signature'])
        self.assertIsNone(first_difference(rows,app.state.keys,anchor))
        for i in range(len(rows)):
            copy = list(rows)
            copy[i] = {**rows[i],'body':'{}'}
            self.assertEqual(first_difference(copy,app.state.keys,anchor),i+1)
        self.assertEqual(first_difference(rows[:-1],app.state.keys,anchor),len(rows))

    def test_06_withdraw_is_immediate(self):
        self.consent()
        token = self.store()
        self.approve(token)
        self.assertEqual(self.post('consent/withdraw','applicant'),{'deleted':1})
        self.assertEqual(self.query('SELECT * FROM vault WHERE token=$1',token),[])
        self.assertEqual(self.query('SELECT * FROM permit WHERE token=$1',token),[])
        self.reveal(token,403)
        self.post('vault/tokenize','applicant',{'type':'phone','value':'demo'},403)
        self.assertIn('withdrawn',[json.loads(x['body'])['outcome'] for x in self.log()[-5:]])

    def test_07_expiry(self):
        self.consent(minor=True)
        minor = self.store()
        self.subject = str(uuid4())
        self.consent()
        dialogue = self.store('mock text','dialogue')
        regular = self.store()
        start = self.now
        for days,token in [(1,minor),(30,dialogue),(90,regular)]:
            self.now = start + timedelta(days=days) - timedelta(milliseconds=1)
            self.post('admin/purge','admin')
            self.assertEqual(len(self.query('SELECT token FROM vault WHERE token=$1',token)),1)
            self.now += timedelta(milliseconds=1)
            self.post('vault/masked','recruiter',{'token':token},403)
            self.post('admin/purge','admin')
            self.assertEqual(self.query('SELECT token FROM vault WHERE token=$1',token),[])
            self.assertIn('expired',[json.loads(x['body'])['outcome'] for x in self.log()[-3:]])
