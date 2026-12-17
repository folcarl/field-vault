from datetime import timedelta
import json
from uuid import UUID, uuid4

from .keys import encode, first_difference
from .redaction import mask


def error(code, status=403):
    return status, {'code': code, 'message': 'Request declined'}


def aad(c, token, kind):
    return [str(token), str(c['subject']), c['city'], c['site'], kind]


def in_scope(record, user):
    return record is not None and (record['city'],record['site']) == (user['city'],user['site'])


async def write_event(db, keys, now, actor, action, outcome, target=None, reason=None):
    last = await db.fetchrow('SELECT seq, signature FROM audit ORDER BY seq DESC LIMIT 1')
    seq = last['seq'] + 1 if last else 1
    prev = last['signature'] if last else '0' * 64
    entry = {'at': now.isoformat(), 'actor': keys.ref((actor or {}).get('sub')),
             'action': action, 'outcome': outcome, 'resource': keys.ref(target),
             'reason_fingerprint': keys.ref(reason) if reason else None}
    body = encode(entry).decode('ascii')
    await db.execute('INSERT INTO audit VALUES ($1,$2,$3,$4)', seq, body, keys.signature(seq,prev,body), prev)
    if action in {'read','export'} and outcome == 'allow':
        n = await db.fetchval("""
            SELECT count(*) FROM audit WHERE body::jsonb->>'actor'=$1
              AND body::jsonb->>'action' IN ('read','export') AND body::jsonb->>'outcome'='allow'
              AND (body::jsonb->>'at')::timestamptz > $2""", entry['actor'], now - timedelta(minutes=1))
        if n == 3:
            await write_event(db,keys,now,actor,'alert','burst')


async def expire(db, keys, now):
    deleted = await db.fetch('DELETE FROM vault WHERE until_at <= $1 RETURNING token', now)
    for row in deleted:
        await write_event(db,keys,now,{'sub':'worker'},'delete','expired',row['token'])
    return len(deleted)


async def dispatch(db, keys, actor, now, action, payload):
    async def log(outcome, resource=None):
        await write_event(db,keys,now,actor,action,outcome,resource,payload.get('reason'))

    async def deny(code='forbidden', resource=None, status=403):
        await log(code,resource)
        return error(code,status)

    if not actor:
        return await deny('not_authenticated',status=401)
    role = actor['role']
    uid = actor['sub']
    subject = UUID(actor['candidate'])
    if action in ('consent','withdraw','write'):
        rec = await db.fetchrow('SELECT * FROM consent WHERE subject=$1 FOR UPDATE',subject)
        if not rec and action == 'consent' and role == 'applicant':
            await db.execute('INSERT INTO consent VALUES($1,$2,$3,$4,$5,$6,$7,NULL)',
                             subject,actor['city'],actor['site'],payload['version'],
                             payload['channel'],now,payload['minor'])
            await log('allow',subject)
            return 200, {'accepted': True}
        if not in_scope(rec,actor) or rec['withdrawn']:
            return await deny('consent_required',subject)
        if action == 'withdraw' and role == 'applicant':
            await db.execute('UPDATE consent SET withdrawn=$1 WHERE subject=$2',now,subject)
            rows = await db.fetch('DELETE FROM vault WHERE subject=$1 RETURNING token',subject)
            for row in rows:
                await write_event(db,keys,now,actor,'delete','withdrawn',row['token'])
            await log('allow',subject)
            return 200, {'deleted':len(rows)}
        if action != 'write' or role not in {'applicant','recruiter'}:
            return await deny(resource=subject)
        kind = payload['type']
        retention = timedelta(hours=24) if rec['minor'] else timedelta(days=30 if kind=='dialogue' else 90)
        until = rec['accepted'] + retention
        if until <= now:
            return await deny('retention_ended',subject)
        token = uuid4()
        fields = keys.encrypt(payload['value'],aad(rec,token,kind))
        await db.execute('INSERT INTO vault VALUES ($1,$2,$3,$4,$5,$6,$7)',token,subject,kind,until,*fields)
        await log('allow',token)
        return 200, {'token': str(token)}
    if action in ('rotate','purge','verify'):
        if role != ('auditor' if action=='verify' else 'admin'):
            return await deny()
        if action == 'verify':
            rows = await db.fetch('SELECT seq,body,signature,prev FROM audit ORDER BY seq')
            bad = first_difference(rows,keys)
            result = {'checked':len(rows),'first_mismatch':bad}
        elif action == 'rotate':
            result = {'version':keys.rotate()}
        else:
            result = {'deleted':await expire(db,keys,now)}
        await log('allow')
        return 200,result
    token = payload['token']
    if action != 'masked' and not (payload.get('reason') or '').strip():
        return await deny('reason_required',token,400)
    row = await db.fetchrow("""
        SELECT v.*, c.city,c.site,c.withdrawn FROM vault v JOIN consent c USING(subject)
        WHERE v.token=$1 FOR UPDATE""",token)
    if not in_scope(row,actor) or row['withdrawn'] or row['until_at'] <= now:
        return await deny(resource=token)
    if action == 'approve':
        if role not in {'manager','admin'} or payload['grantee']==uid:
            return await deny(resource=token)
        await db.execute("""
            INSERT INTO permit VALUES($1,$2,$3,$4)
            ON CONFLICT(token,grantee,action) DO UPDATE SET until_at=excluded.until_at
            """,token, keys.ref(payload['grantee']),payload['purpose'],now + timedelta(minutes=10))
        await log('allow',token)
        return 200,{'approved':True}
    if role not in {'recruiter','manager'} or action not in {'read','export','masked'}:
        return await deny(resource=token)
    if action!='masked':
        ok = await db.fetchval("""
            DELETE FROM permit WHERE token=$1 AND grantee=$2 AND action=$3 AND until_at>$4 RETURNING true
        """,token,keys.ref(uid),action,now)
        if not ok:
            return await deny('approval_required',token)
    value = keys.decrypt(row,aad(row,token,row['kind']))
    await log('allow',token)
    return 200, {'value': mask(row['kind'],value) if action=='masked' else value}
