import tempfile, os, json
from pathlib import Path
from unittest.mock import patch, Mock
from contextlib import ExitStack
import update_dual as m

def run_case(total_outage, protocol_outage=False):
    with tempfile.TemporaryDirectory() as d, ExitStack() as s:
        root=Path(d)
        for key,filename in (('HISTORY','hist.json'),('POOL','pool.json'),('OUTPUT','output.yaml')):
            s.enter_context(patch.object(m,key,root/filename))
        fresh='1.1.1.1'; carry=[f'8.8.8.{n}' for n in range(1,7)]
        def node(ip): return dict(server=ip,port=443,name=m.NODE_PREFIX+'-'+ip,type='openvpn',proto='tcp',ca='test',cert='test',key='test',**{'dialer-proxy':'前置'})
        m.save(m.OUTPUT,{'proxies':[node(ip) for ip in carry]})
        m.save(m.HISTORY,{})
        now=int(m.time.time())
        m.save(m.POOL,{'nodes':{ip:dict(last_seen=now-60,port=443,isp='test',reputation='unflagged',checked_at=now-60,published=True) for ip in carry}})
        initial={p:p.read_bytes() for p in (m.OUTPUT,m.HISTORY,m.POOL)}
        s.enter_context(patch.object(m,'collect',return_value=({fresh:{'node':node(fresh)}},{fresh},set())))
        s.enter_context(patch.object(m,'get_isp',return_value='test'))
        s.enter_context(patch.object(m,'reputation',side_effect=lambda ips,old,now:{ip:('unflagged',now) for ip in ips}))
        s.enter_context(patch.object(m,'tcp_health',side_effect=lambda n:(None,3) if total_outage or n['server']==fresh else (12,1)))
        s.enter_context(patch.object(m,'openvpn_health',side_effect=lambda n:None if protocol_outage else 30))
        if total_outage or protocol_outage:
            try: m.update()
            except SystemExit as e: assert 'Widespread' in str(e)
            else: raise AssertionError('Outage must fail')
            assert all(p.read_bytes()==v for p,v in initial.items())
        else:
            m.update()
            out=json.loads(m.OUTPUT.read_text())['proxies']
            assert {x['server'] for x in out}==set(carry)
            assert all(x['dialer-proxy']=='前置' for x in out)
            assert json.loads(m.POOL.read_text())['published']==6
run_case(False)
run_case(True)
run_case(False, True)
print('PASS: fresh failure isolated; outage preserves all file bytes')
# reputation: first timeout then valid result; expired cache remains excluded on persistent failure
ip='1.1.1.1'; now=100000
resp=Mock()
resp.__enter__=Mock(return_value=resp)
resp.__exit__=Mock(return_value=False)
resp.read.return_value=json.dumps([dict(query=ip,status='success',countryCode=m.COUNTRY,proxy=False,hosting=False,mobile=False)]).encode()
with patch.object(m.urllib.request,'urlopen',side_effect=[TimeoutError(),resp]) as op, patch.object(m.time,'sleep'):
    assert m.reputation([ip],{},now)[ip][0]=='unflagged'
    assert op.call_count==2
with patch.object(m.urllib.request,'urlopen',side_effect=TimeoutError()), patch.object(m.time,'sleep'):
    assert m.reputation([ip],{ip:dict(reputation='unflagged',checked_at=now-m.REPUTATION_TTL)},now)[ip][0]=='unknown'
print('PASS: reputation retry, expired cache remains excluded')

# Protocol failure must not be confused with TCP success. Two failures hide,
# but successful initialization restores the same endpoint immediately.
q = m.quality_record({}, 100, 100)
assert m.quality_publishable(q, False, 100)
q = m.quality_record(q, 101, None)
assert m.quality_publishable(q, True, 101)
assert not m.quality_publishable(q, False, 101)
q = m.quality_record(q, 102, None)
assert not m.quality_publishable(q, True, 102)
q = m.quality_record(q, 103, 120)
assert m.quality_publishable(q, False, 103)
assert not m.quality_publishable(m.quality_record({}, 100, None), True, 100)
print('PASS: OpenVPN quality gate, two-failure hiding, recovery, and no unverified new nodes')
# A simulated OpenVPN process writes the expected readiness marker. Assert
# strict fixed arguments with no routing or arbitrary external config.
class FakeProcess:
    def __init__(self, command, **kwargs):
        assert '--route-noexec' in command and '--ifconfig-noexec' in command
        assert command[command.index('--dev')+1]=='null'
        assert command[command.index('--script-security')+1]=='0'
        assert '--config' not in command
        kwargs['stdout'].write(b'Initialization Sequence Completed\n')
        kwargs['stdout'].flush()
    def poll(self): return 0
sample=dict(server='1.1.1.1',port=443,name=m.NODE_PREFIX+'-1.1.1.1',type='openvpn',proto='tcp',ca='test',cert='test',key='test',**{'dialer-proxy':'前置'})
with patch.object(m.subprocess,'Popen',FakeProcess):
    assert m.openvpn_health(sample, binary='mock-openvpn') is not None
print('PASS: OpenVPN launch uses null device and fixed safe options')
