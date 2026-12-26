import unittest, lab, json, tempfile
from pathlib import Path
from unittest.mock import patch

class TestLab(unittest.TestCase):
    def test_wazuh(self):
        def read(url,auth,*args,**kwargs):
            if 'authenticate' in url:
                return b'token'
            self.assertEqual(auth,'Bearer token')
            second='offset=1' in url
            return json.dumps({'error':0,'data':{'total_affected_items':2,'affected_items':[
                {'id':'002' if second else '000','status':'disconnected','secret':'ignore'}]}})
        with patch.object(lab,'request',read):
            rows=lab.wazuh(dict(user='user',password='pw',url='https://example.org',ca=None))
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['status'],'disconnected')
        self.assertNotIn('secret',rows[0])

    def test_reject_bad_zip(self):
        with self.assertRaises(ValueError):
            lab.unpack(b'corrupt','sha256:0000')

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            state=Path(td)
            binary=state/'rackward'
            binary.write_bytes(b'old')
            def fake_save(p,b,*args):
                p.write_bytes(b)
            with patch.multiple(lab,BIN=binary,STATE=state,healthy=lambda:True,save=fake_save),patch.object(lab,'restart',side_effect=[RuntimeError(),None]):
                with self.assertRaises(RuntimeError):
                    lab.install(100,b'new')
            self.assertEqual(binary.read_bytes(),b'old')
            self.assertFalse((state/'run').exists())

    def test_reject_other_branch(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td)/'github').write_text('token')
            with patch.multiple(lab,CONF=Path(td),request=lambda *args:json.dumps({'workflow_runs':[{'head_repository':{'full_name':lab.REPO},'head_branch':'untrusted'}]})):
                with self.assertRaises(ValueError):
                    lab.latest()
if __name__=='__main__':
    unittest.main()
