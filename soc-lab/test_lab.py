import unittest
from lab import analyse, SAMPLES, kql

class Lab(unittest.TestCase):
    def test_demo(self):
        rows=analyse(SAMPLES)
        self.assertEqual(len(rows),12)
        self.assertEqual(sum(r['failed'] for r in rows),9)
        self.assertEqual([r['clock'] for r in rows if r['failed'] and r['attempts']==3],['10:03:15'])
        self.assertNotIn('PASSWORD',kql(rows))
    def test_fixed_boundary(self):
        self.assertEqual([r['attempts'] for r in analyse([(299,7,True),(300,7,True)])],[1,1])
    def test_sources_and_views(self):
        rows=analyse([(5,7,True),(10,8,True),(15,7,False),(19,7,True)])
        self.assertEqual([r['attempts'] for r in rows],[1,1,1,2])
    def test_no_events(self):
        self.assertEqual(analyse([]),[])

    def test_azure_comparison(self):
        from collections import Counter
        rows = analyse(SAMPLES)
        actual = Counter((r['ip'], r['slot']) for r in rows if r['failed'])
        # Azure Log Analytics comparison output, in source order .2, .7, .8
        self.assertEqual([[actual[(f'192.0.2.{ip}', slot)]
                           for slot in ('10:00','10:05')] for ip in (2,7,8)],
                         [[0,0],[4,2],[2,1]])
        self.assertEqual([sum(v>=k for v in actual.values()) for k in (2,3,4,5)],
                         [3,1,1,0])
